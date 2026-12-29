#pragma once
// SPDX-License-Identifier: MIT

#include "cdm/content_decryption_module.h"
#include "rcp_fetcher.hpp"

#include <dlfcn.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace wv_hmos {

// Zero-fill-free pooled CDM Buffer for sustained high-throughput 1080p YUV decode
class PooledBufferPool {
public:
    static PooledBufferPool& Instance() {
        static auto* inst = new PooledBufferPool();
        return *inst;
    }

    uint8_t* Acquire(uint32_t capacity, uint32_t& actualCap) {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto it = free_.begin(); it != free_.end(); ++it) {
            if (it->cap >= capacity && it->cap <= capacity + 512 * 1024) {
                uint8_t* p = it->ptr;
                actualCap = it->cap;
                free_.erase(it);
                return p;
            }
        }
        actualCap = capacity;
        return capacity > 0 ? new uint8_t[capacity] : nullptr;
    }

    void Release(uint8_t* ptr, uint32_t cap) {
        if (!ptr) return;
        std::lock_guard<std::mutex> lk(mu_);
        if (free_.size() < 8 && cap >= 512 * 1024 && cap <= 8 * 1024 * 1024) {
            free_.push_back({ptr, cap});
            return;
        }
        delete[] ptr;
    }

private:
    struct Block { uint8_t* ptr; uint32_t cap; };
    std::mutex mu_;
    std::deque<Block> free_;
};

class WvBuffer final : public cdm::Buffer {
public:
    explicit WvBuffer(uint32_t capacity) : size_(0) {
        buf_ = PooledBufferPool::Instance().Acquire(capacity, capacity_);
    }
    ~WvBuffer() override {
        PooledBufferPool::Instance().Release(buf_, capacity_);
    }
    void Destroy() override { delete this; }
    uint32_t Capacity() const override { return capacity_; }
    uint8_t* Data() override { return buf_; }
    void SetSize(uint32_t size) override { size_ = size <= capacity_ ? size : capacity_; }
    uint32_t Size() const override { return size_; }

private:
    uint8_t* buf_ = nullptr;
    uint32_t capacity_ = 0;
    uint32_t size_ = 0;
};

class WvVideoFrame final : public cdm::VideoFrame {
public:
    WvVideoFrame() : format_(cdm::kUnknownVideoFormat), size_{0, 0}, buffer_(nullptr), timestamp_(0) {
        offsets_[0] = offsets_[1] = offsets_[2] = 0;
        strides_[0] = strides_[1] = strides_[2] = 0;
    }
    ~WvVideoFrame() override {
        if (buffer_) buffer_->Destroy();
    }
    WvVideoFrame(const WvVideoFrame&) = delete;
    WvVideoFrame& operator=(const WvVideoFrame&) = delete;

    void SetFormat(cdm::VideoFormat format) override { format_ = format; }
    cdm::VideoFormat Format() const override { return format_; }
    void SetSize(cdm::Size size) override { size_ = size; }
    cdm::Size Size() const override { return size_; }
    void SetFrameBuffer(cdm::Buffer* fb) override {
        if (buffer_ && buffer_ != fb) buffer_->Destroy();
        buffer_ = fb;
    }
    cdm::Buffer* FrameBuffer() override { return buffer_; }
    void SetPlaneOffset(cdm::VideoPlane plane, uint32_t offset) override {
        if (plane < cdm::kMaxPlanes) offsets_[plane] = offset;
    }
    uint32_t PlaneOffset(cdm::VideoPlane plane) override {
        return plane < cdm::kMaxPlanes ? offsets_[plane] : 0;
    }
    void SetStride(cdm::VideoPlane plane, uint32_t stride) override {
        if (plane < cdm::kMaxPlanes) strides_[plane] = stride;
    }
    uint32_t Stride(cdm::VideoPlane plane) override {
        return plane < cdm::kMaxPlanes ? strides_[plane] : 0;
    }
    void SetTimestamp(int64_t ts) override { timestamp_ = ts; }
    int64_t Timestamp() const override { return timestamp_; }

private:
    cdm::VideoFormat format_;
    cdm::Size size_;
    cdm::Buffer* buffer_;
    uint32_t offsets_[3];
    uint32_t strides_[3];
    int64_t timestamp_;
};

class WvFileIO final : public cdm::FileIO {
public:
    WvFileIO(cdm::FileIOClient* client, std::string baseDir)
        : client_(client), baseDir_(std::move(baseDir)) {}

    void Open(const char* fileName, uint32_t len) override {
        std::string name(fileName ? fileName : "", len);
        for (char& ch : name) {
            if (ch == '/' || ch == '\\') ch = '_';
        }
        path_ = baseDir_ + "/wv_" + name;
        if (client_) client_->OnOpenComplete(cdm::FileIOClient::Status::kSuccess);
    }

    void Read() override {
        std::vector<uint8_t> data;
        FILE* f = fopen(path_.c_str(), "rb");
        if (f) {
            fseek(f, 0, SEEK_END);
            long sz = ftell(f);
            fseek(f, 0, SEEK_SET);
            if (sz > 0 && sz < 4 * 1024 * 1024) {
                data.resize(static_cast<size_t>(sz));
                size_t n = fread(data.data(), 1, data.size(), f);
                data.resize(n);
            }
            fclose(f);
        }
        if (client_) {
            client_->OnReadComplete(cdm::FileIOClient::Status::kSuccess,
                                    data.empty() ? nullptr : data.data(),
                                    static_cast<uint32_t>(data.size()));
        }
    }

    void Write(const uint8_t* data, uint32_t len) override {
        if (!data || len == 0) {
            unlink(path_.c_str());
            if (client_) client_->OnWriteComplete(cdm::FileIOClient::Status::kSuccess);
            return;
        }
        FILE* f = fopen(path_.c_str(), "wb");
        bool ok = false;
        if (f) {
            ok = (fwrite(data, 1, len, f) == len);
            fflush(f);
            fclose(f);
        }
        if (client_) {
            client_->OnWriteComplete(ok ? cdm::FileIOClient::Status::kSuccess
                                        : cdm::FileIOClient::Status::kError);
        }
    }

    void Close() override { delete this; }

private:
    cdm::FileIOClient* client_;
    std::string baseDir_;
    std::string path_;
};

// Returns and clears the pending dl error. dlerror() must be called only once per failure:
// a second call returns nullptr.
inline std::string TakeDlError() {
    const char* err = dlerror();
    return err ? err : "unknown";
}

// CDM message that is not the direct reply to CreateSessionAndGenerateRequest (e.g. a renewal).
struct SessionMessage {
    std::string sessionId;
    cdm::MessageType type = cdm::kLicenseRequest;
    std::vector<uint8_t> bytes;
};

// Hands asynchronous CDM messages to the app; keeps a short backlog until a sink is attached.
// The sink runs under mu_ and must not block or call back into the CDM.
class SessionMessageHub {
public:
    using Sink = std::function<void(SessionMessage&&)>;

    void SetSink(Sink sink) {
        std::lock_guard<std::mutex> lk(mu_);
        sink_ = std::move(sink);
        while (sink_ && !backlog_.empty()) {
            SessionMessage m = std::move(backlog_.front());
            backlog_.pop_front();
            sink_(std::move(m));
        }
    }

    void Post(SessionMessage&& m) {
        std::lock_guard<std::mutex> lk(mu_);
        if (sink_) {
            sink_(std::move(m));
            return;
        }
        if (backlog_.size() >= 16) backlog_.pop_front();
        backlog_.push_back(std::move(m));
    }

    void DropSession(const std::string& sid) {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto it = backlog_.begin(); it != backlog_.end();) {
            it = (it->sessionId == sid) ? backlog_.erase(it) : it + 1;
        }
    }

private:
    std::mutex mu_;
    Sink sink_;
    std::deque<SessionMessage> backlog_;
};

// Display topology as observed by the app. The host never claims HDCP: HarmonyOS exposes no
// API here to verify it.
enum class OutputState : int {
    kUnknown = 0,       // Not reported: output protection queries fail
    kInternalOnly = 1,  // Built-in panel only, no casting / mirroring / recording
    kExternal = 2,      // External, mirrored, cast or captured output
};

class WvCdmHost final : public cdm::Host_10 {
public:
    std::string storageDir;
    cdm::ContentDecryptionModule_10* cdmPtr = nullptr;

    bool initializedOk = false;
    bool promiseResolved = false;
    bool promiseRejected = false;
    std::string lastError;
    std::string sessionId;
    bool hasMessage = false;
    cdm::MessageType messageType = cdm::kLicenseRequest;
    std::vector<uint8_t> messageBytes;
    bool capturingRequest = false;  // True only inside CreateSessionAndGenerateRequest
    std::map<std::string, int> usableKeys;  // sessionId -> usable key count
    SessionMessageHub messages;
    std::function<void(int64_t, void*)> timerScheduler;
    std::atomic<OutputState> outputState{OutputState::kUnknown};

    void ResetCall() {
        promiseResolved = false;
        promiseRejected = false;
        lastError.clear();
        hasMessage = false;
        messageBytes.clear();
    }

    cdm::Buffer* Allocate(uint32_t capacity) override {
        return new WvBuffer(capacity);
    }

    void SetTimer(int64_t delayMs, void* context) override {
        if (timerScheduler) timerScheduler(delayMs, context);
    }

    cdm::Time GetCurrentWallTime() override {
        using namespace std::chrono;
        return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count() / 1000.0;
    }

    void OnInitialized(bool success) override {
        initializedOk = success;
        OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag, "CDM OnInitialized=%{public}d", success ? 1 : 0);
    }

    void OnResolveKeyStatusPromise(uint32_t, cdm::KeyStatus) override { promiseResolved = true; }

    void OnResolveNewSessionPromise(uint32_t, const char* sid, uint32_t sidLen) override {
        promiseResolved = true;
        sessionId.assign(sid ? sid : "", sidLen);
    }

    void OnResolvePromise(uint32_t) override { promiseResolved = true; }

    void OnRejectPromise(uint32_t, cdm::Exception ex, uint32_t sys, const char* msg, uint32_t len) override {
        promiseRejected = true;
        lastError = "ex=" + std::to_string(static_cast<int>(ex)) + " sys=" + std::to_string(sys) +
                    " " + std::string(msg ? msg : "", len);
        OH_LOG_Print(LOG_APP, LOG_WARN, kLogDomain, kLogTag, "CDM OnRejectPromise: %{public}s", lastError.c_str());
    }

    void OnSessionMessage(const char* sid, uint32_t sidLen, cdm::MessageType type,
                          const char* msg, uint32_t msgLen) override {
        std::vector<uint8_t> bytes;
        if (msg && msgLen > 0) {
            bytes.assign(reinterpret_cast<const uint8_t*>(msg),
                         reinterpret_cast<const uint8_t*>(msg) + msgLen);
        }
        if (capturingRequest && !hasMessage) {
            if (sid && sidLen > 0) sessionId.assign(sid, sidLen);
            hasMessage = true;
            messageType = type;
            messageBytes = std::move(bytes);
            return;
        }
        messages.Post({std::string(sid ? sid : "", sid ? sidLen : 0), type, std::move(bytes)});
    }

    void OnSessionKeysChange(const char* sid, uint32_t sidLen, bool,
                             const cdm::KeyInformation* keys, uint32_t count) override {
        int usable = 0;
        for (uint32_t i = 0; i < count; ++i) {
            if (keys[i].status == cdm::kUsable) usable++;
        }
        usableKeys[std::string(sid ? sid : "", sid ? sidLen : 0)] = usable;
    }

    void OnExpirationChange(const char*, uint32_t, cdm::Time) override {}
    void OnSessionClosed(const char*, uint32_t) override {}
    void SendPlatformChallenge(const char*, uint32_t, const char*, uint32_t) override {}

    // Protection cannot be enabled from here; the CDM polls QueryOutputProtectionStatus() itself.
    void EnableOutputProtection(uint32_t) override {}
    void QueryOutputProtectionStatus() override {
        if (!cdmPtr) return;
        switch (outputState.load(std::memory_order_acquire)) {
            case OutputState::kInternalOnly:
                cdmPtr->OnQueryOutputProtectionStatus(cdm::kQuerySucceeded, cdm::kLinkTypeInternal,
                                                      cdm::kProtectionNone);
                break;
            case OutputState::kExternal:
                cdmPtr->OnQueryOutputProtectionStatus(cdm::kQuerySucceeded,
                                                      cdm::kLinkTypeInternal | cdm::kLinkTypeUnknown,
                                                      cdm::kProtectionNone);
                break;
            default:
                cdmPtr->OnQueryOutputProtectionStatus(cdm::kQueryFailed, cdm::kLinkTypeNone,
                                                      cdm::kProtectionNone);
                break;
        }
    }
    void OnDeferredInitializationDone(cdm::StreamType, cdm::Status) override {}
    cdm::FileIO* CreateFileIO(cdm::FileIOClient* client) override {
        return new WvFileIO(client, storageDir);
    }
    void RequestStorageId(uint32_t version) override {
        if (cdmPtr) cdmPtr->OnStorageId(version, nullptr, 0);
    }
};

class WvCdmManager {
public:
    static WvCdmManager& Instance() {
        static auto* inst = new WvCdmManager();
        return *inst;
    }

    static void* GetHostCb(int hostVersion, void* userData) {
        if (hostVersion == cdm::Host_10::kVersion) {
            return static_cast<cdm::Host_10*>(static_cast<WvCdmHost*>(userData));
        }
        return nullptr;
    }

    bool EnsureInitialized(const std::string& storageDir, std::string& versionOut, std::string& errOut) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!storageDir.empty()) {
            mkdir(storageDir.c_str(), 0755);
            host_.storageDir = storageDir;
        }
        if (!wvsHandle_) {
            wvsHandle_ = dlopen("libwvs.so", RTLD_NOW | RTLD_GLOBAL);
            if (!wvsHandle_) {
                errOut = "dlopen libwvs.so: " + TakeDlError();
                return false;
            }
        }
        if (!cdmHandle_) {
            cdmHandle_ = dlopen("libwidevinecdm.so", RTLD_NOW | RTLD_LOCAL);
            if (!cdmHandle_) {
                errOut = "dlopen libwidevinecdm.so: " + TakeDlError();
                return false;
            }
            fnInit_ = reinterpret_cast<void (*)()>(dlsym(cdmHandle_, "InitializeCdmModule_4"));
            fnCreate_ = reinterpret_cast<void* (*)(int, const char*, uint32_t, GetCdmHostFunc, void*)>(
                dlsym(cdmHandle_, "CreateCdmInstance"));
            fnVersion_ = reinterpret_cast<const char* (*)()>(dlsym(cdmHandle_, "GetCdmVersion"));
        }
        if (!fnInit_ || !fnCreate_ || !fnVersion_) {
            errOut = "Missing CDM exports";
            return false;
        }
        if (!moduleInit_) {
            fnInit_();
            moduleInit_ = true;
        }
        if (!timerStarted_) {
            timerStarted_ = true;
            host_.timerScheduler = [this](int64_t delayMs, void* ctx) { ScheduleTimer(delayMs, ctx); };
            // The manager is a process-lifetime singleton, so the thread is never joined.
            std::thread(&WvCdmManager::TimerLoop, this).detach();
        }
        if (!cdm_) {
            static const char kKeySys[] = "com.widevine.alpha";
            void* inst = fnCreate_(cdm::ContentDecryptionModule_10::kVersion, kKeySys,
                                   sizeof(kKeySys) - 1, &GetHostCb, &host_);
            cdm_ = static_cast<cdm::ContentDecryptionModule_10*>(inst);
            host_.cdmPtr = cdm_;
            if (!cdm_) {
                errOut = "CreateCdmInstance returned null";
                return false;
            }
            host_.initializedOk = false;
            cdm_->Initialize(false, false, false);
            if (!host_.initializedOk) {
                errOut = "CDM Initialize failed";
                return false;
            }
        }
        versionOut = fnVersion_() ? std::string(fnVersion_()) : "";
        return true;
    }

    bool SetServerCertificate(const std::string& storageDir, const std::vector<uint8_t>& cert, std::string& errOut) {
        std::string ver;
        if (!EnsureInitialized(storageDir, ver, errOut)) return false;
        std::lock_guard<std::mutex> lk(mu_);
        if (cert.empty()) return true;
        host_.ResetCall();
        cdm_->SetServerCertificate(nextPid_++, cert.data(), static_cast<uint32_t>(cert.size()));
        if (host_.promiseRejected) {
            errOut = host_.lastError;
            return false;
        }
        return true;
    }

    bool CreateSessionAndChallenge(const std::string& storageDir,
                                   const std::vector<uint8_t>& pssh,
                                   std::string& sidOut,
                                   std::vector<uint8_t>& challengeOut,
                                   std::string& errOut) {
        std::string ver;
        if (!EnsureInitialized(storageDir, ver, errOut)) return false;
        std::lock_guard<std::mutex> lk(mu_);
        host_.ResetCall();
        host_.sessionId.clear();
        host_.capturingRequest = true;
        cdm_->CreateSessionAndGenerateRequest(nextPid_++, cdm::kTemporary, cdm::kCenc,
                                              pssh.data(), static_cast<uint32_t>(pssh.size()));
        host_.capturingRequest = false;
        if (host_.promiseRejected || !host_.hasMessage || host_.messageBytes.empty()) {
            errOut = host_.lastError.empty() ? "No challenge generated" : host_.lastError;
            return false;
        }
        sidOut = host_.sessionId;
        challengeOut = host_.messageBytes;
        return true;
    }

    bool UpdateSession(const std::string& storageDir,
                       const std::string& sid,
                       const std::vector<uint8_t>& resp,
                       int& usableKeysOut,
                       std::string& errOut) {
        std::string ver;
        if (!EnsureInitialized(storageDir, ver, errOut)) return false;
        std::lock_guard<std::mutex> lk(mu_);
        host_.ResetCall();
        cdm_->UpdateSession(nextPid_++, sid.c_str(), static_cast<uint32_t>(sid.size()),
                            resp.data(), static_cast<uint32_t>(resp.size()));
        // A renewal may leave key statuses unchanged, in which case the CDM need not call
        // OnSessionKeysChange again; use the last known count for this session.
        auto keyIt = host_.usableKeys.find(sid);
        usableKeysOut = keyIt != host_.usableKeys.end() ? keyIt->second : 0;
        if (host_.promiseRejected || usableKeysOut <= 0) {
            errOut = host_.lastError.empty() ? "No usable keys" : host_.lastError;
            return false;
        }
        return true;
    }

    void CloseSession(const std::string& sid) {
        std::lock_guard<std::mutex> lk(mu_);
        if (cdm_ && !sid.empty()) {
            cdm_->CloseSession(nextPid_++, sid.c_str(), static_cast<uint32_t>(sid.size()));
            host_.usableKeys.erase(sid);
            host_.messages.DropSession(sid);
        }
    }

    // Neither call takes mu_, so the UI thread never waits for a frame decode.
    void SetMessageSink(SessionMessageHub::Sink sink) { host_.messages.SetSink(std::move(sink)); }
    void SetOutputState(OutputState s) { host_.outputState.store(s, std::memory_order_release); }

    // Video decoder controls (serialized under mu_)
    cdm::Status InitVideoDecoder(int width, int height, int avcProfile, bool isEncrypted) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!cdm_) return cdm::kInitializationError;
        if (videoDecoderActive_) {
            cdm_->DeinitializeDecoder(cdm::kStreamTypeVideo);
            videoDecoderActive_ = false;
        }
        cdm::VideoDecoderConfig_2 cfg{};
        cfg.codec = cdm::kCodecH264;
        switch (avcProfile) {
            case 66:  cfg.profile = cdm::kH264ProfileBaseline; break;
            case 88:  cfg.profile = cdm::kH264ProfileExtended; break;
            case 100: cfg.profile = cdm::kH264ProfileHigh; break;
            case 110: cfg.profile = cdm::kH264ProfileHigh10; break;
            default:  cfg.profile = cdm::kH264ProfileMain; break;
        }
        cfg.format = cdm::kI420;
        cfg.coded_size = {width > 0 ? width : 1920, height > 0 ? height : 1080};
        cfg.extra_data = nullptr;
        cfg.extra_data_size = 0;
        cfg.encryption_scheme = isEncrypted ? cdm::EncryptionScheme::kCenc
                                            : cdm::EncryptionScheme::kUnencrypted;
        cdm::Status st = cdm_->InitializeVideoDecoder(cfg);
        videoDecoderActive_ = (st == cdm::kSuccess);
        return st;
    }

    void ResetVideoDecoder() {
        std::lock_guard<std::mutex> lk(mu_);
        if (cdm_ && videoDecoderActive_) {
            cdm_->ResetDecoder(cdm::kStreamTypeVideo);
        }
    }

    void DeinitVideoDecoder() {
        std::lock_guard<std::mutex> lk(mu_);
        if (cdm_ && videoDecoderActive_) {
            cdm_->DeinitializeDecoder(cdm::kStreamTypeVideo);
            videoDecoderActive_ = false;
        }
    }

    cdm::Status DecryptAndDecode(const cdm::InputBuffer_2& inBuf, WvVideoFrame& outFrame) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!cdm_ || !videoDecoderActive_) return cdm::kInitializationError;
        return cdm_->DecryptAndDecodeFrame(inBuf, &outFrame);
    }

private:
    using TimerClock = std::chrono::steady_clock;

    // Called by the CDM from inside a CDM call (mu_ held). Lock order: mu_ -> timerMu_.
    void ScheduleTimer(int64_t delayMs, void* context) {
        constexpr int64_t kMaxDelayMs = 365LL * 24 * 3600 * 1000;
        const int64_t clampedMs = delayMs <= 0 ? 0 : (delayMs > kMaxDelayMs ? kMaxDelayMs : delayMs);
        const auto due = TimerClock::now() + std::chrono::milliseconds(clampedMs);
        {
            std::lock_guard<std::mutex> lk(timerMu_);
            timers_.emplace(due, context);
        }
        timerCv_.notify_one();
    }

    void TimerLoop() {
        std::unique_lock<std::mutex> lk(timerMu_);
        for (;;) {
            if (timers_.empty()) {
                timerCv_.wait(lk);
                continue;
            }
            const auto due = timers_.begin()->first;
            if (TimerClock::now() < due) {
                timerCv_.wait_until(lk, due);
                continue;
            }
            void* context = timers_.begin()->second;
            timers_.erase(timers_.begin());
            lk.unlock();  // Never hold timerMu_ while taking mu_
            {
                std::lock_guard<std::mutex> cdmLock(mu_);
                if (cdm_) cdm_->TimerExpired(context);
            }
            lk.lock();
        }
    }

    std::mutex timerMu_;
    std::condition_variable timerCv_;
    std::multimap<TimerClock::time_point, void*> timers_;
    bool timerStarted_ = false;

    std::mutex mu_;
    void* wvsHandle_ = nullptr;
    void* cdmHandle_ = nullptr;
    void (*fnInit_)() = nullptr;
    void* (*fnCreate_)(int, const char*, uint32_t, GetCdmHostFunc, void*) = nullptr;
    const char* (*fnVersion_)() = nullptr;
    bool moduleInit_ = false;
    bool videoDecoderActive_ = false;
    uint32_t nextPid_ = 1;
    WvCdmHost host_;
    cdm::ContentDecryptionModule_10* cdm_ = nullptr;
};

}  // namespace wv_hmos
