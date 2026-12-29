// SPDX-License-Identifier: MIT
// HarmonyOS NEXT C++17 Native 1080p Widevine CDM v10 + GLES3 + OHAudio Playback Engine (NAPI)

#include "audio_engine.hpp"
#include "gles_yuv_renderer.hpp"
#include "mp4_cenc_demuxer.hpp"
#include "rcp_fetcher.hpp"
#include "wv_cdm_host.hpp"

#include <napi/native_api.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <iomanip>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace wv_hmos {

// ---------------------------------------------------------------------------
// Small Base64 & JSON helpers for NAPI
// ---------------------------------------------------------------------------
std::string JsonEscape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if (c < 0x20) {
                    o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c) << std::dec;
                } else {
                    o << static_cast<char>(c);
                }
        }
    }
    return o.str();
}

std::string Base64Encode(const uint8_t* data, size_t len) {
    static const char* kTbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back(i + 1 < len ? kTbl[(v >> 6) & 0x3F] : '=');
        out.push_back(i + 2 < len ? kTbl[v & 0x3F] : '=');
    }
    return out;
}

std::vector<uint8_t> Base64Decode(const std::string& in) {
    static const int8_t kDec[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };
    std::vector<uint8_t> out;
    int val = 0, valb = -8;
    for (unsigned char c : in) {
        if (c == '=') break;
        int d = kDec[c];
        if (d < 0) continue;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

std::string GetStr(napi_env env, napi_value v) {
    if (!v) return {};
    size_t len = 0;
    if (napi_get_value_string_utf8(env, v, nullptr, 0, &len) != napi_ok || len > 1024 * 1024) return {};
    std::string out(len, '\0');
    size_t copied = 0;
    napi_get_value_string_utf8(env, v, out.data(), len + 1, &copied);
    out.resize(copied);
    return out;
}

int64_t GetI64(napi_env env, napi_value v, int64_t fallback = 0) {
    if (!v) return fallback;
    int64_t out = fallback;
    return napi_get_value_int64(env, v, &out) == napi_ok ? out : fallback;
}

double GetF64(napi_env env, napi_value v, double fallback = 0.0) {
    if (!v) return fallback;
    double out = fallback;
    return napi_get_value_double(env, v, &out) == napi_ok ? out : fallback;
}

bool GetBool(napi_env env, napi_value v, bool fallback = false) {
    if (!v) return fallback;
    bool out = fallback;
    return napi_get_value_bool(env, v, &out) == napi_ok ? out : fallback;
}

std::string GetPropStr(napi_env env, napi_value obj, const char* key) {
    napi_value v = nullptr;
    if (napi_get_named_property(env, obj, key, &v) != napi_ok || !v) return {};
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok || t != napi_string) return {};
    return GetStr(env, v);
}

int64_t GetPropI64(napi_env env, napi_value obj, const char* key, int64_t fallback = 0) {
    napi_value v = nullptr;
    if (napi_get_named_property(env, obj, key, &v) != napi_ok || !v) return fallback;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok || t != napi_number) return fallback;
    return GetI64(env, v, fallback);
}

double GetPropF64(napi_env env, napi_value obj, const char* key, double fallback = 0.0) {
    napi_value v = nullptr;
    if (napi_get_named_property(env, obj, key, &v) != napi_ok || !v) return fallback;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok || t != napi_number) return fallback;
    return GetF64(env, v, fallback);
}

bool GetPropBool(napi_env env, napi_value obj, const char* key, bool fallback = false) {
    napi_value v = nullptr;
    if (napi_get_named_property(env, obj, key, &v) != napi_ok || !v) return fallback;
    napi_valuetype t = napi_undefined;
    if (napi_typeof(env, v, &t) != napi_ok || t != napi_boolean) return fallback;
    return GetBool(env, v, fallback);
}

napi_value MakeStr(napi_env env, const std::string& s) {
    napi_value v = nullptr;
    napi_create_string_utf8(env, s.c_str(), s.size(), &v);
    return v;
}

uint64_t ParseSurfaceId(const std::string& s) {
    if (s.empty()) return 0;
    char* end = nullptr;
    unsigned long long val = std::strtoull(s.c_str(), &end, 10);
    return (end && end != s.c_str()) ? static_cast<uint64_t>(val) : 0;
}

// ---------------------------------------------------------------------------
// Player Configuration & Multi-Threaded 1080p Widevine Playback Engine
// ---------------------------------------------------------------------------
struct PlayerConfig {
    std::string videoUrl;
    int64_t videoSidxOffset = 0;
    int64_t videoSidxSize = 0;
    int videoWidth = 1920;
    int videoHeight = 1080;

    std::string audioUrl;
    int64_t audioSidxOffset = 0;
    int64_t audioSidxSize = 0;

    uint64_t surfaceId = 0;
    int surfaceWidth = 1280;
    int surfaceHeight = 720;

    double startPositionSec = 0.0;
    bool autoplay = true;
    bool muted = false;
    double audioDelaySec = 0.0;
    std::string userAgent;
    std::string customHeaderName;
    std::string customHeaderValue;
};

struct DecodedFrameItem {
    std::unique_ptr<WvVideoFrame> frame;
    int64_t ptsUs = 0;
    uint64_t gen = 0;
};

struct PrefetchedVideoSegment {
    uint64_t gen = 0;
    int segIndex = 0;
    std::vector<VideoPacket> packets;
};

class PlayerSession : public std::enable_shared_from_this<PlayerSession> {
public:
    explicit PlayerSession(PlayerConfig cfg)
        : cfg_(std::move(cfg)) {
        playing_.store(cfg_.autoplay, std::memory_order_release);
        muted_.store(cfg_.muted, std::memory_order_release);
        audioDelaySec_.store(cfg_.audioDelaySec, std::memory_order_release);
        targetSeekUs_.store(static_cast<int64_t>(std::max(0.0, cfg_.startPositionSec) * 1000000.0),
                            std::memory_order_release);
        positionUs_.store(targetSeekUs_.load(std::memory_order_acquire), std::memory_order_release);
        pendingSurfaceId_ = cfg_.surfaceId;
        pendingSurfaceW_ = cfg_.surfaceWidth;
        pendingSurfaceH_ = cfg_.surfaceHeight;
        surfaceDirty_ = (cfg_.surfaceId != 0);
    }

    ~PlayerSession() {
        StopSync();
    }

    void Start() {
        renderThread_ = std::thread(&PlayerSession::RenderLoop, this);
        videoFetchThread_ = std::thread(&PlayerSession::VideoFetchLoop, this);
        videoDecodeThread_ = std::thread(&PlayerSession::VideoDecodeLoop, this);
        if (!cfg_.audioUrl.empty()) {
            audioThread_ = std::thread(&PlayerSession::AudioLoop, this);
        }
    }

    void SetEventCallback(napi_threadsafe_function tsfn) {
        napi_threadsafe_function old = nullptr;
        {
            std::lock_guard<std::mutex> lk(tsfnMu_);
            old = notifyTsfn_;
            notifyTsfn_ = tsfn;
        }
        if (old) {
            napi_release_threadsafe_function(old, napi_tsfn_abort);
        }
    }

    void ReleaseTsfn() {
        SetEventCallback(nullptr);
    }

    void SetPlaying(bool play) {
        playing_.store(play, std::memory_order_release);
        audioEngine_.SetPlaying(play);
        renderCv_.notify_all();
        NotifyJs();
    }

    void SetMuted(bool muted) {
        muted_.store(muted, std::memory_order_release);
        audioEngine_.SetMuted(muted);
    }

    void SetSpeed(float speed) {
        float clamped = std::max(0.25f, std::min(4.0f, speed));
        speed_.store(clamped, std::memory_order_release);
        audioEngine_.SetSpeed(clamped);
        renderCv_.notify_all();
    }

    void SetAudioDelay(double delaySec) {
        audioDelaySec_.store(delaySec, std::memory_order_release);
        audioEngine_.SetAudioDelaySec(delaySec);
    }

    void SetCoverMode(bool cover) {
        std::lock_guard<std::mutex> lk(surfaceMu_);
        pendingCoverMode_ = cover;
        coverDirty_ = true;
        renderCv_.notify_all();
    }

    void SetSurface(uint64_t surfaceId, int w, int h) {
        std::lock_guard<std::mutex> lk(surfaceMu_);
        pendingSurfaceId_ = surfaceId;
        pendingSurfaceW_ = w;
        pendingSurfaceH_ = h;
        surfaceDirty_ = true;
        renderCv_.notify_all();
    }

    void Seek(double positionSec) {
        int64_t targetUs = static_cast<int64_t>(std::max(0.0, positionSec) * 1000000.0);
        targetSeekUs_.store(targetUs, std::memory_order_release);
        positionUs_.store(targetUs, std::memory_order_release);
        seeking_.store(true, std::memory_order_release);
        const bool wasCompleted = AdvanceVideoGen();
        audioGen_.fetch_add(1, std::memory_order_acq_rel);
        CancelActiveRequests();
        ClearVideoQueues();
        audioEngine_.Flush(targetUs);
        if (wasCompleted) ResumeAudioAfterCompletion();
        WakeAll();
        NotifyJs();
    }

    void SwitchVideoTrack(const std::string& url, int64_t sidxOff, int64_t sidxSz, int w, int h) {
        int64_t curUs = positionUs_.load(std::memory_order_acquire);
        {
            std::lock_guard<std::mutex> lk(trackMu_);
            cfg_.videoUrl = url;
            cfg_.videoSidxOffset = sidxOff;
            cfg_.videoSidxSize = sidxSz;
            cfg_.videoWidth = w > 0 ? w : 1920;
            cfg_.videoHeight = h > 0 ? h : 1080;
            videoTrackDirty_ = true;
        }
        targetSeekUs_.store(curUs, std::memory_order_release);
        seeking_.store(true, std::memory_order_release);
        const bool wasCompleted = AdvanceVideoGen();
        CancelVideoRequest();
        ClearVideoQueues();
        if (wasCompleted) ResumeAudioAfterCompletion();
        WakeAll();
        NotifyJs();
    }

    void SwitchAudioTrack(const std::string& url, int64_t sidxOff, int64_t sidxSz) {
        int64_t curUs = positionUs_.load(std::memory_order_acquire);
        {
            std::lock_guard<std::mutex> lk(trackMu_);
            cfg_.audioUrl = url;
            cfg_.audioSidxOffset = sidxOff;
            cfg_.audioSidxSize = sidxSz;
            audioTrackDirty_ = true;
        }
        audioSeekTargetUs_.store(curUs, std::memory_order_release);
        audioGen_.fetch_add(1, std::memory_order_acq_rel);
        CancelAudioRequest();
        audioEngine_.Flush(curUs);
        WakeAll();
    }

    void RequestStop() {
        stopping_.store(true, std::memory_order_release);
        ReleaseTsfn();
        CancelActiveRequests();
        audioEngine_.SetPlaying(false);
        WakeAll();
    }

    void StopSync() {
        RequestStop();
        if (videoFetchThread_.joinable()) videoFetchThread_.join();
        if (videoDecodeThread_.joinable()) videoDecodeThread_.join();
        if (audioThread_.joinable()) audioThread_.join();
        if (renderThread_.joinable()) renderThread_.join();
        audioEngine_.Shutdown();
        ClearVideoQueues();
    }

    struct PollSnapshot {
        bool started = false;
        bool playing = false;
        bool paused = false;
        bool buffering = false;
        bool seeking = false;
        bool completed = false;
        double positionSec = 0.0;
        double durationSec = 0.0;
        double bufferedSec = 0.0;
        int videoWidth = 0;
        int videoHeight = 0;
        int64_t droppedFrames = 0;
        double decodedFps = 0.0;
        int audioSampleRate = 0;
        int audioChannels = 0;
        int errorCode = 0;
        std::string errorMessage;
    };

    static void TsfnCallJs(napi_env env, napi_value cb, void*, void* data) {
        auto* self = static_cast<PlayerSession*>(data);
        if (self) self->notifyQueued_.store(false, std::memory_order_release);
        if (!env || !cb) return;
        napi_value undef = nullptr;
        napi_get_undefined(env, &undef);
        napi_call_function(env, undef, cb, 0, nullptr, nullptr);
    }

    PollSnapshot Poll() {
        PollSnapshot s;
        s.started = started_.load(std::memory_order_acquire);
        s.playing = playing_.load(std::memory_order_acquire) && s.started && !IsCompleted();
        s.paused = !playing_.load(std::memory_order_acquire);
        s.buffering = buffering_.load(std::memory_order_acquire);
        s.seeking = seeking_.load(std::memory_order_acquire);
        s.completed = IsCompleted();
        s.positionSec = positionUs_.load(std::memory_order_acquire) / 1000000.0;
        s.durationSec = durationUs_.load(std::memory_order_acquire) / 1000000.0;
        s.bufferedSec = bufferedUs_.load(std::memory_order_acquire) / 1000000.0;
        s.videoWidth = renderedW_.load(std::memory_order_acquire);
        s.videoHeight = renderedH_.load(std::memory_order_acquire);
        s.droppedFrames = droppedFrames_.load(std::memory_order_acquire);
        s.decodedFps = decodedFps_.load(std::memory_order_acquire);
        s.audioSampleRate = audioEngine_.GetOutputSampleRate();
        s.audioChannels = audioEngine_.GetOutputChannels();
        s.errorCode = errorCode_.load(std::memory_order_acquire);
        {
            std::lock_guard<std::mutex> lk(errMu_);
            s.errorMessage = errorMsg_;
        }
        return s;
    }

private:
    // EOS / completion are recorded as the video generation they belong to, so a seek or track
    // switch invalidates them at once and stale worker threads cannot re-raise them.
    bool IsCompleted() const {
        return completedGen_.load(std::memory_order_acquire) == videoGen_.load(std::memory_order_acquire);
    }
    bool IsVideoFetchEos() const {
        return videoEosGen_.load(std::memory_order_acquire) == videoGen_.load(std::memory_order_acquire);
    }

    // Starts a new video generation; returns whether playback had completed.
    bool AdvanceVideoGen() {
        std::lock_guard<std::mutex> lk(completionMu_);
        const bool wasCompleted = IsCompleted();
        videoGen_.fetch_add(1, std::memory_order_acq_rel);
        return wasCompleted;
    }

    // Completion pauses the audio engine without touching playing_; undo that on replay.
    void ResumeAudioAfterCompletion() {
        audioEngine_.SetPlaying(playing_.load(std::memory_order_acquire));
    }

    // Render thread: marks the current generation completed once its decoder has drained.
    void CompleteIfDrained() {
        {
            std::lock_guard<std::mutex> lk(completionMu_);
            const uint64_t gen = videoGen_.load(std::memory_order_acquire);
            if (decodeEosGen_.load(std::memory_order_acquire) != gen || IsCompleted()) return;
            completedGen_.store(gen, std::memory_order_release);
            audioEngine_.SetPlaying(false);
        }
        NotifyJs();
    }

    void NotifyJs() {
        if (stopping_.load(std::memory_order_acquire)) return;
        if (notifyQueued_.exchange(true, std::memory_order_acq_rel)) return;
        std::lock_guard<std::mutex> lk(tsfnMu_);
        if (!notifyTsfn_) {
            notifyQueued_.store(false, std::memory_order_release);
            return;
        }
        if (napi_call_threadsafe_function(notifyTsfn_, this, napi_tsfn_nonblocking) != napi_ok) {
            notifyQueued_.store(false, std::memory_order_release);
        }
    }

    void SetError(int code, const std::string& msg) {
        if (errorCode_.load(std::memory_order_acquire) != 0) return;
        {
            std::lock_guard<std::mutex> lk(errMu_);
            errorMsg_ = msg;
        }
        errorCode_.store(code, std::memory_order_release);
        OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag,
            "Player error %{public}d: %{public}s", code, msg.c_str());
        NotifyJs();
    }

    void CancelVideoRequest() {
        Rcp_Request* r = nullptr;
        {
            std::lock_guard<std::mutex> lk(videoReqMu_);
            r = activeVideoReq_;
        }
        if (r) RcpFetcher::Instance().CancelRequest(r);
    }

    void CancelAudioRequest() {
        Rcp_Request* r = nullptr;
        {
            std::lock_guard<std::mutex> lk(audioReqMu_);
            r = activeAudioReq_;
        }
        if (r) RcpFetcher::Instance().CancelRequest(r);
    }

    void CancelActiveRequests() {
        CancelVideoRequest();
        CancelAudioRequest();
    }

    void ClearVideoQueues() {
        {
            std::lock_guard<std::mutex> lk(segMu_);
            segQueue_.clear();
        }
        {
            std::lock_guard<std::mutex> lk(frameMu_);
            frameQueue_.clear();
        }
    }

    void WakeAll() {
        segCv_.notify_all();
        frameCv_.notify_all();
        renderCv_.notify_all();
    }

    // -----------------------------------------------------------------------
    // Video Segment Fetcher Thread (keeps 2 segments prefetched via librcp_c)
    // -----------------------------------------------------------------------
    void VideoFetchLoop() {
        VideoInitInfo vInit;
        bool initLoaded = false;
        uint64_t curGen = 0;
        int nextSegIdx = 0;

        while (!stopping_.load(std::memory_order_acquire)) {
            uint64_t latestGen = videoGen_.load(std::memory_order_acquire);
            bool needTrackReload = false;
            std::string url, ua, hdrName, hdrVal;
            int64_t sidxOff = 0, sidxSz = 0;
            {
                std::lock_guard<std::mutex> lk(trackMu_);
                url = cfg_.videoUrl;
                sidxOff = cfg_.videoSidxOffset;
                sidxSz = cfg_.videoSidxSize;
                ua = cfg_.userAgent;
                hdrName = cfg_.customHeaderName;
                hdrVal = cfg_.customHeaderValue;
                if (videoTrackDirty_) {
                    needTrackReload = true;
                    videoTrackDirty_ = false;
                }
            }

            if (!initLoaded || needTrackReload) {
                int64_t initEnd = (sidxOff > 0 && sidxSz > 0) ? (sidxOff + sidxSz - 1) : 32767;
                auto res = RcpFetcher::Instance().FetchRange(url, 0, initEnd, ua, hdrName, hdrVal,
                                                             &stopping_, &videoReqMu_, &activeVideoReq_);
                if (stopping_.load(std::memory_order_acquire)) break;
                if (!res.ok()) {
                    SetError(res.statusCode ? -res.statusCode : -101,
                             "Video init fetch failed status=" + std::to_string(res.statusCode));
                    return;
                }
                if (!ParseVideoInit(res.data, vInit)) {
                    SetError(-102, "Failed to parse video init/sidx/avcC");
                    return;
                }
                {
                    std::lock_guard<std::mutex> lk(initMu_);
                    videoInit_ = vInit;
                    videoInitReady_ = true;
                }
                if (vInit.totalDurationUs > 0) {
                    durationUs_.store(vInit.totalDurationUs, std::memory_order_release);
                }
                initLoaded = true;
                curGen = videoGen_.load(std::memory_order_acquire);
                nextSegIdx = FindSegmentForTimeUs(vInit.segments, targetSeekUs_.load(std::memory_order_acquire));
                if (nextSegIdx < 0) nextSegIdx = 0;
                segCv_.notify_all();
                NotifyJs();
                OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
                    "VideoInit parsed: segs=%{public}zu dur=%{public}.1fs ts=%{public}u prof=%{public}d editOff=%{public}lldms",
                    vInit.segments.size(), vInit.totalDurationUs / 1e6, vInit.timescale, vInit.avcProfile,
                    static_cast<long long>(vInit.ptsOffsetUs / 1000));
            }

            if (latestGen != curGen) {
                curGen = latestGen;
                nextSegIdx = FindSegmentForTimeUs(vInit.segments, targetSeekUs_.load(std::memory_order_acquire));
                if (nextSegIdx < 0) nextSegIdx = 0;
            }

            if (nextSegIdx >= static_cast<int>(vInit.segments.size())) {
                videoEosGen_.store(curGen, std::memory_order_release);
                segCv_.notify_all();
                std::unique_lock<std::mutex> lk(segMu_);
                segCv_.wait_for(lk, std::chrono::milliseconds(100), [&] {
                    return stopping_.load(std::memory_order_acquire) ||
                           videoGen_.load(std::memory_order_acquire) != curGen;
                });
                continue;
            }

            // Backpressure: buffer at most 2 upcoming video segments in memory
            {
                std::unique_lock<std::mutex> lk(segMu_);
                segCv_.wait(lk, [&] {
                    return stopping_.load(std::memory_order_acquire) ||
                           videoGen_.load(std::memory_order_acquire) != curGen ||
                           segQueue_.size() < 2;
                });
                if (stopping_.load(std::memory_order_acquire)) break;
                if (videoGen_.load(std::memory_order_acquire) != curGen) continue;
            }

            const auto& seg = vInit.segments[static_cast<size_t>(nextSegIdx)];
            auto res = RcpFetcher::Instance().FetchRange(url, seg.byteStart, seg.byteStart + seg.byteSize - 1,
                                                         ua, hdrName, hdrVal, &stopping_, &videoReqMu_, &activeVideoReq_);
            if (stopping_.load(std::memory_order_acquire)) break;
            if (videoGen_.load(std::memory_order_acquire) != curGen) continue;
            if (!res.ok()) {
                SetError(res.statusCode ? -res.statusCode : -103,
                         "Video segment #" + std::to_string(nextSegIdx) + " fetch failed status=" +
                         std::to_string(res.statusCode));
                return;
            }

            auto pkts = ParseVideoSegment(res.data, vInit);
            if (!pkts.empty()) {
                bufferedUs_.store(seg.startTimeUs + seg.durationUs, std::memory_order_release);
                PrefetchedVideoSegment item;
                item.gen = curGen;
                item.segIndex = nextSegIdx;
                item.packets = std::move(pkts);
                {
                    std::lock_guard<std::mutex> lk(segMu_);
                    if (videoGen_.load(std::memory_order_acquire) == curGen) {
                        segQueue_.push_back(std::move(item));
                    }
                }
                segCv_.notify_all();
            }
            nextSegIdx++;
        }
    }

    // -----------------------------------------------------------------------
    // Video Decode Thread (Widevine CDM v10 DecryptAndDecodeFrame)
    // -----------------------------------------------------------------------
    void VideoDecodeLoop() {
        bool decoderReady = false;
        int curProfile = -1;
        int curW = 0, curH = 0;
        uint64_t curGen = 0;
        int64_t skipBeforeUs = 0;
        int framesInWindow = 0;
        auto fpsWindowStart = std::chrono::steady_clock::now();

        while (!stopping_.load(std::memory_order_acquire)) {
            PrefetchedVideoSegment seg;
            {
                std::unique_lock<std::mutex> lk(segMu_);
                if (segQueue_.empty()) {
                    const uint64_t eosGen = videoGen_.load(std::memory_order_acquire);
                    if (videoEosGen_.load(std::memory_order_acquire) == eosGen) {
                        if (decodeEosGen_.load(std::memory_order_acquire) != eosGen) {
                            // Drain remaining frames from CDM decoder once per generation on EOS
                            lk.unlock();
                            if (decoderReady) {
                                for (int d = 0; d < 24 && !stopping_.load(std::memory_order_acquire); ++d) {
                                    cdm::InputBuffer_2 eos{};
                                    eos.data = nullptr;
                                    eos.data_size = 0;
                                    eos.encryption_scheme = cdm::EncryptionScheme::kUnencrypted;
                                    auto vf = std::make_unique<WvVideoFrame>();
                                    if (WvCdmManager::Instance().DecryptAndDecode(eos, *vf) == cdm::kSuccess) {
                                        PushDecodedFrame(std::move(vf), curGen);
                                    } else {
                                        break;
                                    }
                                }
                            }
                            decodeEosGen_.store(eosGen, std::memory_order_release);
                            renderCv_.notify_all();
                            lk.lock();
                        }
                        segCv_.wait_for(lk, std::chrono::milliseconds(100), [&] {
                            return stopping_.load(std::memory_order_acquire) ||
                                   !segQueue_.empty() ||
                                   videoGen_.load(std::memory_order_acquire) != eosGen;
                        });
                        continue;
                    }
                    buffering_.store(true, std::memory_order_release);
                    segCv_.wait(lk, [&] {
                        return stopping_.load(std::memory_order_acquire) ||
                               !segQueue_.empty() ||
                               IsVideoFetchEos();
                    });
                    if (stopping_.load(std::memory_order_acquire)) break;
                    if (segQueue_.empty()) continue;
                }
                seg = std::move(segQueue_.front());
                segQueue_.pop_front();
                buffering_.store(false, std::memory_order_release);
            }
            segCv_.notify_all();

            uint64_t latestGen = videoGen_.load(std::memory_order_acquire);
            if (seg.gen != latestGen) continue;

            VideoInitInfo vInitCopy;
            int cfgW = 1920, cfgH = 1080;
            {
                std::lock_guard<std::mutex> lk(initMu_);
                vInitCopy = videoInit_;
            }
            {
                std::lock_guard<std::mutex> lk(trackMu_);
                cfgW = cfg_.videoWidth;
                cfgH = cfg_.videoHeight;
            }

            if (!decoderReady || vInitCopy.avcProfile != curProfile || cfgW != curW || cfgH != curH) {
                cdm::Status st = WvCdmManager::Instance().InitVideoDecoder(
                    cfgW, cfgH, vInitCopy.avcProfile, vInitCopy.isEncrypted);
                if (st != cdm::kSuccess) {
                    SetError(-201, "CDM InitializeVideoDecoder failed status=" + std::to_string(static_cast<int>(st)));
                    return;
                }
                decoderReady = true;
                curProfile = vInitCopy.avcProfile;
                curW = cfgW;
                curH = cfgH;
                curGen = seg.gen;
                skipBeforeUs = targetSeekUs_.load(std::memory_order_acquire);
            } else if (seg.gen != curGen) {
                WvCdmManager::Instance().ResetVideoDecoder();
                curGen = seg.gen;
                skipBeforeUs = targetSeekUs_.load(std::memory_order_acquire);
            }

            for (const auto& pkt : seg.packets) {
                if (stopping_.load(std::memory_order_acquire)) break;
                if (videoGen_.load(std::memory_order_acquire) != curGen) break;

                // Backpressure: keep at most 5 decoded 1080p YUV frames queued (~15.5 MB max)
                {
                    std::unique_lock<std::mutex> lk(frameMu_);
                    frameCv_.wait(lk, [&] {
                        return stopping_.load(std::memory_order_acquire) ||
                               videoGen_.load(std::memory_order_acquire) != curGen ||
                               frameQueue_.size() < 5;
                    });
                    if (stopping_.load(std::memory_order_acquire) ||
                        videoGen_.load(std::memory_order_acquire) != curGen) {
                        break;
                    }
                }

                cdm::InputBuffer_2 inBuf{};
                inBuf.data = pkt.annexBData.data();
                inBuf.data_size = static_cast<uint32_t>(pkt.annexBData.size());
                inBuf.encryption_scheme = pkt.isEncrypted ? cdm::EncryptionScheme::kCenc
                                                          : cdm::EncryptionScheme::kUnencrypted;
                inBuf.key_id = pkt.kid.empty() ? nullptr : pkt.kid.data();
                inBuf.key_id_size = static_cast<uint32_t>(pkt.kid.size());
                inBuf.iv = pkt.iv.empty() ? nullptr : pkt.iv.data();
                inBuf.iv_size = static_cast<uint32_t>(pkt.iv.size());
                inBuf.subsamples = pkt.subsamples.empty() ? nullptr : pkt.subsamples.data();
                inBuf.num_subsamples = static_cast<uint32_t>(pkt.subsamples.size());
                inBuf.pattern = {0, 0};
                inBuf.timestamp = pkt.ptsUs;

                auto vf = std::make_unique<WvVideoFrame>();
                cdm::Status st = WvCdmManager::Instance().DecryptAndDecode(inBuf, *vf);
                if (st == cdm::kSuccess) {
                    framesInWindow++;
                    auto now = std::chrono::steady_clock::now();
                    double dtMs = std::chrono::duration<double, std::milli>(now - fpsWindowStart).count();
                    if (dtMs >= 1000.0) {
                        decodedFps_.store(framesInWindow * 1000.0 / dtMs, std::memory_order_release);
                        framesInWindow = 0;
                        fpsWindowStart = now;
                    }
                    // Skip pre-seek frames cleanly for frame-accurate seeking
                    if (skipBeforeUs > 0 && vf->Timestamp() + 40000 < skipBeforeUs) {
                        continue;
                    }
                    skipBeforeUs = 0;
                    PushDecodedFrame(std::move(vf), curGen);
                } else if (st == cdm::kNeedMoreData) {
                    continue;
                } else {
                    SetError(-202, "CDM DecryptAndDecodeFrame failed status=" + std::to_string(static_cast<int>(st)));
                    return;
                }
            }
        }
        if (decoderReady) {
            WvCdmManager::Instance().DeinitVideoDecoder();
        }
    }

    void PushDecodedFrame(std::unique_ptr<WvVideoFrame> vf, uint64_t gen) {
        if (!vf) return;
        DecodedFrameItem item;
        item.ptsUs = vf->Timestamp();
        item.frame = std::move(vf);
        item.gen = gen;
        {
            std::lock_guard<std::mutex> lk(frameMu_);
            if (videoGen_.load(std::memory_order_acquire) != gen) return;
            frameQueue_.push_back(std::move(item));
        }
        renderCv_.notify_all();
    }

    // -----------------------------------------------------------------------
    // Audio Thread (Clear fMP4 AAC-LC / HE-AAC -> OH_AudioCodec -> OHAudio)
    // -----------------------------------------------------------------------
    void AudioLoop() {
        AudioInitInfo aInit;
        bool initLoaded = false;
        uint64_t curGen = 0;
        int nextSegIdx = 0;
        int64_t skipBeforeUs = 0;

        while (!stopping_.load(std::memory_order_acquire)) {
            uint64_t latestGen = audioGen_.load(std::memory_order_acquire);
            bool needTrackReload = false;
            std::string url, ua, hdrName, hdrVal;
            int64_t sidxOff = 0, sidxSz = 0;
            {
                std::lock_guard<std::mutex> lk(trackMu_);
                url = cfg_.audioUrl;
                sidxOff = cfg_.audioSidxOffset;
                sidxSz = cfg_.audioSidxSize;
                ua = cfg_.userAgent;
                hdrName = cfg_.customHeaderName;
                hdrVal = cfg_.customHeaderValue;
                if (audioTrackDirty_) {
                    needTrackReload = true;
                    audioTrackDirty_ = false;
                }
            }
            if (url.empty()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }

            if (!initLoaded || needTrackReload) {
                int64_t initEnd = (sidxOff > 0 && sidxSz > 0) ? (sidxOff + sidxSz - 1) : 32767;
                auto res = RcpFetcher::Instance().FetchRange(url, 0, initEnd, ua, hdrName, hdrVal,
                                                             &stopping_, &audioReqMu_, &activeAudioReq_);
                if (stopping_.load(std::memory_order_acquire)) break;
                if (!res.ok() || !ParseAudioInit(res.data, aInit)) {
                    OH_LOG_Print(LOG_APP, LOG_WARN, kLogDomain, kLogTag,
                        "Audio init unavailable (status=%{public}d); continuing video-only", res.statusCode);
                    return;
                }
                OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
                    "AudioInit parsed: sr=%{public}d ch=%{public}d ts=%{public}u asc=%{public}zu enc=%{public}d segs=%{public}zu editOff=%{public}lldms",
                    aInit.sampleRate, aInit.channelCount, aInit.timescale,
                    aInit.audioSpecificConfig.size(), aInit.isEncrypted ? 1 : 0, aInit.segments.size(),
                    static_cast<long long>(aInit.ptsOffsetUs / 1000));
                if (!audioEngine_.Init(aInit.sampleRate, aInit.channelCount, aInit.audioSpecificConfig)) {
                    OH_LOG_Print(LOG_APP, LOG_WARN, kLogDomain, kLogTag,
                        "AudioEngine Init failed; continuing video-only");
                    return;
                }
                audioEngine_.SetMuted(muted_.load(std::memory_order_acquire));
                audioEngine_.SetSpeed(speed_.load(std::memory_order_acquire));
                audioEngine_.SetAudioDelaySec(audioDelaySec_.load(std::memory_order_acquire));
                audioEngine_.SetPlaying(playing_.load(std::memory_order_acquire));
                audioReady_.store(true, std::memory_order_release);

                initLoaded = true;
                curGen = audioGen_.load(std::memory_order_acquire);
                int64_t seekTarget = needTrackReload ? audioSeekTargetUs_.load(std::memory_order_acquire)
                                                     : targetSeekUs_.load(std::memory_order_acquire);
                skipBeforeUs = seekTarget;
                nextSegIdx = FindSegmentForTimeUs(aInit.segments, seekTarget);
                if (nextSegIdx < 0) nextSegIdx = 0;
            }

            if (latestGen != curGen) {
                curGen = latestGen;
                int64_t seekTarget = targetSeekUs_.load(std::memory_order_acquire);
                skipBeforeUs = seekTarget;
                nextSegIdx = FindSegmentForTimeUs(aInit.segments, seekTarget);
                if (nextSegIdx < 0) nextSegIdx = 0;
            }

            if (nextSegIdx >= static_cast<int>(aInit.segments.size())) {
                std::this_thread::sleep_for(std::chrono::milliseconds(60));
                continue;
            }

            const auto& seg = aInit.segments[static_cast<size_t>(nextSegIdx)];
            auto res = RcpFetcher::Instance().FetchRange(url, seg.byteStart, seg.byteStart + seg.byteSize - 1,
                                                         ua, hdrName, hdrVal, &stopping_, &audioReqMu_, &activeAudioReq_);
            if (stopping_.load(std::memory_order_acquire)) break;
            if (audioGen_.load(std::memory_order_acquire) != curGen) continue;
            if (!res.ok()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                continue;
            }

            auto pkts = ParseAudioSegment(res.data, aInit);
            for (const auto& pkt : pkts) {
                if (stopping_.load(std::memory_order_acquire)) break;
                if (audioGen_.load(std::memory_order_acquire) != curGen) break;
                if (skipBeforeUs > 0 && pkt.ptsUs + pkt.durationUs < skipBeforeUs) {
                    continue;
                }
                skipBeforeUs = 0;
                audioEngine_.FeedPacket(pkt.data.data(), pkt.data.size(), pkt.ptsUs, stopping_);
            }
            nextSegIdx++;
        }
    }

    // -----------------------------------------------------------------------
    // Render Thread (Exclusive EGL/GLES3 owner + Audio Master Clock A/V Sync)
    // -----------------------------------------------------------------------
    void RenderLoop() {
        GlesYuvRenderer renderer;
        uint64_t attachedSurfaceId = 0;
        bool wallClockAnchored = false;
        int64_t wallAnchorPtsUs = 0;
        auto wallAnchorTp = std::chrono::steady_clock::now();
        uint64_t lastRenderedGen = UINT64_MAX;

        while (!stopping_.load(std::memory_order_acquire)) {
            // Apply pending surface / fit-mode updates exclusively on the EGL thread
            {
                std::lock_guard<std::mutex> lk(surfaceMu_);
                if (coverDirty_) {
                    renderer.SetCoverMode(pendingCoverMode_);
                    coverDirty_ = false;
                }
                if (surfaceDirty_) {
                    uint64_t nextSid = pendingSurfaceId_;
                    int w = pendingSurfaceW_;
                    int h = pendingSurfaceH_;
                    surfaceDirty_ = false;
                    if (nextSid == 0) {
                        renderer.Detach();
                        attachedSurfaceId = 0;
                    } else if (nextSid == attachedSurfaceId && renderer.IsReady()) {
                        renderer.Resize(w, h);
                    } else {
                        if (renderer.Attach(nextSid, w, h)) {
                            attachedSurfaceId = nextSid;
                        } else {
                            attachedSurfaceId = 0;
                        }
                    }
                }
            }

            DecodedFrameItem item;
            bool hasFrame = false;
            size_t remainingFrames = 0;
            {
                std::unique_lock<std::mutex> lk(frameMu_);
                if (!frameQueue_.empty()) {
                    bool isFirstAfterSeek = (frameQueue_.front().gen != lastRenderedGen);
                    if (playing_.load(std::memory_order_acquire) || isFirstAfterSeek) {
                        item = std::move(frameQueue_.front());
                        frameQueue_.pop_front();
                        remainingFrames = frameQueue_.size();
                        hasFrame = true;
                    }
                }
            }

            if (!hasFrame) {
                if (started_.load(std::memory_order_acquire)) CompleteIfDrained();
                std::unique_lock<std::mutex> lk(renderMu_);
                renderCv_.wait_for(lk, std::chrono::milliseconds(15), [&] {
                    if (stopping_.load(std::memory_order_acquire)) return true;
                    {
                        std::lock_guard<std::mutex> slk(surfaceMu_);
                        if (surfaceDirty_ || coverDirty_) return true;
                    }
                    std::lock_guard<std::mutex> flk(frameMu_);
                    return !frameQueue_.empty() &&
                           (playing_.load(std::memory_order_acquire) || frameQueue_.front().gen != lastRenderedGen);
                });
                continue;
            }
            frameCv_.notify_one();

            bool isSeekPreview = (item.gen != lastRenderedGen);
            if (isSeekPreview) {
                wallClockAnchored = false;
            }

            // Pace frame presentation against Master Clock (when playing and not the first seek preview frame)
            if (playing_.load(std::memory_order_acquire) && !isSeekPreview) {
                for (;;) {
                    if (stopping_.load(std::memory_order_acquire) ||
                        videoGen_.load(std::memory_order_acquire) != item.gen ||
                        !playing_.load(std::memory_order_acquire)) {
                        break;
                    }
                    int64_t masterUs = 0;
                    bool haveAudioClock = audioReady_.load(std::memory_order_acquire) &&
                                          audioEngine_.GetMasterClockUs(masterUs);
                    if (!haveAudioClock) {
                        auto now = std::chrono::steady_clock::now();
                        if (!wallClockAnchored) {
                            wallClockAnchored = true;
                            wallAnchorPtsUs = item.ptsUs;
                            wallAnchorTp = now;
                        }
                        auto elapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(now - wallAnchorTp).count();
                        masterUs = wallAnchorPtsUs + static_cast<int64_t>(elapsedUs * speed_.load(std::memory_order_acquire));
                    } else {
                        wallClockAnchored = false;
                    }

                    int64_t diffUs = item.ptsUs - masterUs;
                    if (diffUs > 3000) {
                        int64_t sleepUs = std::min<int64_t>(diffUs - 1000, 15000);
                        std::unique_lock<std::mutex> lk(renderMu_);
                        renderCv_.wait_for(lk, std::chrono::microseconds(sleepUs), [&] {
                            return stopping_.load(std::memory_order_acquire) ||
                                   videoGen_.load(std::memory_order_acquire) != item.gen ||
                                   !playing_.load(std::memory_order_acquire);
                        });
                        continue;
                    }
                    if (diffUs < -60000 && remainingFrames > 0) {
                        // Drop late frame to keep lip-sync crisp
                        droppedFrames_.fetch_add(1, std::memory_order_relaxed);
                        item.frame.reset();
                    }
                    break;
                }
            }

            if (item.frame && renderer.IsReady()) {
                cdm::Size sz = item.frame->Size();
                renderedW_.store(sz.width, std::memory_order_release);
                renderedH_.store(sz.height, std::memory_order_release);
                renderer.RenderFrame(*item.frame);
                lastRenderedGen = item.gen;
                positionUs_.store(item.ptsUs, std::memory_order_release);
                bool wasStarted = started_.exchange(true, std::memory_order_acq_rel);
                bool wasSeeking = seeking_.exchange(false, std::memory_order_acq_rel);
                if (!wasStarted || wasSeeking) {
                    NotifyJs();
                }
            } else if (item.frame) {
                // Background audio-only playback (no surface attached): still advance timeline
                lastRenderedGen = item.gen;
                positionUs_.store(item.ptsUs, std::memory_order_release);
                started_.store(true, std::memory_order_release);
                seeking_.store(false, std::memory_order_release);
            }
        }
        renderer.Detach();
    }

    PlayerConfig cfg_;
    std::mutex trackMu_;
    bool videoTrackDirty_ = false;
    bool audioTrackDirty_ = false;

    std::mutex initMu_;
    VideoInitInfo videoInit_;
    bool videoInitReady_ = false;

    std::atomic<bool> stopping_{false};
    std::atomic<bool> playing_{true};
    std::atomic<bool> muted_{false};
    std::atomic<float> speed_{1.0f};
    std::atomic<double> audioDelaySec_{0.0};
    std::atomic<bool> started_{false};
    std::atomic<bool> buffering_{true};
    std::atomic<bool> seeking_{false};
    std::mutex completionMu_;  // Serializes generation changes with completion
    std::atomic<uint64_t> completedGen_{0};
    std::atomic<uint64_t> videoEosGen_{0};
    std::atomic<uint64_t> decodeEosGen_{0};
    std::atomic<bool> audioReady_{false};

    std::atomic<uint64_t> videoGen_{1};
    std::atomic<uint64_t> audioGen_{1};
    std::atomic<int64_t> targetSeekUs_{0};
    std::atomic<int64_t> audioSeekTargetUs_{0};
    std::atomic<int64_t> positionUs_{0};
    std::atomic<int64_t> durationUs_{0};
    std::atomic<int64_t> bufferedUs_{0};
    std::atomic<int> renderedW_{0};
    std::atomic<int> renderedH_{0};
    std::atomic<int64_t> droppedFrames_{0};
    std::atomic<double> decodedFps_{0.0};

    std::atomic<int> errorCode_{0};
    std::mutex errMu_;
    std::string errorMsg_;

    std::mutex videoReqMu_;
    Rcp_Request* activeVideoReq_ = nullptr;
    std::mutex audioReqMu_;
    Rcp_Request* activeAudioReq_ = nullptr;

    std::mutex segMu_;
    std::condition_variable segCv_;
    std::deque<PrefetchedVideoSegment> segQueue_;

    std::mutex frameMu_;
    std::condition_variable frameCv_;
    std::deque<DecodedFrameItem> frameQueue_;

    std::mutex surfaceMu_;
    uint64_t pendingSurfaceId_ = 0;
    int pendingSurfaceW_ = 0;
    int pendingSurfaceH_ = 0;
    bool surfaceDirty_ = false;
    bool pendingCoverMode_ = false;
    bool coverDirty_ = false;

    std::mutex renderMu_;
    std::condition_variable renderCv_;

    AudioEngine audioEngine_;

    std::mutex tsfnMu_;
    napi_threadsafe_function notifyTsfn_ = nullptr;
    std::atomic<bool> notifyQueued_{false};

    std::thread videoFetchThread_;
    std::thread videoDecodeThread_;
    std::thread audioThread_;
    std::thread renderThread_;
};

// ---------------------------------------------------------------------------
// Async RetireCoordinator: tears down threads off the ArkTS UI thread
// ---------------------------------------------------------------------------
class RetireCoordinator {
public:
    static RetireCoordinator& Instance() {
        static auto* inst = new RetireCoordinator();
        return *inst;
    }

    void Retire(std::shared_ptr<PlayerSession> p) {
        if (!p) return;
        p->RequestStop();
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!started_) {
                started_ = true;
                std::thread(&RetireCoordinator::Worker, this).detach();
            }
            q_.push_back(std::move(p));
        }
        cv_.notify_one();
    }

private:
    void Worker() {
        for (;;) {
            std::shared_ptr<PlayerSession> p;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this] { return !q_.empty(); });
                p = std::move(q_.front());
                q_.pop_front();
            }
            if (p) p->StopSync();
        }
    }

    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::shared_ptr<PlayerSession>> q_;
    bool started_ = false;
};

std::mutex gPlayersMu;
std::map<int32_t, std::shared_ptr<PlayerSession>> gPlayers;
int32_t gNextPlayerId = 1;

std::shared_ptr<PlayerSession> LookupPlayer(int32_t id) {
    std::lock_guard<std::mutex> lk(gPlayersMu);
    auto it = gPlayers.find(id);
    return it != gPlayers.end() ? it->second : nullptr;
}

// ---------------------------------------------------------------------------
// NAPI Exports: CDM Lifecycle
// ---------------------------------------------------------------------------
napi_value NapiCdmEnsureInitialized(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    std::string dir = argc >= 1 ? GetStr(env, args[0]) : "";
    std::string ver, err;
    bool ok = WvCdmManager::Instance().EnsureInitialized(dir, ver, err);
    std::ostringstream oss;
    oss << "{\"ok\":" << (ok ? "true" : "false")
        << ",\"version\":\"" << JsonEscape(ver)
        << "\",\"error\":\"" << JsonEscape(err) << "\"}";
    return MakeStr(env, oss.str());
}

napi_value NapiCdmSetServerCertificate(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    std::string dir = argc >= 1 ? GetStr(env, args[0]) : "";
    std::vector<uint8_t> cert = Base64Decode(argc >= 2 ? GetStr(env, args[1]) : "");
    std::string err;
    bool ok = WvCdmManager::Instance().SetServerCertificate(dir, cert, err);
    std::ostringstream oss;
    oss << "{\"ok\":" << (ok ? "true" : "false")
        << ",\"error\":\"" << JsonEscape(err) << "\"}";
    return MakeStr(env, oss.str());
}

napi_value NapiCdmCreateSessionAndChallenge(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    std::string dir = argc >= 1 ? GetStr(env, args[0]) : "";
    std::vector<uint8_t> pssh = Base64Decode(argc >= 2 ? GetStr(env, args[1]) : "");
    std::string sid, err;
    std::vector<uint8_t> ch;
    bool ok = WvCdmManager::Instance().CreateSessionAndChallenge(dir, pssh, sid, ch, err);
    std::ostringstream oss;
    oss << "{\"ok\":" << (ok ? "true" : "false")
        << ",\"sessionId\":\"" << JsonEscape(sid)
        << "\",\"challengeB64\":\"" << JsonEscape(Base64Encode(ch.data(), ch.size()))
        << "\",\"challengeBytes\":" << ch.size()
        << ",\"error\":\"" << JsonEscape(err) << "\"}";
    return MakeStr(env, oss.str());
}

napi_value NapiCdmUpdateSession(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value args[3];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    std::string dir = argc >= 1 ? GetStr(env, args[0]) : "";
    std::string sid = argc >= 2 ? GetStr(env, args[1]) : "";
    std::vector<uint8_t> resp = Base64Decode(argc >= 3 ? GetStr(env, args[2]) : "");
    int keys = 0;
    std::string err;
    bool ok = WvCdmManager::Instance().UpdateSession(dir, sid, resp, keys, err);
    std::ostringstream oss;
    oss << "{\"ok\":" << (ok ? "true" : "false")
        << ",\"usableKeys\":" << keys
        << ",\"error\":\"" << JsonEscape(err) << "\"}";
    return MakeStr(env, oss.str());
}

napi_value NapiCdmCloseSession(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    if (argc >= 1) WvCdmManager::Instance().CloseSession(GetStr(env, args[0]));
    napi_value v = nullptr;
    napi_get_boolean(env, true, &v);
    return v;
}

// Payload is owned by the queue entry, so it stays valid whatever happens to the session.
void CdmMessageCallJs(napi_env env, napi_value cb, void*, void* data) {
    std::unique_ptr<SessionMessage> msg(static_cast<SessionMessage*>(data));
    if (!env || !cb || !msg) return;
    napi_value undef = nullptr;
    napi_get_undefined(env, &undef);
    napi_value argv[3] = {MakeStr(env, msg->sessionId), nullptr,
                          MakeStr(env, Base64Encode(msg->bytes.data(), msg->bytes.size()))};
    napi_create_int32(env, static_cast<int32_t>(msg->type), &argv[1]);
    napi_call_function(env, undef, cb, 3, argv, nullptr);
}

napi_value NapiCdmSetMessageCallback(napi_env env, napi_callback_info info) {
    static napi_threadsafe_function current = nullptr;  // JS thread only
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);

    napi_threadsafe_function next = nullptr;
    napi_valuetype t = napi_undefined;
    if (argc >= 1) napi_typeof(env, args[0], &t);
    if (t == napi_function &&
        napi_create_threadsafe_function(env, args[0], nullptr, MakeStr(env, "WidevineCdmMessage"), 0, 1,
                                        nullptr, nullptr, nullptr, &CdmMessageCallJs, &next) != napi_ok) {
        next = nullptr;
    }
    // Swap the sink first: afterwards no CDM thread can still be using the old function.
    if (next) {
        WvCdmManager::Instance().SetMessageSink([next](SessionMessage&& m) {
            auto* payload = new SessionMessage(std::move(m));
            if (napi_call_threadsafe_function(next, payload, napi_tsfn_nonblocking) != napi_ok) {
                delete payload;
            }
        });
    } else {
        WvCdmManager::Instance().SetMessageSink(nullptr);
    }
    if (current) napi_release_threadsafe_function(current, napi_tsfn_release);
    current = next;
    napi_value v = nullptr;
    napi_get_undefined(env, &v);
    return v;
}

napi_value NapiCdmSetOutputState(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    const int64_t raw = argc >= 1 ? GetI64(env, args[0], 0) : 0;
    OutputState state = OutputState::kUnknown;
    if (raw == 1) state = OutputState::kInternalOnly;
    else if (raw == 2) state = OutputState::kExternal;
    WvCdmManager::Instance().SetOutputState(state);
    napi_value v = nullptr;
    napi_get_undefined(env, &v);
    return v;
}

// ---------------------------------------------------------------------------
// NAPI Exports: Playback Engine
// ---------------------------------------------------------------------------
napi_value NapiCreatePlayer(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    int32_t outId = -1;
    if (argc >= 1 && args[0]) {
        PlayerConfig cfg;
        cfg.videoUrl = GetPropStr(env, args[0], "videoUrl");
        cfg.videoSidxOffset = GetPropI64(env, args[0], "videoSidxOffset", 0);
        cfg.videoSidxSize = GetPropI64(env, args[0], "videoSidxSize", 0);
        cfg.videoWidth = static_cast<int>(GetPropI64(env, args[0], "videoWidth", 1920));
        cfg.videoHeight = static_cast<int>(GetPropI64(env, args[0], "videoHeight", 1080));
        cfg.audioUrl = GetPropStr(env, args[0], "audioUrl");
        cfg.audioSidxOffset = GetPropI64(env, args[0], "audioSidxOffset", 0);
        cfg.audioSidxSize = GetPropI64(env, args[0], "audioSidxSize", 0);
        cfg.surfaceId = ParseSurfaceId(GetPropStr(env, args[0], "surfaceId"));
        cfg.surfaceWidth = static_cast<int>(GetPropI64(env, args[0], "surfaceWidth", 1280));
        cfg.surfaceHeight = static_cast<int>(GetPropI64(env, args[0], "surfaceHeight", 720));
        cfg.startPositionSec = GetPropF64(env, args[0], "startPositionSec", 0.0);
        cfg.autoplay = GetPropBool(env, args[0], "autoplay", true);
        cfg.muted = GetPropBool(env, args[0], "muted", false);
        cfg.audioDelaySec = GetPropF64(env, args[0], "audioDelaySec", 0.0);
        cfg.userAgent = GetPropStr(env, args[0], "userAgent");
        cfg.customHeaderName = GetPropStr(env, args[0], "customHeaderName");
        cfg.customHeaderValue = GetPropStr(env, args[0], "customHeaderValue");

        if (!cfg.videoUrl.empty()) {
            // Retire any existing active player (single Widevine CDM decoder instance)
            std::vector<std::shared_ptr<PlayerSession>> toRetire;
            auto player = std::make_shared<PlayerSession>(std::move(cfg));
            {
                std::lock_guard<std::mutex> lk(gPlayersMu);
                for (auto& kv : gPlayers) {
                    toRetire.push_back(std::move(kv.second));
                }
                gPlayers.clear();
                outId = gNextPlayerId++;
                gPlayers[outId] = player;
            }
            for (auto& old : toRetire) {
                RetireCoordinator::Instance().Retire(std::move(old));
            }
            player->Start();
        }
    }
    napi_value res = nullptr;
    napi_create_int32(env, outId, &res);
    return res;
}

napi_value NapiSetEventCallback(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    int32_t id = argc >= 1 ? static_cast<int32_t>(GetI64(env, args[0], -1)) : -1;
    auto p = LookupPlayer(id);
    if (p && argc >= 2) {
        napi_valuetype t = napi_undefined;
        napi_typeof(env, args[1], &t);
        if (t == napi_function) {
            napi_value name = MakeStr(env, "WidevinePlayerEvent");
            napi_threadsafe_function tsfn = nullptr;
            if (napi_create_threadsafe_function(env, args[1], nullptr, name, 4, 1,
                                                nullptr, nullptr, nullptr, &PlayerSession::TsfnCallJs, &tsfn) == napi_ok) {
                p->SetEventCallback(tsfn);
            }
        } else {
            p->ReleaseTsfn();
        }
    }
    napi_value v = nullptr;
    napi_get_undefined(env, &v);
    return v;
}

napi_value NapiPollPlayer(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    int32_t id = argc >= 1 ? static_cast<int32_t>(GetI64(env, args[0], -1)) : -1;
    auto p = LookupPlayer(id);
    PlayerSession::PollSnapshot s = p ? p->Poll() : PlayerSession::PollSnapshot{};

    napi_value obj = nullptr;
    napi_create_object(env, &obj);
    auto setBool = [&](const char* k, bool b) {
        napi_value v; napi_get_boolean(env, b, &v); napi_set_named_property(env, obj, k, v);
    };
    auto setNum = [&](const char* k, double d) {
        napi_value v; napi_create_double(env, d, &v); napi_set_named_property(env, obj, k, v);
    };
    auto setInt = [&](const char* k, int64_t n) {
        napi_value v; napi_create_int64(env, n, &v); napi_set_named_property(env, obj, k, v);
    };
    setBool("started", s.started);
    setBool("playing", s.playing);
    setBool("paused", s.paused);
    setBool("buffering", s.buffering);
    setBool("seeking", s.seeking);
    setBool("completed", s.completed);
    setNum("positionSec", s.positionSec);
    setNum("durationSec", s.durationSec);
    setNum("bufferedSec", s.bufferedSec);
    setInt("videoWidth", s.videoWidth);
    setInt("videoHeight", s.videoHeight);
    setInt("droppedFrames", s.droppedFrames);
    setNum("decodedFps", s.decodedFps);
    setInt("audioSampleRate", s.audioSampleRate);
    setInt("audioChannels", s.audioChannels);
    setInt("errorCode", s.errorCode);
    napi_set_named_property(env, obj, "errorMessage", MakeStr(env, s.errorMessage));
    return obj;
}

napi_value NapiSetPlaying(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 2) p->SetPlaying(GetBool(env, args[1], false));
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiSeek(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 2) p->Seek(GetF64(env, args[1], 0.0));
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiSetSpeed(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 2) p->SetSpeed(static_cast<float>(GetF64(env, args[1], 1.0)));
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiSetMuted(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 2) p->SetMuted(GetBool(env, args[1], false));
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiSetAudioDelay(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 2) p->SetAudioDelay(GetF64(env, args[1], 0.0));
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiSetSurface(napi_env env, napi_callback_info info) {
    size_t argc = 4; napi_value args[4];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 4) {
        p->SetSurface(ParseSurfaceId(GetStr(env, args[1])),
                      static_cast<int>(GetI64(env, args[2], 0)),
                      static_cast<int>(GetI64(env, args[3], 0)));
    }
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiSetVideoFitMode(napi_env env, napi_callback_info info) {
    size_t argc = 2; napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 2) p->SetCoverMode(GetBool(env, args[1], false));
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiSwitchVideoTrack(napi_env env, napi_callback_info info) {
    size_t argc = 6; napi_value args[6];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 6) {
        p->SwitchVideoTrack(GetStr(env, args[1]), GetI64(env, args[2], 0), GetI64(env, args[3], 0),
                            static_cast<int>(GetI64(env, args[4], 1920)),
                            static_cast<int>(GetI64(env, args[5], 1080)));
    }
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiSwitchAudioTrack(napi_env env, napi_callback_info info) {
    size_t argc = 4; napi_value args[4];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    auto p = LookupPlayer(static_cast<int32_t>(GetI64(env, args[0], -1)));
    if (p && argc >= 4) {
        p->SwitchAudioTrack(GetStr(env, args[1]), GetI64(env, args[2], 0), GetI64(env, args[3], 0));
    }
    napi_value v; napi_get_undefined(env, &v); return v;
}

napi_value NapiDestroyPlayer(napi_env env, napi_callback_info info) {
    size_t argc = 1; napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
    int32_t id = argc >= 1 ? static_cast<int32_t>(GetI64(env, args[0], -1)) : -1;
    std::shared_ptr<PlayerSession> p;
    {
        std::lock_guard<std::mutex> lk(gPlayersMu);
        auto it = gPlayers.find(id);
        if (it != gPlayers.end()) {
            p = std::move(it->second);
            gPlayers.erase(it);
        }
    }
    if (p) RetireCoordinator::Instance().Retire(std::move(p));
    napi_value v; napi_get_undefined(env, &v); return v;
}

}  // namespace wv_hmos

EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor desc[] = {
        {"cdmEnsureInitialized", nullptr, wv_hmos::NapiCdmEnsureInitialized, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"cdmSetServerCertificate", nullptr, wv_hmos::NapiCdmSetServerCertificate, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"cdmCreateSessionAndChallenge", nullptr, wv_hmos::NapiCdmCreateSessionAndChallenge, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"cdmUpdateSession", nullptr, wv_hmos::NapiCdmUpdateSession, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"cdmCloseSession", nullptr, wv_hmos::NapiCdmCloseSession, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"cdmSetMessageCallback", nullptr, wv_hmos::NapiCdmSetMessageCallback, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"cdmSetOutputState", nullptr, wv_hmos::NapiCdmSetOutputState, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"createPlayer", nullptr, wv_hmos::NapiCreatePlayer, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"setEventCallback", nullptr, wv_hmos::NapiSetEventCallback, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"pollPlayer", nullptr, wv_hmos::NapiPollPlayer, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"setPlaying", nullptr, wv_hmos::NapiSetPlaying, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"seek", nullptr, wv_hmos::NapiSeek, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"setSpeed", nullptr, wv_hmos::NapiSetSpeed, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"setMuted", nullptr, wv_hmos::NapiSetMuted, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"setAudioDelay", nullptr, wv_hmos::NapiSetAudioDelay, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"setSurface", nullptr, wv_hmos::NapiSetSurface, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"setVideoFitMode", nullptr, wv_hmos::NapiSetVideoFitMode, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"switchVideoTrack", nullptr, wv_hmos::NapiSwitchVideoTrack, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"switchAudioTrack", nullptr, wv_hmos::NapiSwitchAudioTrack, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"destroyPlayer", nullptr, wv_hmos::NapiDestroyPlayer, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}
EXTERN_C_END

static napi_module gWidevinePlayerModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = Init,
    .nm_modname = "widevine_player",
    .nm_priv = nullptr,
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void RegisterWidevinePlayerModule(void) {
    napi_module_register(&gWidevinePlayerModule);
}
