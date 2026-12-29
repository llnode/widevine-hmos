#pragma once
// SPDX-License-Identifier: MIT

#include "rcp_fetcher.hpp"

#include <dlfcn.h>
#include <multimedia/player_framework/native_avbuffer.h>
#include <multimedia/player_framework/native_avcodec_audiocodec.h>
#include <multimedia/player_framework/native_avcodec_base.h>
#include <multimedia/player_framework/native_avformat.h>
#include <ohaudio/native_audiorenderer.h>
#include <ohaudio/native_audiostreambuilder.h>
#include <time.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <vector>

namespace wv_hmos {

// HarmonyOS Native Audio Engine: OH_AudioCodec (AAC-LC / HE-AAC SBR) -> OHAudio (OH_AudioRenderer)
// Also serves as the playback Master Clock with speed & Bluetooth delay compensation.
class AudioEngine {
public:
    AudioEngine() = default;
    ~AudioEngine() { Shutdown(); }

    bool Init(int sampleRate, int channels, const std::vector<uint8_t>& audioSpecificConfig) {
        Shutdown();
        configuredSampleRate_ = sampleRate > 0 ? sampleRate : 48000;
        configuredChannels_ = (channels > 0 && channels <= 8) ? channels : 2;
        outputSampleRate_ = configuredSampleRate_;
        outputChannels_ = configuredChannels_;

        codec_ = OH_AudioCodec_CreateByMime(OH_AVCODEC_MIMETYPE_AUDIO_AAC, false);
        if (!codec_) {
            OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag, "OH_AudioCodec_CreateByMime(AAC) failed");
            return false;
        }

        OH_AVCodecCallback cb{};
        cb.onError = &OnCodecError;
        cb.onStreamChanged = &OnCodecStreamChanged;
        cb.onNeedInputBuffer = &OnCodecNeedInput;
        cb.onNewOutputBuffer = &OnCodecNewOutput;
        if (OH_AudioCodec_RegisterCallback(codec_, cb, this) != AV_ERR_OK) {
            Shutdown();
            return false;
        }

        OH_AVFormat* fmt = OH_AVFormat_Create();
        OH_AVFormat_SetIntValue(fmt, OH_MD_KEY_AUD_SAMPLE_RATE, configuredSampleRate_);
        OH_AVFormat_SetIntValue(fmt, OH_MD_KEY_AUD_CHANNEL_COUNT, configuredChannels_);
        OH_AVFormat_SetIntValue(fmt, OH_MD_KEY_AUDIO_SAMPLE_FORMAT, SAMPLE_S16LE);
        // NOTE: In OpenHarmony FFmpegAACDecoderPlugin::CheckAdts(), value 0 selects "aac_latm"
        // while value 1 selects standard FFmpeg "aac" (which uses OH_MD_KEY_CODEC_CONFIG extradata
        // to decode raw MP4 AAC-LC & HE-AAC SBR frames cleanly).
        OH_AVFormat_SetIntValue(fmt, OH_MD_KEY_AAC_IS_ADTS, 1);
        if (!audioSpecificConfig.empty()) {
            OH_AVFormat_SetBuffer(fmt, OH_MD_KEY_CODEC_CONFIG,
                                  audioSpecificConfig.data(), audioSpecificConfig.size());
        }
        loggedFirstOutput_.store(false, std::memory_order_release);
        loggedFirstRender_.store(false, std::memory_order_release);
        OH_AVErrCode err = OH_AudioCodec_Configure(codec_, fmt);
        OH_AVFormat_Destroy(fmt);
        if (err != AV_ERR_OK) {
            OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag,
                "OH_AudioCodec_Configure failed err=%{public}d sr=%{public}d ch=%{public}d asc=%{public}zu",
                static_cast<int>(err), configuredSampleRate_, configuredChannels_, audioSpecificConfig.size());
            Shutdown();
            return false;
        }
        if (OH_AudioCodec_Prepare(codec_) != AV_ERR_OK || OH_AudioCodec_Start(codec_) != AV_ERR_OK) {
            OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag, "OH_AudioCodec_Prepare/Start failed");
            Shutdown();
            return false;
        }

        // Start OHAudio renderer immediately at initial sampleRate; if HE-AAC SBR doubles
        // output sample rate in OnCodecStreamChanged / first output, transparently rebuild.
        if (!EnsureRenderer(outputSampleRate_, outputChannels_)) {
            Shutdown();
            return false;
        }

        initialized_ = true;
        OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
            "AudioEngine ready sr=%{public}d ch=%{public}d asc=%{public}zu",
            outputSampleRate_.load(), outputChannels_.load(), audioSpecificConfig.size());
        return true;
    }

    // Blocking feed of one compressed AAC frame into OH_AudioCodec (aborts cleanly if cancelFlag set)
    bool FeedPacket(const uint8_t* data, size_t len, int64_t ptsUs, std::atomic<bool>& cancelFlag) {
        if (!initialized_ || !codec_ || !data || len == 0) return false;

        // Backpressure when PCM buffer already holds > 1.2s of audio
        {
            std::unique_lock<std::mutex> lk(pcmMu_);
            pcmCv_.wait(lk, [&] {
                return cancelFlag.load(std::memory_order_acquire) ||
                       flushing_.load(std::memory_order_acquire) ||
                       pcmBufferedBytes_ < MaxPcmBufferBytes();
            });
            if (cancelFlag.load(std::memory_order_acquire) || flushing_.load(std::memory_order_acquire)) {
                return false;
            }
        }

        uint32_t idx = 0;
        OH_AVBuffer* avBuf = nullptr;
        {
            std::unique_lock<std::mutex> lk(inMu_);
            inCv_.wait_for(lk, std::chrono::milliseconds(500), [&] {
                return !inQueue_.empty() || cancelFlag.load(std::memory_order_acquire) ||
                       flushing_.load(std::memory_order_acquire);
            });
            if (inQueue_.empty() || cancelFlag.load(std::memory_order_acquire) ||
                flushing_.load(std::memory_order_acquire)) {
                return false;
            }
            idx = inQueue_.front().index;
            avBuf = inQueue_.front().buf;
            inQueue_.pop_front();
        }

        uint8_t* dst = OH_AVBuffer_GetAddr(avBuf);
        int32_t cap = OH_AVBuffer_GetCapacity(avBuf);
        if (!dst || cap <= 0) return false;
        size_t copyLen = std::min<size_t>(len, static_cast<size_t>(cap));
        std::memcpy(dst, data, copyLen);

        OH_AVCodecBufferAttr attr{};
        attr.pts = ptsUs;
        attr.size = static_cast<int32_t>(copyLen);
        attr.offset = 0;
        attr.flags = AVCODEC_BUFFER_FLAGS_NONE;
        OH_AVBuffer_SetBufferAttr(avBuf, &attr);
        return OH_AudioCodec_PushInputBuffer(codec_, idx) == AV_ERR_OK;
    }

    void SetPlaying(bool play) {
        playing_.store(play, std::memory_order_release);
        std::lock_guard<std::mutex> lk(rendererMu_);
        if (!renderer_) return;
        if (play) {
            OH_AudioStream_Result sr = OH_AudioRenderer_Start(renderer_);
            if (sr != AUDIOSTREAM_SUCCESS) {
                OH_LOG_Print(LOG_APP, LOG_WARN, kLogDomain, kLogTag,
                    "OH_AudioRenderer_Start returned %{public}d", static_cast<int>(sr));
            }
        } else {
            OH_AudioRenderer_Pause(renderer_);
        }
    }

    void SetMuted(bool muted) {
        muted_.store(muted, std::memory_order_release);
        std::lock_guard<std::mutex> lk(rendererMu_);
        if (renderer_) {
            OH_AudioRenderer_SetVolume(renderer_, muted ? 0.0f : 1.0f);
        }
    }

    void SetSpeed(float speed) {
        float clamped = std::max(0.25f, std::min(4.0f, speed));
        speed_.store(clamped, std::memory_order_release);
        std::lock_guard<std::mutex> lk(rendererMu_);
        if (renderer_) {
            OH_AudioRenderer_SetSpeed(renderer_, clamped);
        }
    }

    void SetAudioDelaySec(double delaySec) {
        audioDelayUs_.store(static_cast<int64_t>(delaySec * 1000000.0), std::memory_order_release);
    }

    void Flush(int64_t newStartPtsUs) {
        flushing_.store(true, std::memory_order_release);
        inCv_.notify_all();
        pcmCv_.notify_all();

        {
            std::lock_guard<std::mutex> lk(rendererMu_);
            if (renderer_) {
                OH_AudioRenderer_Pause(renderer_);
                OH_AudioRenderer_Flush(renderer_);
            }
        }
        if (codec_) {
            OH_AudioCodec_Flush(codec_);
            {
                std::lock_guard<std::mutex> lk(inMu_);
                inQueue_.clear();
            }
            OH_AudioCodec_Start(codec_);
        }
        {
            std::lock_guard<std::mutex> lk(pcmMu_);
            pcmQueue_.clear();
            pcmBufferedBytes_ = 0;
            clockValid_ = false;
            clockPtsUs_ = newStartPtsUs;
            clockUpdatedAt_ = std::chrono::steady_clock::now();
            callbackFramesWritten_ = 0;
            anchorValid_ = false;
            anchorFrame_ = 0;
            anchorPtsUs_ = newStartPtsUs;
            loggedHwSync_.store(false, std::memory_order_release);
        }
        flushing_.store(false, std::memory_order_release);
        if (playing_.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lk(rendererMu_);
            if (renderer_) OH_AudioRenderer_Start(renderer_);
        }
        inCv_.notify_all();
        pcmCv_.notify_all();
    }

    // Master Audio Clock in microseconds (uses OHAudio hardware presentation timestamp
    // + HAL latency to compensate AudioServer/HAL ring-buffer delay, plus speed & BT delay).
    // Lock order: rendererMu_ -> pcmMu_ (never reversed).
    bool GetMasterClockUs(int64_t& outUs) {
        const float spd = speed_.load(std::memory_order_acquire);
        const bool isPlaying = playing_.load(std::memory_order_acquire);
        const int64_t btDelayUs = audioDelayUs_.load(std::memory_order_acquire);

        bool haveHwTs = false;
        int64_t hwPos = 0;
        int64_t hwTimeNs = 0;
        int64_t hwExtraLatUs = 0;
        int64_t fallbackTotalLatUs = 120000;
        {
            std::lock_guard<std::mutex> rlk(rendererMu_);
            hwExtraLatUs = hwExtraLatencyUs_;
            fallbackTotalLatUs = fallbackTotalLatencyUs_;
            if (renderer_ && isPlaying) {
                auto fnTsInfo = GetAudioTimestampInfoFn();
                if (fnTsInfo &&
                    fnTsInfo(renderer_, &hwPos, &hwTimeNs) == AUDIOSTREAM_SUCCESS &&
                    hwPos > 0 && hwTimeNs > 0) {
                    haveHwTs = true;
                } else if (OH_AudioRenderer_GetTimestamp(renderer_, CLOCK_MONOTONIC, &hwPos, &hwTimeNs) == AUDIOSTREAM_SUCCESS &&
                           hwPos > 0 && hwTimeNs > 0) {
                    haveHwTs = true;
                }
            }
        }

        std::lock_guard<std::mutex> lk(pcmMu_);
        if (!clockValid_) return false;
        const int sr = outputSampleRate_.load(std::memory_order_acquire);

        if (haveHwTs && anchorValid_ && sr > 0) {
            int64_t framesBehind = anchorFrame_ - hwPos;
            if (framesBehind >= -(sr / 4) && framesBehind <= sr * 2) {
                int64_t nowNs = MonotonicNowNs();
                int64_t elapsedUs = (nowNs - hwTimeNs) / 1000LL;
                elapsedUs = std::max<int64_t>(-50000, std::min<int64_t>(150000, elapsedUs));
                int64_t osBufferedUs = (framesBehind * 1000000LL) / sr;
                int64_t pts = anchorPtsUs_ - osBufferedUs + static_cast<int64_t>(elapsedUs * spd) - hwExtraLatUs;
                if (!loggedHwSync_.exchange(true, std::memory_order_acq_rel)) {
                    OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
                        "AudioEngine HW clock locked: anchorF=%{public}lld hwPos=%{public}lld osBufMs=%{public}lld hwLatMs=%{public}lld btDelayMs=%{public}lld",
                        static_cast<long long>(anchorFrame_), static_cast<long long>(hwPos),
                        static_cast<long long>(osBufferedUs / 1000),
                        static_cast<long long>(hwExtraLatUs / 1000),
                        static_cast<long long>(btDelayUs / 1000));
                }
                outUs = pts - btDelayUs;
                return true;
            }
        }

        int64_t pts = clockPtsUs_;
        if (isPlaying) {
            auto elapsedUs = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - clockUpdatedAt_).count();
            elapsedUs = std::min<int64_t>(elapsedUs, 120000);
            pts += static_cast<int64_t>(elapsedUs * spd);
            pts -= fallbackTotalLatUs;
        }
        outUs = pts - btDelayUs;
        return true;
    }

    int GetOutputSampleRate() const { return outputSampleRate_.load(std::memory_order_acquire); }
    int GetOutputChannels() const { return outputChannels_.load(std::memory_order_acquire); }
    size_t GetBufferedMs() {
        std::lock_guard<std::mutex> lk(pcmMu_);
        int sr = outputSampleRate_.load(std::memory_order_acquire);
        int ch = outputChannels_.load(std::memory_order_acquire);
        int bps = sr * ch * 2;
        return bps > 0 ? (pcmBufferedBytes_ * 1000 / static_cast<size_t>(bps)) : 0;
    }

    void Shutdown() {
        initialized_ = false;
        flushing_.store(true, std::memory_order_release);
        inCv_.notify_all();
        pcmCv_.notify_all();
        {
            std::lock_guard<std::mutex> lk(rendererMu_);
            if (renderer_) {
                OH_AudioRenderer_Stop(renderer_);
                OH_AudioRenderer_Release(renderer_);
                renderer_ = nullptr;
            }
        }
        if (codec_) {
            OH_AudioCodec_Stop(codec_);
            OH_AudioCodec_Destroy(codec_);
            codec_ = nullptr;
        }
        {
            std::lock_guard<std::mutex> lk(inMu_);
            inQueue_.clear();
        }
        {
            std::lock_guard<std::mutex> lk(pcmMu_);
            pcmQueue_.clear();
            pcmBufferedBytes_ = 0;
            clockValid_ = false;
            callbackFramesWritten_ = 0;
            anchorValid_ = false;
            anchorFrame_ = 0;
            anchorPtsUs_ = 0;
        }
        flushing_.store(false, std::memory_order_release);
    }

private:
    struct InputSlot { uint32_t index; OH_AVBuffer* buf; };
    struct PcmChunk {
        int64_t ptsUs = 0;
        std::vector<uint8_t> bytes;
        size_t readOff = 0;
    };

    using FnGetAudioTimestampInfo = OH_AudioStream_Result (*)(OH_AudioRenderer*, int64_t*, int64_t*);
    using FnGetLatency = OH_AudioStream_Result (*)(OH_AudioRenderer*, OH_AudioStream_LatencyType, int32_t*);

    static FnGetAudioTimestampInfo GetAudioTimestampInfoFn() {
        static FnGetAudioTimestampInfo fn = reinterpret_cast<FnGetAudioTimestampInfo>(
            dlsym(RTLD_DEFAULT, "OH_AudioRenderer_GetAudioTimestampInfo"));
        return fn;
    }

    static FnGetLatency GetLatencyFn() {
        static FnGetLatency fn = reinterpret_cast<FnGetLatency>(
            dlsym(RTLD_DEFAULT, "OH_AudioRenderer_GetLatency"));
        return fn;
    }

    static int64_t MonotonicNowNs() {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
    }

    size_t MaxPcmBufferBytes() const {
        int sr = outputSampleRate_.load(std::memory_order_acquire);
        int ch = outputChannels_.load(std::memory_order_acquire);
        return static_cast<size_t>(sr > 0 ? sr : 48000) * static_cast<size_t>(ch > 0 ? ch : 2) * 2 * 12 / 10;
    }

    bool EnsureRenderer(int sampleRate, int channels) {
        std::lock_guard<std::mutex> lk(rendererMu_);
        if (renderer_ && rendererSr_ == sampleRate && rendererCh_ == channels) {
            return true;
        }
        if (renderer_) {
            OH_AudioRenderer_Stop(renderer_);
            OH_AudioRenderer_Release(renderer_);
            renderer_ = nullptr;
        }
        OH_AudioStreamBuilder* builder = nullptr;
        if (OH_AudioStreamBuilder_Create(&builder, AUDIOSTREAM_TYPE_RENDERER) != AUDIOSTREAM_SUCCESS || !builder) {
            return false;
        }
        OH_AudioStreamBuilder_SetSamplingRate(builder, sampleRate);
        OH_AudioStreamBuilder_SetChannelCount(builder, channels);
        OH_AudioStreamBuilder_SetSampleFormat(builder, AUDIOSTREAM_SAMPLE_S16LE);
        OH_AudioStreamBuilder_SetEncodingType(builder, AUDIOSTREAM_ENCODING_TYPE_RAW);
        OH_AudioStreamBuilder_SetRendererInfo(builder, AUDIOSTREAM_USAGE_MOVIE);
        OH_AudioStreamBuilder_SetRendererWriteDataCallback(builder, &OnRendererWriteData, this);

        OH_AudioStream_Result res = OH_AudioStreamBuilder_GenerateRenderer(builder, &renderer_);
        OH_AudioStreamBuilder_Destroy(builder);
        if (res != AUDIOSTREAM_SUCCESS || !renderer_) {
            OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag,
                "GenerateRenderer failed res=%{public}d sr=%{public}d ch=%{public}d",
                static_cast<int>(res), sampleRate, channels);
            renderer_ = nullptr;
            return false;
        }
        rendererSr_ = sampleRate;
        rendererCh_ = channels;
        int32_t hwLatMs = 0;
        int32_t allLatMs = 0;
        auto fnLat = GetLatencyFn();
        if (fnLat &&
            fnLat(renderer_, AUDIOSTREAM_LATENCY_TYPE_HARDWARE, &hwLatMs) == AUDIOSTREAM_SUCCESS &&
            hwLatMs > 0) {
            hwExtraLatencyUs_ = static_cast<int64_t>(std::min(hwLatMs, 60)) * 1000LL;
        } else {
            hwExtraLatencyUs_ = 25000;
        }
        if (fnLat &&
            fnLat(renderer_, AUDIOSTREAM_LATENCY_TYPE_ALL, &allLatMs) == AUDIOSTREAM_SUCCESS &&
            allLatMs > 0) {
            fallbackTotalLatencyUs_ = static_cast<int64_t>(std::max(20, std::min(allLatMs, 260))) * 1000LL;
        } else {
            fallbackTotalLatencyUs_ = 120000;
        }
        {
            std::lock_guard<std::mutex> plk(pcmMu_);
            callbackFramesWritten_ = 0;
            anchorValid_ = false;
            anchorFrame_ = 0;
            loggedHwSync_.store(false, std::memory_order_release);
        }
        OH_AudioRenderer_SetSpeed(renderer_, speed_.load(std::memory_order_acquire));
        OH_AudioRenderer_SetVolume(renderer_, muted_.load(std::memory_order_acquire) ? 0.0f : 1.0f);
        if (playing_.load(std::memory_order_acquire)) {
            OH_AudioStream_Result startRes = OH_AudioRenderer_Start(renderer_);
            OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
                "OH_AudioRenderer started sr=%{public}d ch=%{public}d hwLat=%{public}dms allLat=%{public}dms res=%{public}d",
                sampleRate, channels, hwLatMs, allLatMs, static_cast<int>(startRes));
        }
        return true;
    }

    static void OnCodecError(OH_AVCodec*, int32_t errorCode, void*) {
        OH_LOG_Print(LOG_APP, LOG_ERROR, kLogDomain, kLogTag, "OH_AudioCodec error=%{public}d", errorCode);
    }

    static void OnCodecStreamChanged(OH_AVCodec*, OH_AVFormat* format, void* userData) {
        auto* self = static_cast<AudioEngine*>(userData);
        if (!self || !format) return;
        int32_t sr = 0, ch = 0;
        OH_AVFormat_GetIntValue(format, OH_MD_KEY_AUD_SAMPLE_RATE, &sr);
        OH_AVFormat_GetIntValue(format, OH_MD_KEY_AUD_CHANNEL_COUNT, &ch);
        OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
            "OH_AudioCodec output format changed: sr=%{public}d ch=%{public}d (was %{public}d/%{public}d)",
            sr, ch, self->outputSampleRate_.load(), self->outputChannels_.load());
        if (sr >= 8000 && sr <= 192000 && ch >= 1 && ch <= 8 &&
            (sr != self->outputSampleRate_.load() || ch != self->outputChannels_.load())) {
            self->outputSampleRate_.store(sr, std::memory_order_release);
            self->outputChannels_.store(ch, std::memory_order_release);
            self->EnsureRenderer(sr, ch);
        }
    }

    static void OnCodecNeedInput(OH_AVCodec*, uint32_t index, OH_AVBuffer* buffer, void* userData) {
        auto* self = static_cast<AudioEngine*>(userData);
        if (!self) return;
        {
            std::lock_guard<std::mutex> lk(self->inMu_);
            self->inQueue_.push_back({index, buffer});
        }
        self->inCv_.notify_one();
    }

    static void OnCodecNewOutput(OH_AVCodec* codec, uint32_t index, OH_AVBuffer* buffer, void* userData) {
        auto* self = static_cast<AudioEngine*>(userData);
        if (!self || !buffer) {
            if (codec) OH_AudioCodec_FreeOutputBuffer(codec, index);
            return;
        }
        OH_AVCodecBufferAttr attr{};
        OH_AVBuffer_GetBufferAttr(buffer, &attr);
        uint8_t* ptr = OH_AVBuffer_GetAddr(buffer);
        if (ptr && attr.size > 0 && !self->flushing_.load(std::memory_order_acquire)) {
            if (!self->loggedFirstOutput_.exchange(true, std::memory_order_acq_rel)) {
                int32_t descSr = self->outputSampleRate_.load(std::memory_order_acquire);
                int32_t descCh = self->outputChannels_.load(std::memory_order_acquire);
                OH_AVFormat* outFmt = OH_AudioCodec_GetOutputDescription(codec);
                if (outFmt) {
                    OH_AVFormat_GetIntValue(outFmt, OH_MD_KEY_AUD_SAMPLE_RATE, &descSr);
                    OH_AVFormat_GetIntValue(outFmt, OH_MD_KEY_AUD_CHANNEL_COUNT, &descCh);
                    OH_AVFormat_Destroy(outFmt);
                }
                OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
                    "AudioEngine first PCM decoded: bytes=%{public}d pts=%{public}lld sr=%{public}d ch=%{public}d",
                    attr.size, static_cast<long long>(attr.pts), descSr, descCh);
                if (descSr >= 8000 && descSr <= 192000 && descCh >= 1 && descCh <= 8 &&
                    (descSr != self->outputSampleRate_.load() || descCh != self->outputChannels_.load())) {
                    self->outputSampleRate_.store(descSr, std::memory_order_release);
                    self->outputChannels_.store(descCh, std::memory_order_release);
                    self->EnsureRenderer(descSr, descCh);
                }
            }
            PcmChunk chunk;
            chunk.ptsUs = attr.pts;
            chunk.bytes.assign(ptr + attr.offset, ptr + attr.offset + attr.size);
            {
                std::lock_guard<std::mutex> lk(self->pcmMu_);
                self->pcmBufferedBytes_ += chunk.bytes.size();
                self->pcmQueue_.push_back(std::move(chunk));
            }
        }
        OH_AudioCodec_FreeOutputBuffer(codec, index);
    }

    static OH_AudioData_Callback_Result OnRendererWriteData(OH_AudioRenderer*,
                                                            void* userData,
                                                            void* audioData,
                                                            int32_t audioDataSize) {
        auto* self = static_cast<AudioEngine*>(userData);
        if (!self || !audioData || audioDataSize <= 0) return AUDIO_DATA_CALLBACK_RESULT_INVALID;
        uint8_t* dst = static_cast<uint8_t*>(audioData);
        size_t need = static_cast<size_t>(audioDataSize);
        size_t written = 0;

        {
            std::lock_guard<std::mutex> lk(self->pcmMu_);
            int sr = self->outputSampleRate_.load(std::memory_order_acquire);
            int ch = self->outputChannels_.load(std::memory_order_acquire);
            int bytesPerFrame = (ch > 0 ? ch : 2) * 2;
            int bytesPerSec = (sr > 0 ? sr : 48000) * bytesPerFrame;
            int64_t startPtsUs = 0;
            bool haveStartPts = false;
            while (written < need && !self->pcmQueue_.empty()) {
                auto& front = self->pcmQueue_.front();
                if (!haveStartPts && bytesPerSec > 0) {
                    int64_t offUs = static_cast<int64_t>((static_cast<int64_t>(front.readOff) * 1000000LL) / bytesPerSec);
                    startPtsUs = front.ptsUs + offUs;
                    haveStartPts = true;
                    self->clockPtsUs_ = startPtsUs;
                    self->clockUpdatedAt_ = std::chrono::steady_clock::now();
                    self->clockValid_ = true;
                }
                size_t avail = front.bytes.size() - front.readOff;
                size_t take = std::min(need - written, avail);
                std::memcpy(dst + written, front.bytes.data() + front.readOff, take);
                front.readOff += take;
                written += take;
                self->pcmBufferedBytes_ = self->pcmBufferedBytes_ >= take ? (self->pcmBufferedBytes_ - take) : 0;
                if (front.readOff >= front.bytes.size()) {
                    self->pcmQueue_.pop_front();
                }
            }
            if (haveStartPts && written > 0 && bytesPerFrame > 0 && bytesPerSec > 0) {
                int64_t writtenFrames = static_cast<int64_t>(written / static_cast<size_t>(bytesPerFrame));
                int64_t writtenUs = static_cast<int64_t>((static_cast<int64_t>(written) * 1000000LL) / bytesPerSec);
                self->anchorFrame_ = self->callbackFramesWritten_ + writtenFrames;
                self->anchorPtsUs_ = startPtsUs + writtenUs;
                self->anchorValid_ = true;
            }
            if (bytesPerFrame > 0) {
                self->callbackFramesWritten_ += static_cast<int64_t>(need / static_cast<size_t>(bytesPerFrame));
            }
        }
        if (written > 0 && !self->loggedFirstRender_.exchange(true, std::memory_order_acq_rel)) {
            OH_LOG_Print(LOG_APP, LOG_INFO, kLogDomain, kLogTag,
                "AudioEngine OHAudio active output: wrote=%{public}zu/%{public}zu sr=%{public}d ch=%{public}d",
                written, need, self->outputSampleRate_.load(), self->outputChannels_.load());
        }
        if (written < need) {
            std::memset(dst + written, 0, need - written);
        }
        self->pcmCv_.notify_one();
        return AUDIO_DATA_CALLBACK_RESULT_VALID;
    }

    OH_AVCodec* codec_ = nullptr;
    std::mutex rendererMu_;
    OH_AudioRenderer* renderer_ = nullptr;
    int rendererSr_ = 0;
    int rendererCh_ = 0;
    int64_t hwExtraLatencyUs_ = 25000;
    int64_t fallbackTotalLatencyUs_ = 120000;

    int configuredSampleRate_ = 48000;
    int configuredChannels_ = 2;
    std::atomic<int> outputSampleRate_{48000};
    std::atomic<int> outputChannels_{2};

    std::atomic<bool> initialized_{false};
    std::atomic<bool> playing_{false};
    std::atomic<bool> muted_{false};
    std::atomic<bool> flushing_{false};
    std::atomic<bool> loggedFirstOutput_{false};
    std::atomic<bool> loggedFirstRender_{false};
    std::atomic<bool> loggedHwSync_{false};
    std::atomic<float> speed_{1.0f};
    std::atomic<int64_t> audioDelayUs_{0};

    std::mutex inMu_;
    std::condition_variable inCv_;
    std::deque<InputSlot> inQueue_;

    std::mutex pcmMu_;
    std::condition_variable pcmCv_;
    std::deque<PcmChunk> pcmQueue_;
    size_t pcmBufferedBytes_ = 0;
    bool clockValid_ = false;
    int64_t clockPtsUs_ = 0;
    std::chrono::steady_clock::time_point clockUpdatedAt_{};
    int64_t callbackFramesWritten_ = 0;
    bool anchorValid_ = false;
    int64_t anchorFrame_ = 0;
    int64_t anchorPtsUs_ = 0;
};

}  // namespace wv_hmos
