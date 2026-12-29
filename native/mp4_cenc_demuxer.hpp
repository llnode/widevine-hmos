#pragma once
// SPDX-License-Identifier: MIT

#include "cdm/content_decryption_module.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace wv_hmos {

struct Mp4Box {
    char type[5];
    size_t pos;
    size_t hdrEnd;
    size_t end;
};

struct SidxSegment {
    int64_t byteStart = 0;
    int64_t byteSize = 0;
    int64_t startTimeUs = 0;
    int64_t durationUs = 0;
};

struct VideoInitInfo {
    uint32_t movieTimescale = 1000;
    uint32_t timescale = 24000;
    int64_t emptyEditDelayTicks = 0;
    int64_t editMediaTimeTicks = 0;
    bool hasEditMediaTime = false;
    int64_t ptsOffsetUs = 0;
    int avcProfile = 77;
    int nalLengthSize = 4;
    bool isEncrypted = true;
    int defaultIvSize = 8;
    std::vector<uint8_t> defaultKid;
    std::vector<uint8_t> avcCRaw;
    std::vector<uint8_t> spsPpsAnnexB;
    int64_t totalDurationUs = 0;
    std::vector<SidxSegment> segments;
};

struct AudioInitInfo {
    uint32_t movieTimescale = 1000;
    uint32_t timescale = 48000;
    int64_t emptyEditDelayTicks = 0;
    int64_t editMediaTimeTicks = 0;
    bool hasEditMediaTime = false;
    int64_t ptsOffsetUs = 0;
    int channelCount = 2;
    int sampleRate = 48000;
    bool isEncrypted = false;
    std::vector<uint8_t> audioSpecificConfig;
    int64_t totalDurationUs = 0;
    std::vector<SidxSegment> segments;
};

struct VideoPacket {
    int64_t ptsUs = 0;
    int64_t dtsUs = 0;
    int64_t durationUs = 0;
    bool isSync = false;
    bool isEncrypted = true;
    std::vector<uint8_t> kid;
    std::vector<uint8_t> iv;
    std::vector<cdm::SubsampleEntry> subsamples;
    std::vector<uint8_t> annexBData;
};

struct AudioPacket {
    int64_t ptsUs = 0;
    int64_t durationUs = 0;
    std::vector<uint8_t> data;
};

inline uint16_t ReadBE16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t ReadBE32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline int32_t ReadBEI32(const uint8_t* p) {
    return static_cast<int32_t>(ReadBE32(p));
}

inline uint64_t ReadBE64(const uint8_t* p) {
    return (static_cast<uint64_t>(ReadBE32(p)) << 32) | ReadBE32(p + 4);
}

inline int64_t TicksToUs(int64_t ticks, uint32_t timescale) {
    if (timescale == 0) return 0;
    return static_cast<int64_t>((static_cast<__int128>(ticks) * 1000000) / timescale);
}

inline std::vector<Mp4Box> IterBoxes(const uint8_t* data, size_t start, size_t end) {
    std::vector<Mp4Box> boxes;
    size_t pos = start;
    while (pos + 8 <= end) {
        uint64_t sz = ReadBE32(data + pos);
        size_t hdr = 8;
        if (sz == 1 && pos + 16 <= end) {
            sz = ReadBE64(data + pos + 8);
            hdr = 16;
        } else if (sz == 0) {
            sz = end - pos;
        }
        if (sz < hdr) break;
        size_t boxEnd = (pos + sz > end) ? end : static_cast<size_t>(pos + sz);
        Mp4Box b{};
        std::memcpy(b.type, data + pos + 4, 4);
        b.type[4] = '\0';
        b.pos = pos;
        b.hdrEnd = pos + hdr;
        b.end = boxEnd;
        boxes.push_back(b);
        if (boxEnd <= pos) break;
        pos = boxEnd;
    }
    return boxes;
}

inline bool TypeIs(const Mp4Box& b, const char* fourcc) {
    return std::memcmp(b.type, fourcc, 4) == 0;
}

inline void ParseSidxBox(const uint8_t* data, const Mp4Box& box, std::vector<SidxSegment>& outSegs, int64_t& outDurationUs) {
    outSegs.clear();
    outDurationUs = 0;
    size_t h = box.hdrEnd;
    if (h + 24 > box.end) return;
    uint8_t ver = data[h];
    uint32_t timescale = ReadBE32(data + h + 8);
    if (timescale == 0) timescale = 1000;
    uint64_t ept = 0;
    uint64_t firstOffset = 0;
    size_t off = h + 12;
    if (ver == 0) {
        if (off + 12 > box.end) return;
        ept = ReadBE32(data + off);
        firstOffset = ReadBE32(data + off + 4);
        off += 8;
    } else {
        if (off + 20 > box.end) return;
        ept = ReadBE64(data + off);
        firstOffset = ReadBE64(data + off + 8);
        off += 16;
    }
    off += 2;  // reserved
    uint16_t refCount = ReadBE16(data + off);
    off += 2;

    int64_t byteCursor = static_cast<int64_t>(box.end) + static_cast<int64_t>(firstOffset);
    int64_t timeTicks = static_cast<int64_t>(ept);
    outSegs.reserve(refCount);
    for (uint16_t i = 0; i < refCount && off + 12 <= box.end; ++i) {
        uint32_t refSize = ReadBE32(data + off) & 0x7FFFFFFF;
        uint32_t subDur = ReadBE32(data + off + 4);
        SidxSegment seg;
        seg.byteStart = byteCursor;
        seg.byteSize = static_cast<int64_t>(refSize);
        seg.startTimeUs = TicksToUs(timeTicks, timescale);
        seg.durationUs = TicksToUs(subDur, timescale);
        outSegs.push_back(seg);
        byteCursor += seg.byteSize;
        timeTicks += subDur;
        off += 12;
    }
    if (!outSegs.empty()) {
        outDurationUs = outSegs.back().startTimeUs + outSegs.back().durationUs;
    }
}

inline void ParseAvcC(const uint8_t* raw, size_t len, VideoInitInfo& info) {
    info.avcCRaw.assign(raw, raw + len);
    if (len > 1) info.avcProfile = raw[1];
    if (len > 4) info.nalLengthSize = (raw[4] & 0x03) + 1;
    info.spsPpsAnnexB.clear();
    size_t off = 5;
    static const uint8_t kStart[4] = {0x00, 0x00, 0x00, 0x01};
    if (off < len) {
        int numSps = raw[off++] & 0x1F;
        for (int i = 0; i < numSps && off + 2 <= len; ++i) {
            uint16_t slen = ReadBE16(raw + off);
            off += 2;
            if (off + slen <= len) {
                info.spsPpsAnnexB.insert(info.spsPpsAnnexB.end(), kStart, kStart + 4);
                info.spsPpsAnnexB.insert(info.spsPpsAnnexB.end(), raw + off, raw + off + slen);
                off += slen;
            }
        }
    }
    if (off < len) {
        int numPps = raw[off++];
        for (int i = 0; i < numPps && off + 2 <= len; ++i) {
            uint16_t plen = ReadBE16(raw + off);
            off += 2;
            if (off + plen <= len) {
                info.spsPpsAnnexB.insert(info.spsPpsAnnexB.end(), kStart, kStart + 4);
                info.spsPpsAnnexB.insert(info.spsPpsAnnexB.end(), raw + off, raw + off + plen);
                off += plen;
            }
        }
    }
}

inline void ParseEsdsAudioSpecificConfig(const uint8_t* data, size_t len, std::vector<uint8_t>& outAsc) {
    // FullBox header: 4 bytes version + flags
    size_t off = 4;
    auto readLen = [&](size_t& pos) -> size_t {
        size_t val = 0;
        for (int i = 0; i < 4 && pos < len; ++i) {
            uint8_t b = data[pos++];
            val = (val << 7) | (b & 0x7F);
            if ((b & 0x80) == 0) break;
        }
        return val;
    };
    while (off + 2 < len) {
        uint8_t tag = data[off++];
        size_t sz = readLen(off);
        if (tag == 0x03) {
            // ES_Descriptor
            if (off + 3 > len) break;
            uint8_t flags = data[off + 2];
            off += 3;
            if (flags & 0x80) off += 2;
            if (flags & 0x40) {
                if (off < len) off += 1 + data[off];
            }
            if (flags & 0x20) off += 2;
        } else if (tag == 0x04) {
            // DecoderConfigDescriptor: skip 13 bytes to reach tag 0x05
            if (off + 13 > len) break;
            off += 13;
        } else if (tag == 0x05) {
            // DecSpecificInfoTag -> AudioSpecificConfig
            if (off + sz <= len && sz > 0) {
                outAsc.assign(data + off, data + off + sz);
            }
            return;
        } else {
            if (off + sz > len) break;
            off += sz;
        }
    }
}

inline void ParseElstBox(const uint8_t* data,
                         const Mp4Box& box,
                         int64_t& emptyEditDelayTicks,
                         int64_t& editMediaTimeTicks,
                         bool& hasEditMediaTime) {
    size_t h = box.hdrEnd;
    if (h + 8 > box.end) return;
    uint8_t ver = data[h];
    uint32_t entryCount = ReadBE32(data + h + 4);
    size_t off = h + 8;
    for (uint32_t i = 0; i < entryCount; ++i) {
        int64_t segDur = 0;
        int64_t mediaTime = 0;
        if (ver == 0) {
            if (off + 12 > box.end) break;
            segDur = static_cast<int64_t>(ReadBE32(data + off));
            mediaTime = static_cast<int64_t>(ReadBEI32(data + off + 4));
            off += 12;
        } else {
            if (off + 20 > box.end) break;
            segDur = static_cast<int64_t>(ReadBE64(data + off));
            mediaTime = static_cast<int64_t>(ReadBE64(data + off + 8));
            off += 20;
        }
        if (mediaTime == -1) {
            emptyEditDelayTicks += segDur;
        } else {
            editMediaTimeTicks = mediaTime;
            hasEditMediaTime = true;
            break;
        }
    }
}

inline int64_t ComputeEditPtsOffsetUs(uint32_t movieTimescale,
                                      uint32_t trackTimescale,
                                      int64_t emptyEditDelayTicks,
                                      int64_t editMediaTimeTicks,
                                      bool hasEditMediaTime) {
    int64_t offsetUs = 0;
    if (emptyEditDelayTicks > 0 && movieTimescale > 0) {
        offsetUs += TicksToUs(emptyEditDelayTicks, movieTimescale);
    }
    if (hasEditMediaTime && trackTimescale > 0) {
        offsetUs -= TicksToUs(editMediaTimeTicks, trackTimescale);
    }
    // Sanity guard against malformed edit lists (> 10s shift)
    if (offsetUs > 10000000LL || offsetUs < -10000000LL) return 0;
    return offsetUs;
}

inline void WalkVideoInitBoxes(const uint8_t* data, size_t start, size_t end, VideoInitInfo& info) {
    auto boxes = IterBoxes(data, start, end);
    for (const auto& b : boxes) {
        if (TypeIs(b, "mvhd")) {
            size_t h = b.hdrEnd;
            if (h + 16 <= b.end) {
                uint8_t ver = data[h];
                uint32_t ts = (ver == 0) ? ReadBE32(data + h + 12)
                                         : (h + 24 <= b.end ? ReadBE32(data + h + 20) : 0);
                if (ts > 0) info.movieTimescale = ts;
            }
        } else if (TypeIs(b, "elst")) {
            ParseElstBox(data, b, info.emptyEditDelayTicks, info.editMediaTimeTicks, info.hasEditMediaTime);
        } else if (TypeIs(b, "mdhd")) {
            size_t h = b.hdrEnd;
            if (h + 16 <= b.end) {
                uint8_t ver = data[h];
                uint32_t ts = (ver == 0) ? ReadBE32(data + h + 12)
                                         : (h + 24 <= b.end ? ReadBE32(data + h + 20) : 0);
                if (ts > 0) info.timescale = ts;
            }
        } else if (TypeIs(b, "tenc")) {
            size_t h = b.hdrEnd;
            if (h + 24 <= b.end) {
                info.isEncrypted = (data[h + 6] != 0);
                info.defaultIvSize = data[h + 7] > 0 ? data[h + 7] : 8;
                info.defaultKid.assign(data + h + 8, data + h + 24);
            }
        } else if (TypeIs(b, "avcC")) {
            if (b.end > b.hdrEnd) {
                ParseAvcC(data + b.hdrEnd, b.end - b.hdrEnd, info);
            }
        } else if (TypeIs(b, "sidx")) {
            ParseSidxBox(data, b, info.segments, info.totalDurationUs);
        } else if (TypeIs(b, "moov") || TypeIs(b, "trak") || TypeIs(b, "edts") ||
                   TypeIs(b, "mdia") || TypeIs(b, "minf") || TypeIs(b, "stbl") ||
                   TypeIs(b, "stsd") || TypeIs(b, "encv") || TypeIs(b, "avc1") ||
                   TypeIs(b, "avc3") || TypeIs(b, "sinf") || TypeIs(b, "schi")) {
            size_t sub = b.hdrEnd;
            if (TypeIs(b, "stsd")) sub += 8;
            else if (TypeIs(b, "encv") || TypeIs(b, "avc1") || TypeIs(b, "avc3")) sub += 78;
            if (sub < b.end) {
                WalkVideoInitBoxes(data, sub, b.end, info);
            }
        }
    }
}

inline void WalkAudioInitBoxes(const uint8_t* data, size_t start, size_t end, AudioInitInfo& info) {
    auto boxes = IterBoxes(data, start, end);
    for (const auto& b : boxes) {
        if (TypeIs(b, "mvhd")) {
            size_t h = b.hdrEnd;
            if (h + 16 <= b.end) {
                uint8_t ver = data[h];
                uint32_t ts = (ver == 0) ? ReadBE32(data + h + 12)
                                         : (h + 24 <= b.end ? ReadBE32(data + h + 20) : 0);
                if (ts > 0) info.movieTimescale = ts;
            }
        } else if (TypeIs(b, "elst")) {
            ParseElstBox(data, b, info.emptyEditDelayTicks, info.editMediaTimeTicks, info.hasEditMediaTime);
        } else if (TypeIs(b, "mdhd")) {
            size_t h = b.hdrEnd;
            if (h + 16 <= b.end) {
                uint8_t ver = data[h];
                uint32_t ts = (ver == 0) ? ReadBE32(data + h + 12)
                                         : (h + 24 <= b.end ? ReadBE32(data + h + 20) : 0);
                if (ts > 0) info.timescale = ts;
            }
        } else if (TypeIs(b, "mp4a") || TypeIs(b, "enca")) {
            if (TypeIs(b, "enca")) info.isEncrypted = true;
            if (b.hdrEnd + 28 <= b.end) {
                uint16_t ch = ReadBE16(data + b.hdrEnd + 16);
                uint32_t sr = ReadBE32(data + b.hdrEnd + 24) >> 16;
                if (ch > 0 && ch <= 8) info.channelCount = ch;
                if (sr >= 8000 && sr <= 192000) info.sampleRate = static_cast<int>(sr);
                WalkAudioInitBoxes(data, b.hdrEnd + 28, b.end, info);
            }
        } else if (TypeIs(b, "esds")) {
            if (b.end > b.hdrEnd) {
                ParseEsdsAudioSpecificConfig(data + b.hdrEnd, b.end - b.hdrEnd, info.audioSpecificConfig);
            }
        } else if (TypeIs(b, "sidx")) {
            ParseSidxBox(data, b, info.segments, info.totalDurationUs);
        } else if (TypeIs(b, "moov") || TypeIs(b, "trak") || TypeIs(b, "edts") ||
                   TypeIs(b, "mdia") || TypeIs(b, "minf") || TypeIs(b, "stbl") ||
                   TypeIs(b, "stsd")) {
            size_t sub = b.hdrEnd;
            if (TypeIs(b, "stsd")) sub += 8;
            if (sub < b.end) {
                WalkAudioInitBoxes(data, sub, b.end, info);
            }
        }
    }
}

inline bool ParseVideoInit(const std::vector<uint8_t>& initBytes, VideoInitInfo& out) {
    out = VideoInitInfo{};
    WalkVideoInitBoxes(initBytes.data(), 0, initBytes.size(), out);
    out.ptsOffsetUs = ComputeEditPtsOffsetUs(
        out.movieTimescale, out.timescale, out.emptyEditDelayTicks, out.editMediaTimeTicks, out.hasEditMediaTime);
    return !out.segments.empty() && !out.spsPpsAnnexB.empty();
}

inline bool ParseAudioInit(const std::vector<uint8_t>& initBytes, AudioInitInfo& out) {
    out = AudioInitInfo{};
    WalkAudioInitBoxes(initBytes.data(), 0, initBytes.size(), out);
    out.ptsOffsetUs = ComputeEditPtsOffsetUs(
        out.movieTimescale, out.timescale, out.emptyEditDelayTicks, out.editMediaTimeTicks, out.hasEditMediaTime);
    return !out.segments.empty();
}

inline int FindSegmentForTimeUs(const std::vector<SidxSegment>& segs, int64_t targetUs) {
    if (segs.empty()) return -1;
    if (targetUs <= segs.front().startTimeUs) return 0;
    size_t lo = 0, hi = segs.size() - 1;
    while (lo < hi) {
        size_t mid = lo + (hi - lo + 1) / 2;
        if (segs[mid].startTimeUs <= targetUs) lo = mid;
        else hi = mid - 1;
    }
    return static_cast<int>(lo);
}

inline bool ConvertAvccSampleToAnnexB(const uint8_t* src,
                                      size_t srcLen,
                                      int nalLenSize,
                                      const std::vector<uint8_t>& prependSpsPps,
                                      const std::vector<cdm::SubsampleEntry>& inSubs,
                                      std::vector<uint8_t>& outAnnexB,
                                      std::vector<cdm::SubsampleEntry>& outSubs) {
    outAnnexB.clear();
    outSubs = inSubs;
    if (nalLenSize < 1 || nalLenSize > 4) return false;
    outAnnexB.reserve(srcLen + prependSpsPps.size() + 16);
    if (!prependSpsPps.empty()) {
        outAnnexB.insert(outAnnexB.end(), prependSpsPps.begin(), prependSpsPps.end());
    }
    static const uint8_t kStart[4] = {0x00, 0x00, 0x00, 0x01};
    size_t pos = 0;
    while (pos + static_cast<size_t>(nalLenSize) <= srcLen) {
        uint32_t nalLen = 0;
        for (int i = 0; i < nalLenSize; ++i) {
            nalLen = (nalLen << 8) | src[pos + i];
        }
        pos += static_cast<size_t>(nalLenSize);
        if (nalLen == 0 || pos + nalLen > srcLen) return false;
        outAnnexB.insert(outAnnexB.end(), kStart, kStart + 4);
        outAnnexB.insert(outAnnexB.end(), src + pos, src + pos + nalLen);
        pos += nalLen;
    }
    if (pos != srcLen) return false;
    if (nalLenSize == 4 && !prependSpsPps.empty()) {
        if (!outSubs.empty()) {
            outSubs[0].clear_bytes += static_cast<uint32_t>(prependSpsPps.size());
        } else {
            outSubs.push_back({static_cast<uint32_t>(prependSpsPps.size()),
                               static_cast<uint32_t>(srcLen)});
        }
    }
    return true;
}

// Bounds the untrusted 32-bit trun sample_count by what the box / segment can actually hold,
// so a malformed segment cannot trigger a multi-gigabyte allocation.
inline uint32_t ClampTrunSampleCount(uint32_t count, uint32_t flags, size_t entryBytesAvailable,
                                     uint32_t defaultSampleSize, size_t segmentSize) {
    size_t entrySize = 0;
    for (uint32_t bit : {0x100u, 0x200u, 0x400u, 0x800u}) {
        if (flags & bit) entrySize += 4;
    }
    size_t maxCount = 0;
    if (entrySize > 0) {
        maxCount = entryBytesAvailable / entrySize;
    } else if (defaultSampleSize > 0) {
        // No per-sample fields: every sample uses the default size and must fit in the segment.
        maxCount = segmentSize / defaultSampleSize;
    }
    return static_cast<uint32_t>(std::min<size_t>(count, maxCount));
}

inline std::vector<VideoPacket> ParseVideoSegment(const std::vector<uint8_t>& segBuf,
                                                  const VideoInitInfo& init) {
    static const uint8_t kPiffUuid[16] = {
        0xa2, 0x39, 0x4f, 0x52, 0x5a, 0x9b, 0x4f, 0x14,
        0xa2, 0x44, 0x6c, 0x42, 0x7c, 0x64, 0x8d, 0xf4
    };
    std::vector<VideoPacket> packets;
    auto topBoxes = IterBoxes(segBuf.data(), 0, segBuf.size());
    bool injectedSpsPps = false;

    for (const auto& moof : topBoxes) {
        if (!TypeIs(moof, "moof")) continue;
        uint32_t defaultDur = 1001;
        uint32_t defaultSize = 0;
        uint64_t baseDecodeTime = 0;
        int32_t trunDataOff = -1;
        uint8_t trunVer = 0;
        struct TrunSample { uint32_t dur; uint32_t sz; int32_t cto; };
        std::vector<TrunSample> trunSamples;
        size_t sencOff = 0;
        bool hasSenc = false;
        bool sencIsPiff = false;

        auto moofKids = IterBoxes(segBuf.data(), moof.hdrEnd, moof.end);
        for (const auto& traf : moofKids) {
            if (!TypeIs(traf, "traf")) continue;
            auto trafKids = IterBoxes(segBuf.data(), traf.hdrEnd, traf.end);
            for (const auto& tb : trafKids) {
                if (TypeIs(tb, "tfhd") && tb.hdrEnd + 8 <= tb.end) {
                    uint32_t flags = ReadBE32(segBuf.data() + tb.hdrEnd) & 0xFFFFFF;
                    size_t o = tb.hdrEnd + 8;
                    if (flags & 0x01) o += 8;
                    if (flags & 0x02) o += 4;
                    if ((flags & 0x08) && o + 4 <= tb.end) { defaultDur = ReadBE32(segBuf.data() + o); o += 4; }
                    if ((flags & 0x10) && o + 4 <= tb.end) { defaultSize = ReadBE32(segBuf.data() + o); o += 4; }
                } else if (TypeIs(tb, "tfdt") && tb.hdrEnd + 8 <= tb.end) {
                    uint8_t ver = segBuf[tb.hdrEnd];
                    if (ver == 0) baseDecodeTime = ReadBE32(segBuf.data() + tb.hdrEnd + 4);
                    else if (tb.hdrEnd + 12 <= tb.end) baseDecodeTime = ReadBE64(segBuf.data() + tb.hdrEnd + 4);
                } else if (TypeIs(tb, "trun") && tb.hdrEnd + 8 <= tb.end) {
                    trunVer = segBuf[tb.hdrEnd];
                    uint32_t flags = ReadBE32(segBuf.data() + tb.hdrEnd) & 0xFFFFFF;
                    uint32_t count = ReadBE32(segBuf.data() + tb.hdrEnd + 4);
                    size_t o = tb.hdrEnd + 8;
                    if ((flags & 0x01) && o + 4 <= tb.end) { trunDataOff = ReadBEI32(segBuf.data() + o); o += 4; }
                    if ((flags & 0x04) && o + 4 <= tb.end) { o += 4; }
                    count = ClampTrunSampleCount(count, flags, tb.end > o ? tb.end - o : 0,
                                                 defaultSize, segBuf.size());
                    trunSamples.reserve(count);
                    for (uint32_t k = 0; k < count; ++k) {
                        TrunSample ts{defaultDur, defaultSize, 0};
                        if ((flags & 0x100) && o + 4 <= tb.end) { ts.dur = ReadBE32(segBuf.data() + o); o += 4; }
                        if ((flags & 0x200) && o + 4 <= tb.end) { ts.sz = ReadBE32(segBuf.data() + o); o += 4; }
                        if ((flags & 0x400) && o + 4 <= tb.end) { o += 4; }
                        if ((flags & 0x800) && o + 4 <= tb.end) {
                            ts.cto = (trunVer == 0) ? static_cast<int32_t>(ReadBE32(segBuf.data() + o))
                                                    : ReadBEI32(segBuf.data() + o);
                            o += 4;
                        }
                        trunSamples.push_back(ts);
                    }
                } else if (TypeIs(tb, "senc")) {
                    sencOff = tb.hdrEnd;
                    hasSenc = true;
                    sencIsPiff = false;
                } else if (TypeIs(tb, "uuid") && tb.hdrEnd + 24 <= tb.end) {
                    if (std::memcmp(segBuf.data() + tb.hdrEnd, kPiffUuid, 16) == 0) {
                        sencOff = tb.hdrEnd + 16;
                        hasSenc = true;
                        sencIsPiff = true;
                    }
                }
            }
        }

        if (trunDataOff < 0 || trunSamples.empty()) continue;

        uint32_t sFlags = 0;
        size_t so = sencOff;
        int ivSize = init.defaultIvSize;
        std::vector<uint8_t> curKid = init.defaultKid;
        uint32_t sencCount = 0;
        if (hasSenc && so + 8 <= segBuf.size()) {
            sFlags = ReadBE32(segBuf.data() + so) & 0xFFFFFF;
            so += 4;
            if (sencIsPiff && (sFlags & 0x01) && so + 20 <= segBuf.size()) {
                ivSize = segBuf[so + 3] ? segBuf[so + 3] : init.defaultIvSize;
                curKid.assign(segBuf.data() + so + 4, segBuf.data() + so + 20);
                so += 20;
            }
            if (so + 4 <= segBuf.size()) {
                sencCount = ReadBE32(segBuf.data() + so);
                so += 4;
            }
        }

        size_t dataPos = static_cast<size_t>(static_cast<int64_t>(moof.pos) + trunDataOff);
        int64_t dtsTicks = static_cast<int64_t>(baseDecodeTime);
        const std::vector<uint8_t> emptyVec;

        for (size_t k = 0; k < trunSamples.size(); ++k) {
            uint32_t sSz = trunSamples[k].sz;
            if (dataPos + sSz > segBuf.size()) break;

            VideoPacket pkt;
            pkt.dtsUs = TicksToUs(dtsTicks, init.timescale);
            pkt.ptsUs = TicksToUs(dtsTicks + trunSamples[k].cto, init.timescale) + init.ptsOffsetUs;
            pkt.durationUs = TicksToUs(trunSamples[k].dur, init.timescale);
            pkt.isSync = (k == 0);
            pkt.isEncrypted = hasSenc && (k < sencCount);
            pkt.kid = curKid;

            std::vector<cdm::SubsampleEntry> origSubs;
            if (pkt.isEncrypted && so + static_cast<size_t>(ivSize) <= segBuf.size()) {
                pkt.iv.assign(segBuf.data() + so, segBuf.data() + so + ivSize);
                if (pkt.iv.size() == 8) pkt.iv.resize(16, 0);
                so += static_cast<size_t>(ivSize);
                if ((sFlags & 0x02) && so + 2 <= segBuf.size()) {
                    uint16_t nsub = ReadBE16(segBuf.data() + so);
                    so += 2;
                    origSubs.reserve(nsub);
                    for (uint16_t j = 0; j < nsub && so + 6 <= segBuf.size(); ++j) {
                        uint16_t clr = ReadBE16(segBuf.data() + so);
                        uint32_t cip = ReadBE32(segBuf.data() + so + 2);
                        so += 6;
                        origSubs.push_back({clr, cip});
                    }
                } else {
                    origSubs.push_back({0, sSz});
                }
            }

            const auto& spsPps = (!injectedSpsPps) ? init.spsPpsAnnexB : emptyVec;
            if (ConvertAvccSampleToAnnexB(segBuf.data() + dataPos, sSz, init.nalLengthSize,
                                          spsPps, origSubs, pkt.annexBData, pkt.subsamples)) {
                injectedSpsPps = true;
                packets.push_back(std::move(pkt));
            }
            dataPos += sSz;
            dtsTicks += trunSamples[k].dur;
        }
    }
    return packets;
}

inline std::vector<AudioPacket> ParseAudioSegment(const std::vector<uint8_t>& segBuf,
                                                  const AudioInitInfo& init) {
    std::vector<AudioPacket> packets;
    auto topBoxes = IterBoxes(segBuf.data(), 0, segBuf.size());
    for (const auto& moof : topBoxes) {
        if (!TypeIs(moof, "moof")) continue;
        uint32_t defaultDur = 1024;
        uint32_t defaultSize = 0;
        uint64_t baseDecodeTime = 0;
        int32_t trunDataOff = -1;
        struct TrunSample { uint32_t dur; uint32_t sz; };
        std::vector<TrunSample> trunSamples;

        auto moofKids = IterBoxes(segBuf.data(), moof.hdrEnd, moof.end);
        for (const auto& traf : moofKids) {
            if (!TypeIs(traf, "traf")) continue;
            auto trafKids = IterBoxes(segBuf.data(), traf.hdrEnd, traf.end);
            for (const auto& tb : trafKids) {
                if (TypeIs(tb, "tfhd") && tb.hdrEnd + 8 <= tb.end) {
                    uint32_t flags = ReadBE32(segBuf.data() + tb.hdrEnd) & 0xFFFFFF;
                    size_t o = tb.hdrEnd + 8;
                    if (flags & 0x01) o += 8;
                    if (flags & 0x02) o += 4;
                    if ((flags & 0x08) && o + 4 <= tb.end) { defaultDur = ReadBE32(segBuf.data() + o); o += 4; }
                    if ((flags & 0x10) && o + 4 <= tb.end) { defaultSize = ReadBE32(segBuf.data() + o); o += 4; }
                } else if (TypeIs(tb, "tfdt") && tb.hdrEnd + 8 <= tb.end) {
                    uint8_t ver = segBuf[tb.hdrEnd];
                    if (ver == 0) baseDecodeTime = ReadBE32(segBuf.data() + tb.hdrEnd + 4);
                    else if (tb.hdrEnd + 12 <= tb.end) baseDecodeTime = ReadBE64(segBuf.data() + tb.hdrEnd + 4);
                } else if (TypeIs(tb, "trun") && tb.hdrEnd + 8 <= tb.end) {
                    uint32_t flags = ReadBE32(segBuf.data() + tb.hdrEnd) & 0xFFFFFF;
                    uint32_t count = ReadBE32(segBuf.data() + tb.hdrEnd + 4);
                    size_t o = tb.hdrEnd + 8;
                    if ((flags & 0x01) && o + 4 <= tb.end) { trunDataOff = ReadBEI32(segBuf.data() + o); o += 4; }
                    if ((flags & 0x04) && o + 4 <= tb.end) { o += 4; }
                    count = ClampTrunSampleCount(count, flags, tb.end > o ? tb.end - o : 0,
                                                 defaultSize, segBuf.size());
                    trunSamples.reserve(count);
                    for (uint32_t k = 0; k < count; ++k) {
                        TrunSample ts{defaultDur, defaultSize};
                        if ((flags & 0x100) && o + 4 <= tb.end) { ts.dur = ReadBE32(segBuf.data() + o); o += 4; }
                        if ((flags & 0x200) && o + 4 <= tb.end) { ts.sz = ReadBE32(segBuf.data() + o); o += 4; }
                        if ((flags & 0x400) && o + 4 <= tb.end) { o += 4; }
                        if ((flags & 0x800) && o + 4 <= tb.end) { o += 4; }
                        trunSamples.push_back(ts);
                    }
                }
            }
        }
        if (trunDataOff < 0 || trunSamples.empty()) continue;
        size_t dataPos = static_cast<size_t>(static_cast<int64_t>(moof.pos) + trunDataOff);
        int64_t ptsTicks = static_cast<int64_t>(baseDecodeTime);
        for (const auto& s : trunSamples) {
            if (dataPos + s.sz > segBuf.size()) break;
            AudioPacket pkt;
            pkt.ptsUs = TicksToUs(ptsTicks, init.timescale) + init.ptsOffsetUs;
            pkt.durationUs = TicksToUs(s.dur, init.timescale);
            pkt.data.assign(segBuf.data() + dataPos, segBuf.data() + dataPos + s.sz);
            packets.push_back(std::move(pkt));
            dataPos += s.sz;
            ptsTicks += s.dur;
        }
    }
    return packets;
}

}  // namespace wv_hmos
