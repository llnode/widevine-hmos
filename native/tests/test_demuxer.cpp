// SPDX-License-Identifier: MIT
// Host-side regression test (no HarmonyOS SDK needed):
//   c++ -std=c++17 -Inative native/tests/test_demuxer.cpp -o /tmp/test_demuxer && /tmp/test_demuxer
#include "mp4_cenc_demuxer.hpp"

#include <cstdio>
#include <cstdlib>

using namespace wv_hmos;
using Bytes = std::vector<uint8_t>;

static void Check(bool ok, const char* what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) std::exit(1);
}
static Bytes U32(std::initializer_list<uint32_t> vals) {
    Bytes o;
    for (uint32_t v : vals) for (int s = 24; s >= 0; s -= 8) o.push_back(static_cast<uint8_t>(v >> s));
    return o;
}
static Bytes Cat(std::initializer_list<Bytes> parts) {
    Bytes o;
    for (const auto& p : parts) o.insert(o.end(), p.begin(), p.end());
    return o;
}
static Bytes Box(const char* type, const Bytes& body) {
    Bytes o = U32({static_cast<uint32_t>(body.size() + 8)});
    o.insert(o.end(), type, type + 4);
    o.insert(o.end(), body.begin(), body.end());
    return o;
}
// tfhd flags 0x10 = default_sample_size; samples are 4-byte length + 1-byte NAL.
static Bytes Segment(uint32_t trunFlags, uint32_t count, const Bytes& entries, uint32_t defSize, int samples) {
    auto build = [&](uint32_t off) {
        return Box("moof", Box("traf", Cat({Box("tfhd", U32({0x10, 1, defSize})),
                                            Box("trun", Cat({U32({trunFlags | 1u, count, off}), entries}))})));
    };
    Bytes media;
    for (int i = 0; i < samples; ++i) media = Cat({media, Bytes{0, 0, 0, 1, 0x65}});
    const uint32_t off = static_cast<uint32_t>(build(0).size() + 8);
    return Cat({build(off), Box("mdat", media)});
}

int main() {
    VideoInitInfo v;
    AudioInitInfo a;
    Check(ParseVideoSegment(Segment(0x200, 3, U32({5, 5, 5}), 0, 3), v).size() == 3, "per-sample sizes");
    Check(ParseVideoSegment(Segment(0, 3, {}, 5, 3), v).size() == 3, "default sizes, no trun entries");
    Check(ParseAudioSegment(Segment(0, 3, {}, 5, 3), a).size() == 3, "audio default sizes");
    for (uint32_t flags : {0u, 0x200u, 0xF00u}) {
        for (uint32_t size : {0u, 1u, 5u}) {
            Bytes seg = Segment(flags, 0xFFFFFFFFu, U32({5, 5, 5}), size, 3);
            Check(ParseVideoSegment(seg, v).size() <= seg.size(), "huge video sample_count is bounded");
            Check(ParseAudioSegment(seg, a).size() <= seg.size(), "huge audio sample_count is bounded");
        }
    }
    return 0;
}
