# Architecture / 内核架构详解

This document describes the low-level binary compatibility layer and the C++17 1080p Widevine playback kernel in `widevine-hmos`.

---

## 1. Binary Compatibility Layer (`libwvs.so` + `patch_cdm.py`)

Official Google Chrome `linux_arm64` `libwidevinecdm.so` binaries are built against glibc 2.17+ on Linux AArch64. Loading them directly inside a HarmonyOS NEXT (`aarch64-linux-ohos`, OHOS musl) process fails for four distinct reasons:

### 1.1 `R_AARCH64_IRELATIVE` (IFUNC, type 1032) Unsupported in OHOS musl `ldso`
Chrome's Linux arm64 Widevine CDM (`4.10.3112.0`) contains 4 `R_AARCH64_IRELATIVE` entries in `.rela.dyn` used for ARM MTE (Memory Tagging Extension) runtime dispatch. OpenHarmony's `third_party_musl` dynamic loader does not implement `REL_IRELATIVE` and rejects or leaves those GOT slots unresolved.

`scripts/patch_cdm.py` rewrites only the relocation type (`1032 → 1027`, `R_AARCH64_RELATIVE`) and `r_addend` (to the verified non-MTE baseline routine inside the same `.text` section) **strictly in-place**. No ELF section headers, virtual addresses, or executable instructions are moved or modified.

### 1.2 Versioned `DT_NEEDED` Filenames
HarmonyOS HAP packaging and the OHOS dynamic loader expect shared libraries in `libs/arm64-v8a/` to end in `.so` without `.so.<N>` version suffixes. `patch_cdm.py` overwrites the 6 glibc `DT_NEEDED` strings inside `.dynstr` in-place (null-padded to the original length):

| Original glibc `DT_NEEDED` | Patched OHOS `DT_NEEDED` | Purpose |
|---|---|---|
| `libdl.so.2` | `libwvs.so` | Loaded first so GNU `strerror_r` shadows musl |
| `libpthread.so.0` | `libwvs.so` | Satisfies pthread compatibility symbols |
| `libm.so.6` | `libc.so` | OHOS musl consolidates `libm` into `libc.so` |
| `libgcc_s.so.1` | `libwvs.so` | Re-exports `_Unwind_*` + `__udivti3` |
| `libc.so.6` | `libc.so` | Core C runtime |
| `ld-linux-aarch64.so.1` | `libwvs.so` | Satisfies `__libc_stack_end` |

### 1.3 GNU vs XSI `strerror_r` ABI Collision
`libwidevinecdm.so` calls `strerror_r(err, buf, len)` using the **GNU signature** (`char* strerror_r(...)`) and immediately reads the returned pointer (`ldrb w8, [x0]`). OHOS musl exports the **XSI signature** (`int strerror_r(...)`), returning `0` on success—which causes an immediate `SIGSEGV` dereferencing address `0x0`.

`wv_glibc_shim.c` (`libwvs.so`) exports a GNU-signature `char* strerror_r`, is loaded via `dlopen("libwvs.so", RTLD_NOW | RTLD_GLOBAL)` prior to `libwidevinecdm.so`, and appears **before** `libc.so` in the patched CDM's `DT_NEEDED` list.

### 1.4 Missing `GLIBC_2.17`, `__udivti3`, and `_Unwind_*` Symbols
`native/wv_glibc_shim.c` implements the remaining 13 missing glibc symbols:
- Little-endian AArch64 glibc ctype bitmask tables (`__ctype_b_loc`, `__ctype_tolower_loc`, `__ctype_toupper_loc`) initialized in a `__attribute__((constructor))` for indices `[-128, 255]`.
- `__libc_stack_end` derived from `pthread_getattr_np` / stack anchor fallback.
- `__xstat64` / `__fxstat64` forwarded to OHOS `stat` / `fstat` (identical 128-byte Linux generic AArch64 `struct stat`).
- `__isoc99_sscanf` / `__isoc99_vsscanf`, `__mbrlen`, `__register_atfork`, `pthread_getaffinity_np`, `strtoll_l`, `strtoull_l`.
- `__udivti3` (hidden in `libclang_rt.builtins.a`) implemented directly and exported alongside 8+ `_Unwind_*` symbols via explicit `-Wl,--export-dynamic-symbol=...` flags in `native/CMakeLists.txt`.

---

## 2. C++17 1080p Playback Engine (`libwidevine_player.so`)

### 2.1 Threading & Bounded Memory Model

Each `PlayerSession` owns four dedicated worker threads with strict generation counters (`videoGen_`, `audioGen_`) for instant, race-free seeking and track switching:

| Thread | Module | Responsibility & Memory Bound |
|---|---|---|
| **VideoFetchLoop** | `rcp_fetcher.hpp` + `mp4_cenc_demuxer.hpp` | Fetches `moov`+`sidx` init range and prefetches at most **2 segments** ahead via `librcp_c.so`. Cancels active HTTP requests immediately on seek/stop. |
| **VideoDecodeLoop** | `wv_cdm_host.hpp` | Feeds CENC-encrypted Annex-B packets into `ContentDecryptionModule_10::DecryptAndDecodeFrame`. Uses a zero-fill-free `PooledBufferPool` (up to 8 reusable buffers) and bounds decoded output to **5 I420 frames** (~15.5 MB at 1080p). |
| **AudioLoop** | `rcp_fetcher.hpp` + `audio_engine.hpp` | Streams clear fMP4 AAC-LC / HE-AAC segments into `OH_AudioCodec` (`OH_AudioRenderer`), backpressured at **1.2 seconds** of decoded PCM. |
| **RenderLoop** | `gles_yuv_renderer.hpp` | Exclusive owner of `OHNativeWindow` + EGLContext + GLES3 textures. Synchronizes presentation against the Audio Master Clock (or monotonic fallback when audio is absent). |

To guarantee that stopping a session or switching streams never stalls the ArkTS UI thread on `std::thread::join()`, `RetireCoordinator` drains retired sessions asynchronously on a dedicated background worker.

### 2.2 ISO-BMFF / fMP4 CENC Demuxing (`mp4_cenc_demuxer.hpp`)
- **Initialization parsing**: Recursively walks `moov/trak/mdia/minf/stbl/stsd` and `mvhd`/`edts`/`elst` to extract movie/track timescales, edit-list PTS offsets (H.264 B-frame presentation shifts & AAC/HE-AAC encoder priming delay), `tenc` default KID & IV size, `avcC` profile / `nalLengthSize` / SPS+PPS (pre-converted to Annex-B), `mp4a`/`esds` `AudioSpecificConfig`, and `sidx` byte-range + timestamp segment index (binary-searched on seek).
- **Fragment parsing**: Parses `moof/traf` (`tfhd`, `tfdt`, `trun`, standard `senc`, and PIFF `uuid a2394f52-5a9b-4f14-a244-6c427c648df4`).
- **AVCC → Annex-B & Subsample Adjustment**: Widevine CDM's H.264 software decoder expects Annex-B start codes (`00 00 00 01`). For the first packet of each segment/IDR, `ConvertAvccSampleToAnnexB()` prepends `spsPpsAnnexB` and increments `subsamples[0].clear_bytes` by `spsPpsAnnexB.size()` so CENC encrypted byte ranges remain perfectly aligned. 8-byte IVs are right-padded with 8 zero bytes to 16 bytes for `cdm::InputBuffer_2`.

### 2.3 Widevine CDM v10 Host & Zero-Fill Buffer Pool (`wv_cdm_host.hpp`)
- `WvCdmManager` serializes CDM lifecycle and decoder calls behind a single mutex and loads `libwvs.so` (`RTLD_GLOBAL`) before `libwidevinecdm.so` (`RTLD_LOCAL`).
- `PooledBufferPool` avoids repeated ~3.1 MB `malloc`/`memset` page faults per 1080p I420 frame by recycling buffers in the `[512 KB, 8 MB]` range.
- `WvFileIO` sanitizes CDM filenames and persists CDM state inside the app-supplied sandbox `storageDir`.

### 2.4 OpenGL ES 3.0 BT.709 YUV Renderer (`gles_yuv_renderer.hpp`)
- Binds directly to the ArkTS `XComponent` surface ID via `OH_NativeWindow_CreateNativeWindowFromSurfaceId`.
- Uploads planar I420 Y/U/V (`GL_R8`) planes directly without CPU row-copying by setting `GL_UNPACK_ROW_LENGTH` to each plane's stride from `WvVideoFrame::Stride()`.
- Converts limited-range BT.709 YUV to sRGB in the fragment shader and computes aspect-correct NDC quad vertices (`fit` or `cover`) from queried `EGL_WIDTH`/`EGL_HEIGHT`.

### 2.5 OpenHarmony `OH_AudioCodec` AAC Quirk & Master Clock (`audio_engine.hpp`)
- **ADTS flag quirk**: In OpenHarmony's `FFmpegAACDecoderPlugin::CheckAdts()`, setting `OH_MD_KEY_AAC_IS_ADTS = 0` routes the decoder to `aac_latm`, which rejects raw MP4 AAC frames with `Invalid data found when processing input` (`ret: -8`). Setting `OH_MD_KEY_AAC_IS_ADTS = 1` alongside `OH_MD_KEY_CODEC_CONFIG` (`AudioSpecificConfig` extracted from `esds`) selects standard FFmpeg `aac` and decodes both AAC-LC and HE-AAC SBR frames cleanly.
- **HE-AAC SBR sample-rate doubling**: HE-AAC tracks often advertise a 24 kHz core rate in `mp4a` while SBR outputs 48 kHz PCM. `AudioEngine` inspects both `OnCodecStreamChanged` and `OH_AudioCodec_GetOutputDescription()` on the first decoded PCM buffer and transparently rebuilds `OH_AudioRenderer` when sample rate or channel count changes.
- **Hardware-Synced Master Audio Clock**: `OnRendererWriteData` anchors written PCM frame indices to media PTS; `GetMasterClockUs()` queries `OH_AudioRenderer_GetAudioTimestampInfo` (API 15+ via `dlsym`, with API 10 `OH_AudioRenderer_GetTimestamp(CLOCK_MONOTONIC)` fallback) to subtract exact AudioServer/HAL ring-buffer delay, subtracts `OH_AudioRenderer_GetLatency(AUDIOSTREAM_LATENCY_TYPE_HARDWARE)` (API 23+ via `dlsym`, capped at 60 ms to avoid double-counting Bluetooth A2DP offsets), scales monotonic interpolation by playback speed (`0.25x–4.0x`), and subtracts `audioDelayUs_`. `RenderLoop` paces frames within `±3 ms` and drops frames lagging by more than `60 ms` when newer frames are queued.

### 2.6 NAPI Lifecycle & Zero-Poll Idle Design (`widevine_player_napi.cpp`)
- State transitions (start, seek complete, pause, error, EOS) push a coalesced wake-up to ArkTS via `napi_threadsafe_function` (`notifyQueued_` prevents queue flooding).
- While paused and settled, ArkTS requires **0 Hz** timer polling; active playback polls lightweight atomic snapshots via `pollPlayer()`.
