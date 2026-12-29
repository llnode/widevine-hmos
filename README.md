# widevine-hmos

> **Native C++17 1080p Widevine CDM v10 Playback & Deployment Kernel for HarmonyOS NEXT (`aarch64-linux-ohos`)**
>
> **面向 HarmonyOS NEXT（`aarch64-linux-ohos` / OHOS musl）的 C++17 原生 1080p Widevine CDM 播放与部署内核**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: HarmonyOS NEXT arm64-v8a](https://img.shields.io/badge/Platform-HarmonyOS%20NEXT%20arm64--v8a-black.svg)](#)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-orange.svg)](#)

> [!IMPORTANT]
> **No Proprietary Binaries Included / 不包含任何闭源二进制文件**
>
> This repository contains **only open-source C/C++17 code, ArkTS type declarations, and Python ELF/HAP deployment tooling**. It does **NOT** distribute `libwidevinecdm.so`, Google Chrome packages, DRM keys, server certificates, or streaming service credentials. Similar to Firefox's EME/GMP architecture, users obtain the official Google Chrome `linux_arm64` Widevine CDM independently and prepare it locally with [`scripts/patch_cdm.py`](scripts/patch_cdm.py).

---

## Overview / 项目概述

HarmonyOS NEXT runs on an `aarch64-linux-ohos` musl userspace where desktop Linux `libwidevinecdm.so` cannot be loaded directly via `dlopen`. `widevine-hmos` solves both the **binary compatibility / deployment layer** and the **full native 1080p media pipeline**:

1. **In-Place ELF Compatibility Patcher & Auditor (`scripts/patch_cdm.py` + `scripts/cdm_versions.json`)**
   - Pins verified `linux_arm64` CDM metadata & SHA-256 hashes in [`scripts/cdm_versions.json`](scripts/cdm_versions.json) (`--strict-known` / `--require-version`) **without** distributing any proprietary binaries.
   - Rewrites glibc `DT_NEEDED` entries in `.dynstr` in-place to `libwvs.so` / `libc.so` (HarmonyOS HAP libraries must end in `.so` without version suffixes) and automatically reorders `.dynamic` `DT_NEEDED` slots if a newer glibc-2.34+ CDM places `libc.so.6` ahead of `libwvs.so`.
   - Converts `R_AARCH64_IRELATIVE` (IFUNC, type `1032`) relocations in `.rela.dyn` / `.rela.plt` to `R_AARCH64_RELATIVE` (type `1027`) targeting verified non-MTE baseline routines — via pinned registry entries, explicit `--map`, or a built-in pure-Python AArch64 static IFUNC resolver evaluator for newer CDM releases.
   - Audits all undefined dynamic symbols (`UND`) against `libwvs.so` and OHOS NDK `libc.so` so newly added upstream glibc imports are caught at patch/HAP-verify time instead of failing at device `dlopen()`.
   - Strictly in-place: **zero section, offset, or code-byte shifts**.
2. **Minimal glibc-2.17 Compatibility Shim (`native/wv_glibc_shim.c` → `libwvs.so`)**
   - Supplies the 13 missing `GLIBC_2.17` symbols (`__ctype_b_loc`, `__xstat64`, `__isoc99_sscanf`, `__register_atfork`, `pthread_getaffinity_np`, `strtoll_l`, `__libc_stack_end`, etc.).
   - **Critical GNU `strerror_r` shadow**: Chrome's CDM expects GNU `char* strerror_r` and immediately dereferences `x0` (`ldrb w8, [x0]`), whereas OHOS musl exports XSI `int strerror_r` (`0` → NULL pointer crash). Ordering `libwvs.so` before `libc.so` resolves this cleanly.
   - Re-exports `__udivti3` and the 8 `_Unwind_*` symbols from OHOS NDK `libunwind.a`.
3. **4-Thread C++17 Native 1080p Playback Engine (`libwidevine_player.so`)**
   - **HTTP Range Streaming (`rcp_fetcher.hpp`)**: Dynamically loads HarmonyOS `librcp_c.so` (`RemoteCommunicationKit`) with pooled HTTP connections, 2-segment prefetch, and instant in-flight request cancellation on seek/teardown.
   - **ISO-BMFF / fMP4 CENC Demuxer (`mp4_cenc_demuxer.hpp`)**: Parses `moov`/`mdhd`/`tenc`/`avcC`/`mp4a`/`esds`/`sidx` + fragmented `moof`/`traf`/`tfhd`/`tfdt`/`trun`/`senc`/PIFF `uuid`, converts AVCC samples to Annex-B with SPS/PPS injection and subsample `clear_bytes` offset adjustment.
   - **Widevine CDM v10 Host & Pooled Decoder (`wv_cdm_host.hpp`)**: Implements `cdm::Host_10`, `cdm::FileIO`, `cdm::VideoFrame`, and a zero-fill-free `PooledBufferPool` sustaining high-throughput 1080p I420 software decode.
   - **OpenGL ES 3.0 YUV Renderer (`gles_yuv_renderer.hpp`)**: Exclusive EGL/GLES3 render thread bound to `OHNativeWindow`, BT.709 limited-range I420 shader, `GL_UNPACK_ROW_LENGTH` stride upload, and exact aspect-ratio fit/cover projection.
   - **Native AAC / HE-AAC Audio Engine & Master Clock (`audio_engine.hpp`)**: Uses `OH_AudioCodec` + `OH_AudioRenderer` (`AUDIOSTREAM_USAGE_MOVIE`) with playback speed (`0.25x–4.0x`) and Bluetooth A/V delay compensation. Works around OpenHarmony's `FFmpegAACDecoderPlugin::CheckAdts()` quirk (`OH_MD_KEY_AAC_IS_ADTS = 1` + `OH_MD_KEY_CODEC_CONFIG`) and dynamically rebuilds `OH_AudioRenderer` when HE-AAC SBR doubles sample rate (`24 kHz → 48 kHz`).
   - **ArkTS NAPI Bridge (`widevine_player_napi.cpp`)**: Full CDM session API + player control API, TSFN push callbacks (0 Hz paused polling), seamless mid-stream video/audio track switching, and an off-UI-thread `RetireCoordinator` for stall-free teardown.

---

## Architecture / 架构总览

```mermaid
flowchart LR
    ArkTS["ArkTS UI + XComponent<br/>(libwidevine_player.so NAPI)"]

    subgraph Native["libwidevine_player.so (C++17, 4 Worker Threads)"]
        VF["VideoFetchLoop<br/>librcp_c HTTP Range + fMP4 sidx/CENC"]
        VD["VideoDecodeLoop<br/>Widevine CDM v10 + PooledBufferPool"]
        AF["AudioLoop<br/>librcp_c + OH_AudioCodec + OHAudio"]
        RL["RenderLoop (EGL Owner)<br/>GLES3 BT.709 I420 + Master Clock Sync"]
    end

    subgraph Compat["Widevine Compatibility Layer (arm64-v8a)"]
        WVS["libwvs.so<br/>glibc-2.17 Shim + GNU strerror_r + _Unwind_*"]
        CDM["libwidevinecdm.so (User-Supplied)<br/>Patched in-place via patch_cdm.py, UNSTRIPPED"]
    end

    ArkTS <-->|"NAPI + TSFN Push"| Native
    VF -->|"2-seg queue"| VD
    VD <-->|"DecryptAndDecodeFrame"| CDM
    CDM -->|"DT_NEEDED (libwvs before libc)"| WVS
    VD -->|"5-frame I420 queue"| RL
    AF -->|"Audio Master Clock + BT Delay"| RL
    RL -->|"OHNativeWindow"| ArkTS
```

---

## Repository Layout / 目录结构

```text
widevine-hmos/
├── native/
│   ├── CMakeLists.txt                   # Builds libwvs.so + libwidevine_player.so (arm64-v8a)
│   ├── wv_glibc_shim.c                  # Minimal glibc-2.17 -> OHOS musl shim (libwvs.so)
│   ├── wv_cdm_host.hpp                  # cdm::Host_10, FileIO, PooledBufferPool, WvCdmManager
│   ├── mp4_cenc_demuxer.hpp             # ISO-BMFF / fMP4 / sidx / CENC / PIFF demuxer
│   ├── gles_yuv_renderer.hpp            # EGL + GLES3 BT.709 I420 OHNativeWindow renderer
│   ├── audio_engine.hpp                 # OH_AudioCodec (AAC/HE-AAC SBR) + OHAudio Master Clock
│   ├── rcp_fetcher.hpp                  # Dynamic librcp_c.so HTTP Range fetcher
│   ├── widevine_player_napi.cpp         # 4-thread playback engine + ArkTS NAPI exports
│   ├── cdm/                             # Chromium BSD-3-Clause CDM interface headers
│   └── types/libwidevine_player/        # TypeScript declarations & oh-package.json5
├── scripts/
│   ├── cdm_versions.json                # Pinned known-good CDM SHA-256 & IRELATIVE metadata (no binaries)
│   ├── patch_cdm.py                     # In-place ELF patcher, AArch64 IFUNC auto-resolver & symbol auditor
│   ├── verify_hap_cdm.py                # Verifies unstripped CDM SHA-256, ELF & in-HAP libwvs.so symbol coverage
│   └── test_patch_cdm.py                # Pure-Python synthetic ELF unit tests for patch_cdm.py
├── examples/harmonyos/
│   ├── build-profile.json5.snippet      # Mandatory strip:false + arm64-v8a Hvigor config
│   ├── module.json5.snippet             # INTERNET permission & oh-package.json5 wiring
│   └── ArkTSPlayerUsage.ets             # Generic ArkTS XComponent + Widevine license flow
└── docs/
    ├── ARCHITECTURE.md                  # Deep dive into ABI shim, demuxer, GLES3, OHAudio, sync
    └── DEPLOYMENT.md                    # Step-by-step CDM prep, Hvigor packaging, troubleshooting
```

---

## Quick Start / 快速上手

### 1. Prepare `libwidevinecdm.so` Locally (User-Supplied)

Extract the official `linux_arm64` `libwidevinecdm.so` (tested with `4.10.3112.0`), then patch and verify it in-place:

```bash
# Inspect DT_NEEDED, R_AARCH64_IRELATIVE auto-resolution, registry match & UND symbol coverage
python3 scripts/patch_cdm.py --inspect /path/to/libwidevinecdm.orig.so

# Reproducible locked build: enforce pinned SHA-256 from scripts/cdm_versions.json
python3 scripts/patch_cdm.py --strict-known --require-version 4.10.3112.0 \
  /path/to/libwidevinecdm.orig.so entry/libs/arm64-v8a/libwidevinecdm.so

# Or patch a newer upstream linux_arm64 CDM (auto-resolves AArch64 IFUNC fallbacks + audits symbols)
python3 scripts/patch_cdm.py --emit-lock-entry \
  /path/to/libwidevinecdm.orig.so entry/libs/arm64-v8a/libwidevinecdm.so
```

### 2. Wire into a HarmonyOS NEXT Module

1. Copy `native/` into your HarmonyOS module's `entry/src/main/cpp/` directory.
2. Place the patched `libwidevinecdm.so` at `entry/libs/arm64-v8a/libwidevinecdm.so`.
3. Configure `entry/build-profile.json5` (see [`examples/harmonyos/build-profile.json5.snippet`](examples/harmonyos/build-profile.json5.snippet)):
   - `abiFilters: ["arm64-v8a"]`
   - `nativeLib.debugSymbol.strip: false` (**mandatory** — stripping invalidates Widevine's internal binary verification)
4. Add `"libwidevine_player.so": "file:./src/main/cpp/types/libwidevine_player"` to `entry/oh-package.json5` and `ohos.permission.INTERNET` to `module.json5`.
5. Build your HAP and verify the packaged CDM wasn't altered:

```bash
python3 scripts/verify_hap_cdm.py /path/to/entry-default-unsigned.hap \
  --patched-cdm entry/libs/arm64-v8a/libwidevinecdm.so \
  --strict-known
```

### 3. Standalone NDK Cross-Compilation Check (macOS / Linux)

You can compile `libwvs.so` and `libwidevine_player.so` directly with HarmonyOS Command Line Tools without a full Hvigor project:

```bash
source /path/to/HarmonyOS/command-line-tools/env.sh
cmake -S native -B /tmp/widevine-hmos-build -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$DEVECO_SDK_HOME/default/openharmony/native/build/cmake/ohos.toolchain.cmake" \
  -DOHOS_ARCH=arm64-v8a \
  -DOHOS_STL=c++_shared \
  -DHMS_NATIVE_SYSROOT="$DEVECO_SDK_HOME/default/hms/native/sysroot"
cmake --build /tmp/widevine-hmos-build
```

---

## Key Engineering Findings / 核心工程经验总结

| Component | Pitfall on HarmonyOS NEXT | Solution in `widevine-hmos` |
|---|---|---|
| **OHOS musl `ldso`** | Does not implement `R_AARCH64_IRELATIVE` (type `1032`) | In-place rewrite of the 4 ARM MTE IFUNC relocations in `.rela.dyn` to `R_AARCH64_RELATIVE` (type `1027`) targeting non-MTE fallbacks |
| **`strerror_r` ABI** | OHOS musl exports XSI `int strerror_r` (`0` = success), while Chrome CDM expects GNU `char*` and immediately executes `ldrb w8, [x0]` | Export GNU `char* strerror_r` in `libwvs.so`, load with `RTLD_GLOBAL`, and place `libwvs.so` ahead of `libc.so` in `DT_NEEDED` |
| **Unwind / Builtins** | `libclang_rt.builtins.a` hides `__udivti3`; `libunwind.a` symbols get stripped unless explicitly exported | Implement `__udivti3` + force-keep `_Unwind_*` with `-Wl,--export-dynamic-symbol=...` in `libwvs.so` |
| **Hvigor Packaging** | Default `strip: true` strips `libwidevinecdm.so`, breaking Widevine's internal integrity checks | Require `nativeLib.debugSymbol.strip = false` and enforce byte-for-byte SHA-256 parity via `verify_hap_cdm.py` |
| **`OH_AudioCodec` AAC** | Setting `OH_MD_KEY_AAC_IS_ADTS = 0` routes OpenHarmony `FFmpegAACDecoderPlugin::CheckAdts()` to `aac_latm`, rejecting raw MP4 AAC packets (`ret: -8`) | Set `OH_MD_KEY_AAC_IS_ADTS = 1` together with `OH_MD_KEY_CODEC_CONFIG` (AudioSpecificConfig from `esds`), and rebuild `OH_AudioRenderer` when HE-AAC SBR changes output sample rate (`24 kHz → 48 kHz`) |
| **Video Aspect Ratio** | Fixed full-screen `XComponent` stretches non-16:9 cinema frames when surface geometry lags behind layout | Size `XComponent` dynamically with `vp2px()` and propagate `surfaceWidth`/`surfaceHeight` to `GlesYuvRenderer` (`GL_UNPACK_ROW_LENGTH` stride upload + exact NDC projection) |

For deeper technical details, read:
- **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** — Thread model, memory bounds, CENC subsample pipeline, GLES3 shaders, OHAudio clock sync.
- **[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)** — CDM acquisition notes, ELF patching for newer CDM versions, HAP verification, device sideloading & troubleshooting.

---

## License & Disclaimer / 许可与免责声明

- All original source code and scripts in this repository are licensed under the **[MIT License](LICENSE)**.
- `native/cdm/content_decryption_module*.h` are Copyright The Chromium Authors and licensed under the BSD-3-Clause license; see **[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)**.
- This project is an independent technical compatibility layer and media playback kernel for HarmonyOS NEXT. Widevine is a trademark of Google LLC; HarmonyOS is a trademark of Huawei Technologies Co., Ltd. Users are solely responsible for complying with applicable DRM, copyright, and content provider terms of service.
