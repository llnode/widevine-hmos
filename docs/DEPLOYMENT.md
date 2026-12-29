# Deployment & Verification Guide / 部署与验证指南

This guide walks through obtaining and patching your own `libwidevinecdm.so`, integrating `widevine-hmos` into a HarmonyOS NEXT HAP, and verifying packaging integrity before deploying to a device.

---

## 1. Obtaining `libwidevinecdm.so` (User-Supplied)

`widevine-hmos` does **not** ship `libwidevinecdm.so`. Obtain an official **Linux AArch64 (`linux_arm64`)** Widevine CDM binary (e.g., extracted from an official Linux ARM64 Chromium/Chrome or Widevine component distribution).

Inspect the binary first to confirm architecture and relocations:

```bash
python3 scripts/patch_cdm.py --inspect /path/to/libwidevinecdm.orig.so
```

Expected output for Widevine CDM `4.10.3112.0` (`linux_arm64`, with `DEVECO_SDK_HOME` sourced):

```text
File     : /path/to/libwidevinecdm.orig.so (20041928 bytes, sha256=46a70f3a...ea4da3c)
Registry : KNOWN 4.10.3112.0 (orig)
DT_NEEDED (6):
  - libdl.so.2 -> libwvs.so
  - libpthread.so.0 -> libwvs.so
  - libm.so.6 -> libc.so
  - libgcc_s.so.1 -> libwvs.so
  - libc.so.6 -> libc.so
  - ld-linux-aarch64.so.1 -> libwvs.so
R_AARCH64_IRELATIVE (4):
  - sec=.rela.dyn file_off=0x1ef10 got=0x132bf30 resolver=0x11f0ec0 (pinned -> 0xe56f5c; auto -> 0xe56f5c [bti c]; MATCH)
  - sec=.rela.dyn file_off=0x1ef28 got=0x132bf38 resolver=0x11f0e5c (pinned -> 0xe56f5c; auto -> 0xe56f5c [bti c]; MATCH)
  - sec=.rela.dyn file_off=0x1ef40 got=0x132bf40 resolver=0x11f0df8 (pinned -> 0xe56f5c; auto -> 0xe56f5c [bti c]; MATCH)
  - sec=.rela.dyn file_off=0x1ef58 got=0x132bf48 resolver=0x11f2acc (pinned -> 0x11f2b50; auto -> 0x11f2b50 [bti c]; MATCH)
Symbol audit (179 UND dynamic symbols; shim=built-in KNOWN_WVS_EXPORTS):
  OHOS libc.so: .../openharmony/native/sysroot/usr/lib/aarch64-linux-ohos/libc.so
  Covered: 149 via OHOS libc.so, 22 via libwvs.so (+ 1 ABI override: strerror_r@GLIBC_2.17)
  PASS: 100% of non-weak UND symbols satisfied by libwvs.so + OHOS libc.so.
```

---

## 2. Patching `libwidevinecdm.so` In-Place

For reproducible CI/release builds locked to a verified SHA-256 in [`scripts/cdm_versions.json`](../scripts/cdm_versions.json):

```bash
python3 scripts/patch_cdm.py \
  --strict-known --require-version 4.10.3112.0 \
  /path/to/libwidevinecdm.orig.so \
  /path/to/your-app/entry/libs/arm64-v8a/libwidevinecdm.so
```

The script automatically runs `--verify` (including dynamic symbol coverage against `libwvs.so` and auto-detected `$DEVECO_SDK_HOME/.../libc.so`) and verifies exact `patched_sha256` parity for known versions.

### Adapting to Newer CDM Versions

When Google ships a newer `linux_arm64` Widevine CDM build:

1. Run `--inspect` (with `DEVECO_SDK_HOME` sourced or `--ohos-libc` / `--shim-so` passed) to audit the new binary before touching anything:
   ```bash
   python3 scripts/patch_cdm.py --inspect --emit-lock-entry /path/to/new_cdm.orig.so
   ```
2. `patch_cdm.py` includes a **pure-Python AArch64 static IFUNC evaluator** that evaluates each `R_AARCH64_IRELATIVE` resolver under both legacy (`hwcap = 0`) and `_IFUNC_ARG_HWCAP` (`hwcap = 0, hwcap2 = 0`) baseline vectors, verifies both paths return the exact same executable (`PF_X`) target address, and checks every undefined dynamic symbol (`UND`) against `libwvs.so` + OHOS `libc.so`.
3. If the symbol audit reports any newly imported `GLOBAL` glibc symbol not present in OHOS `libc.so`, implement and export it in `native/wv_glibc_shim.c` first.
4. If a future resolver uses an unsupported AArch64 instruction, disassemble it with `llvm-objdump -d --start-address=0x<RESOLVER> --stop-address=0x<RESOLVER+0x80> new_cdm.orig.so` and supply explicit overrides:
   ```bash
   python3 scripts/patch_cdm.py \
     /path/to/new_cdm.orig.so \
     /path/to/new_cdm.patched.so \
     --map 0xRESOLVER1=0xFALLBACK1 \
     --map 0xRESOLVER2=0xFALLBACK2 \
     --emit-lock-entry
   ```
5. After confirming playback on device, append the printed JSON snippet to [`scripts/cdm_versions.json`](../scripts/cdm_versions.json) so downstream builds can pin it via `--strict-known`.

---

## 3. Integrating into a HarmonyOS NEXT Project

### 3.1 File Placement

```text
your-app/entry/
├── build-profile.json5                  # strip: false + arm64-v8a
├── oh-package.json5                     # libwidevine_player.so types dependency
├── libs/arm64-v8a/
│   └── libwidevinecdm.so                # Patched, unstripped CDM (gitignored!)
└── src/main/
    ├── module.json5                     # ohos.permission.INTERNET
    └── cpp/                             # Contents of widevine-hmos/native/
        ├── CMakeLists.txt
        ├── wv_glibc_shim.c
        ├── wv_cdm_host.hpp
        ├── mp4_cenc_demuxer.hpp
        ├── gles_yuv_renderer.hpp
        ├── audio_engine.hpp
        ├── rcp_fetcher.hpp
        ├── widevine_player_napi.cpp
        ├── cdm/
        └── types/libwidevine_player/
```

### 3.2 Mandatory `entry/build-profile.json5` Settings

See [`examples/harmonyos/build-profile.json5.snippet`](../examples/harmonyos/build-profile.json5.snippet). The single most important setting is:

```json5
"nativeLib": {
  "debugSymbol": {
    "strip": false
  }
}
```

> [!WARNING]
> If `strip` is left at its default (`true`), Hvigor runs `llvm-strip` over `entry/libs/arm64-v8a/libwidevinecdm.so`, which breaks Widevine CDM's internal integrity checks at runtime.

### 3.3 Recommended Out-of-Tree / Clean Build Practice

Keep `libwidevinecdm.so`, `.hvigor/`, `oh_modules/`, and CMake build directories out of version control (`.gitignore` already ignores `*widevinecdm*`, `*.so`, and `*.hap`). Copy the patched CDM into your build staging directory at build time.

---

## 4. Verifying the Built HAP

After running `hvigorw assembleHap`, verify the packaged native libraries and confirm `libwidevinecdm.so` was **not** stripped or modified:

```bash
python3 scripts/verify_hap_cdm.py \
  entry/build/default/outputs/default/entry-default-unsigned.hap \
  --patched-cdm /path/to/libwidevinecdm.patched.so \
  --strict-known
```

A healthy HAP reports:
- `libs/arm64-v8a/libwidevinecdm.so` — exact SHA-256 match (and registry match under `--strict-known`), `DT_NEEDED` contains only `libwvs.so` (first) and `libc.so`, `R_AARCH64_IRELATIVE` count = `0`.
- `libs/arm64-v8a/libwvs.so` — present, and its actual exported `.dynsym` symbols + OHOS `libc.so` satisfy 100% of non-weak `UND` symbols in `libwidevinecdm.so` (including GNU `strerror_r`).
- `libs/arm64-v8a/libwidevine_player.so` — present.

---

## 5. Standalone CMake Cross-Compilation (CI / Local Sanity Check)

You can compile `libwvs.so` and `libwidevine_player.so` with the HarmonyOS NDK without building a full HAP:

```bash
source "$HOME/Library/Developer/HarmonyOS/command-line-tools/env.sh"

cmake -S native -B /tmp/widevine-hmos-build -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$DEVECO_SDK_HOME/default/openharmony/native/build/cmake/ohos.toolchain.cmake" \
  -DOHOS_ARCH=arm64-v8a \
  -DOHOS_STL=c++_shared \
  -DHMS_NATIVE_SYSROOT="$DEVECO_SDK_HOME/default/hms/native/sysroot"

cmake --build /tmp/widevine-hmos-build
```

Inspect exported shim symbols with `llvm-nm -D /tmp/widevine-hmos-build/libwvs.so` to verify `strerror_r`, `__ctype_b_loc`, `__xstat64`, `__udivti3`, and `_Unwind_*` are all globally exported (`T` / `D`).

---

## 6. Troubleshooting / 常见问题排查

| Symptom | Root Cause | Fix |
|---|---|---|
| `dlopen libwidevinecdm.so` fails with relocation error (`type 1032`) | Unpatched `R_AARCH64_IRELATIVE` entries in `.rela.dyn` | Run `scripts/patch_cdm.py` and verify `R_AARCH64_IRELATIVE count: 0` |
| `SIGSEGV` at `0x0` inside `libwidevinecdm.so` (`ldrb w8, [x0]`) | OHOS musl XSI `strerror_r` resolved ahead of `libwvs.so` | Ensure `libwvs.so` is loaded with `RTLD_GLOBAL` first and precedes `libc.so` in `DT_NEEDED` |
| `dlopen` missing `_Unwind_*` or `__udivti3` | Linker dropped archive symbols from `libwvs.so` | Keep the `-Wl,--export-dynamic-symbol=...` link flags in `native/CMakeLists.txt` |
| `CreateCdmInstance` / `Initialize` fails or rejects license silently | Hvigor stripped `libwidevinecdm.so` during HAP packaging | Set `nativeLib.debugSymbol.strip = false` and re-check with `scripts/verify_hap_cdm.py` |
| Video plays smoothly but zero audio (`OH_AudioCodec` error `-8`) | `OH_MD_KEY_AAC_IS_ADTS` set to `0` (`aac_latm` mismatch) | Keep `OH_MD_KEY_AAC_IS_ADTS = 1` + `OH_MD_KEY_CODEC_CONFIG` (`esds` AudioSpecificConfig) |
| Audio plays at half speed / wrong pitch on HE-AAC streams | `OH_AudioRenderer` remained at 24 kHz core rate after SBR decoded 48 kHz | Handled automatically by `AudioEngine::OnCodecStreamChanged` + first-output `GetOutputDescription` check |
| Video appears stretched or squashed | `XComponent` size or `surfaceWidth`/`surfaceHeight` mismatch | Compute `XComponent` dimensions from `videoWidth / videoHeight` and pass `uiCtx.vp2px()` dimensions to `setSurface()` |
