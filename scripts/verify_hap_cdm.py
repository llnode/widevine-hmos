#!/usr/bin/env python3
"""
Verify HarmonyOS NEXT HAP packaging for Widevine CDM deployment.

Checks:
  1. libs/arm64-v8a/libwidevinecdm.so exists inside the .hap
  2. libs/arm64-v8a/libwvs.so exists inside the .hap
  3. libs/arm64-v8a/libwidevine_player.so (or custom --player-lib) exists
  4. In-HAP libwidevinecdm.so has clean DT_NEEDED (libwvs.so before libc.so)
     and zero R_AARCH64_IRELATIVE entries
  5. When --patched-cdm is provided, verifies byte-for-byte SHA-256 equality
     (catches accidental Hvigor `nativeLib.debugSymbol.strip = true` stripping
     that corrupts Widevine CDM integrity checks).

SPDX-License-Identifier: MIT
"""

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path

from patch_cdm import inspect_elf


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify unstripped Widevine CDM and native libs inside a HarmonyOS HAP")
    ap.add_argument("hap", type=Path, help="Path to built .hap package")
    ap.add_argument(
        "--patched-cdm",
        type=Path,
        help="Optional path to reference patched libwidevinecdm.so for exact SHA-256 check",
    )
    ap.add_argument(
        "--player-lib",
        default="libwidevine_player.so",
        help="Expected player NAPI shared library filename (default: libwidevine_player.so)",
    )
    args = ap.parse_args()

    if not args.hap.is_file():
        print(f"ERROR: HAP not found: {args.hap}", file=sys.stderr)
        return 1

    with zipfile.ZipFile(args.hap, "r") as zf:
        names = set(zf.namelist())
        required = [
            "libs/arm64-v8a/libwidevinecdm.so",
            "libs/arm64-v8a/libwvs.so",
            f"libs/arm64-v8a/{args.player_lib}",
        ]
        missing = [r for r in required if r not in names]
        if missing:
            print(f"FAIL: Missing required arm64-v8a libraries in HAP: {missing}", file=sys.stderr)
            return 1

        print("Native arm64-v8a libraries in HAP:")
        for entry in sorted(n for n in names if n.startswith("libs/arm64-v8a/")):
            info = zf.getinfo(entry)
            print(f"  - {entry:48s} ({info.file_size:>10d} bytes)")

        cdm_bytes = zf.read("libs/arm64-v8a/libwidevinecdm.so")
        hap_sha = sha256_bytes(cdm_bytes)
        print(f"\nIn-HAP libwidevinecdm.so SHA-256: {hap_sha}")

        needed, irel = inspect_elf(cdm_bytes)
        print(f"  DT_NEEDED: {needed}")
        print(f"  R_AARCH64_IRELATIVE count: {len(irel)}")

        if any(n not in {"libwvs.so", "libc.so"} for n in needed):
            print("FAIL: Unexpected DT_NEEDED entries in packaged libwidevinecdm.so", file=sys.stderr)
            return 1
        if "libwvs.so" not in needed or "libc.so" not in needed or needed.index("libwvs.so") > needed.index("libc.so"):
            print("FAIL: libwvs.so must precede libc.so in packaged libwidevinecdm.so", file=sys.stderr)
            return 1
        if irel:
            print("FAIL: Packaged libwidevinecdm.so still contains R_AARCH64_IRELATIVE entries", file=sys.stderr)
            return 1

        if args.patched_cdm:
            ref_bytes = args.patched_cdm.read_bytes()
            ref_sha = sha256_bytes(ref_bytes)
            print(f"Reference patched CDM   SHA-256: {ref_sha}")
            if hap_sha != ref_sha:
                print(
                    "FAIL: In-HAP libwidevinecdm.so differs from reference patched CDM!\n"
                    "      Ensure entry/build-profile.json5 sets:\n"
                    '        "nativeLib": { "debugSymbol": { "strip": false } }',
                    file=sys.stderr,
                )
                return 1
            print("PASS: Packaged libwidevinecdm.so is byte-for-byte identical (unstripped).")
        else:
            print("PASS: Packaged libwidevinecdm.so passed ELF checks.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
