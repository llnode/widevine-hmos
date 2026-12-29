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
     that corrupts Widevine CDM integrity checks)
  6. Matches packaged CDM SHA-256 against scripts/cdm_versions.json (optional
     --strict-known / --require-version enforcement)
  7. Audits undefined dynamic symbols of packaged libwidevinecdm.so directly
     against the packaged libs/arm64-v8a/libwvs.so (and OHOS NDK libc.so when
     provided via --ohos-libc or auto-detected via DEVECO_SDK_HOME).

SPDX-License-Identifier: MIT
"""

import argparse
import sys
import zipfile
from pathlib import Path

from patch_cdm import (
    DEFAULT_VERSIONS_JSON,
    check_symbol_compat,
    inspect_elf,
    load_known_versions,
    match_known_version,
    print_symbol_compat_report,
    sha256_bytes,
)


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
    ap.add_argument(
        "--versions-file",
        type=Path,
        default=None,
        help=f"Path to known-good CDM registry JSON (default: {DEFAULT_VERSIONS_JSON.name})",
    )
    ap.add_argument(
        "--strict-known",
        action="store_true",
        help="Require packaged CDM SHA-256 to match a registered patched_sha256 in cdm_versions.json",
    )
    ap.add_argument(
        "--require-version",
        default=None,
        metavar="VER",
        help="Require exact CDM version match in cdm_versions.json (e.g. 4.10.3112.0)",
    )
    ap.add_argument(
        "--ohos-libc",
        type=Path,
        default=None,
        help="Path to OHOS NDK aarch64-linux-ohos/libc.so for full UND symbol coverage check",
    )
    ap.add_argument(
        "--no-auto-ohos-libc",
        action="store_true",
        help="Do not auto-detect OHOS NDK libc.so from DEVECO_SDK_HOME / OHOS_SDK_NATIVE",
    )
    args = ap.parse_args()

    if not args.hap.is_file():
        print(f"ERROR: HAP not found: {args.hap}", file=sys.stderr)
        return 1

    versions = load_known_versions(args.versions_file)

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
        wvs_bytes = zf.read("libs/arm64-v8a/libwvs.so")
        hap_sha = sha256_bytes(cdm_bytes)
        known_entry, match_kind = match_known_version(hap_sha, versions)

        print(f"\nIn-HAP libwidevinecdm.so SHA-256: {hap_sha}")
        if known_entry and match_kind == "patched":
            print(f"  Registry: KNOWN patched CDM {known_entry['version']} (exact SHA-256 match)")
        elif known_entry and match_kind == "orig":
            print(f"  FAIL: In-HAP CDM is UNPATCHED {known_entry['version']}!", file=sys.stderr)
            return 1
        else:
            print("  Registry: not in cdm_versions.json")

        needed, irel = inspect_elf(cdm_bytes)
        print(f"  DT_NEEDED: {needed}")
        print(f"  R_AARCH64_IRELATIVE count: {len(irel)}")

        ok = True
        if any(n not in {"libwvs.so", "libc.so"} for n in needed):
            print("FAIL: Unexpected DT_NEEDED entries in packaged libwidevinecdm.so", file=sys.stderr)
            ok = False
        if "libwvs.so" not in needed or "libc.so" not in needed or needed.index("libwvs.so") > needed.index("libc.so"):
            print("FAIL: libwvs.so must precede libc.so in packaged libwidevinecdm.so", file=sys.stderr)
            ok = False
        if irel:
            print("FAIL: Packaged libwidevinecdm.so still contains R_AARCH64_IRELATIVE entries", file=sys.stderr)
            ok = False

        if args.strict_known and not (known_entry and match_kind == "patched"):
            print("FAIL: --strict-known requires a registered patched_sha256 in cdm_versions.json.", file=sys.stderr)
            ok = False
        if args.require_version is not None:
            if not (known_entry and match_kind == "patched" and known_entry.get("version") == args.require_version):
                print(f"FAIL: --require-version {args.require_version} did not match packaged CDM.", file=sys.stderr)
                ok = False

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
                ok = False

        # Audit UND symbols against the ACTUAL libwvs.so inside the HAP (+ OHOS libc.so if available).
        sym_report = check_symbol_compat(
            cdm_bytes,
            shim_bytes=wvs_bytes,
            shim_label="in-HAP libs/arm64-v8a/libwvs.so",
            ohos_libc_path=args.ohos_libc,
            auto_detect_libc=not args.no_auto_ohos_libc,
        )
        print_symbol_compat_report(sym_report)
        if not sym_report.ok:
            ok = False

        if not ok:
            return 1

        if args.patched_cdm:
            print("PASS: Packaged libwidevinecdm.so is byte-for-byte identical (unstripped) and symbol-verified.")
        else:
            print("PASS: Packaged libwidevinecdm.so passed ELF and symbol compatibility checks.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
