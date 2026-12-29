#!/usr/bin/env python3
"""
In-place ELF compatibility patcher for loading Google Chrome linux_arm64
libwidevinecdm.so on HarmonyOS NEXT (aarch64-linux-ohos / OHOS musl).

Modifications (strictly in-place; zero section, offset, or code-byte shifts):
  1. Rewrite the 6 glibc DT_NEEDED strings inside .dynstr to 'libwvs.so' /
     'libc.so' (HarmonyOS HAP native libraries must end in '.so' with no
     version suffixes, and 'libwvs.so' MUST precede 'libc.so' so GNU
     char* strerror_r shadows OHOS musl's XSI int strerror_r).
  2. Convert R_AARCH64_IRELATIVE (IFUNC, type 1032) entries in .rela.dyn to
     R_AARCH64_RELATIVE (type 1027) targeting verified non-MTE baseline
     fallback routines (OHOS musl ldso does not implement REL_IRELATIVE).

SPDX-License-Identifier: MIT
"""

import argparse
import hashlib
import struct
import sys
from pathlib import Path
from typing import Dict, List, Tuple

R_AARCH64_RELATIVE = 1027   # 0x403
R_AARCH64_IRELATIVE = 1032  # 0x408

# Note: replacement strings must be <= original string length for in-place write.
# libwvs.so (9 bytes) precedes libc.so (7 bytes) so GNU strerror_r resolves first.
NEEDED_MAP: Dict[str, str] = {
    "libdl.so.2": "libwvs.so",
    "libpthread.so.0": "libwvs.so",
    "libm.so.6": "libc.so",
    "libgcc_s.so.1": "libwvs.so",
    "libc.so.6": "libc.so",
    "ld-linux-aarch64.so.1": "libwvs.so",
}

# Verified non-MTE baseline fallback targets for the 4 ARM MTE IFUNC resolvers
# in Google Chrome linux_arm64 Widevine CDM 4.10.3112.0.
IRELATIVE_FALLBACKS: Dict[int, int] = {
    0x11F0EC0: 0x0E56F5C,  # bti c; ret
    0x11F0E5C: 0x0E56F5C,  # bti c; ret
    0x11F0DF8: 0x0E56F5C,  # bti c; ret
    0x11F2ACC: 0x11F2B50,  # non-MTE lookup getter
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_sections(data: bytes) -> Dict[str, Tuple[int, int, int, int]]:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("Not a 64-bit little-endian ELF file")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        raise ValueError(f"Expected EM_AARCH64 (183), got e_machine={e_machine}")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: Dict[str, Tuple[int, int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (
            sh_name,
            _sh_type,
            _sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            _sh_link,
            _sh_info,
            _sh_addralign,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", data, off)
        end = data.index(b"\0", shstr_off + sh_name)
        name = data[shstr_off + sh_name : end].decode("ascii")
        sections[name] = (sh_offset, sh_size, sh_addr, sh_entsize)
    return sections


def inspect_elf(data: bytes) -> Tuple[List[str], List[Tuple[int, int, int]]]:
    sections = parse_sections(data)
    dyn_off, dyn_sz, _, _ = sections[".dynamic"]
    str_off, _str_sz, _, _ = sections[".dynstr"]
    rela_off, rela_sz, _, rela_entsz = sections[".rela.dyn"]

    needed: List[str] = []
    for pos in range(dyn_off, dyn_off + dyn_sz, 16):
        d_tag, d_val = struct.unpack_from("<qQ", data, pos)
        if d_tag == 0:
            break
        if d_tag == 1:  # DT_NEEDED
            s_start = str_off + d_val
            s_end = data.index(b"\0", s_start)
            needed.append(data[s_start:s_end].decode("ascii"))

    irelatives: List[Tuple[int, int, int]] = []
    for pos in range(rela_off, rela_off + rela_sz, rela_entsz):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
        if (r_info & 0xFFFFFFFF) == R_AARCH64_IRELATIVE:
            irelatives.append((pos, r_offset, r_addend))

    return needed, irelatives


def patch_elf(src: Path, dst: Path, extra_fallbacks: Dict[int, int]) -> None:
    raw = src.read_bytes()
    buf = bytearray(raw)
    sections = parse_sections(raw)
    fallbacks = dict(IRELATIVE_FALLBACKS)
    fallbacks.update(extra_fallbacks)

    dyn_off, dyn_sz, _, _ = sections[".dynamic"]
    str_off, _str_sz, _, _ = sections[".dynstr"]
    rela_off, rela_sz, _, rela_entsz = sections[".rela.dyn"]

    print(f"Input  CDM: {src} ({len(raw)} bytes, sha256={sha256_bytes(raw)})")

    # 1. Patch DT_NEEDED strings in-place inside .dynstr
    needed_patched = 0
    for pos in range(dyn_off, dyn_off + dyn_sz, 16):
        d_tag, d_val = struct.unpack_from("<qQ", buf, pos)
        if d_tag == 0:
            break
        if d_tag == 1:  # DT_NEEDED
            s_start = str_off + d_val
            s_end = buf.index(b"\0", s_start)
            old_name = buf[s_start:s_end].decode("ascii")
            if old_name not in NEEDED_MAP:
                raise ValueError(f"Unexpected DT_NEEDED entry: {old_name!r}")
            new_name = NEEDED_MAP[old_name]
            if len(new_name) > len(old_name):
                raise ValueError(f"Replacement {new_name!r} longer than {old_name!r}")
            encoded = new_name.encode("ascii") + b"\0" * (len(old_name) - len(new_name) + 1)
            buf[s_start : s_end + 1] = encoded
            print(f"  [DT_NEEDED]  {old_name:24s} -> {new_name}")
            needed_patched += 1

    if needed_patched != len(NEEDED_MAP):
        raise ValueError(f"Expected {len(NEEDED_MAP)} DT_NEEDED entries, patched {needed_patched}")

    # 2. Patch R_AARCH64_IRELATIVE -> R_AARCH64_RELATIVE in .rela.dyn
    irel_patched = 0
    for pos in range(rela_off, rela_off + rela_sz, rela_entsz):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", buf, pos)
        r_type = r_info & 0xFFFFFFFF
        if r_type == R_AARCH64_IRELATIVE:
            if r_addend not in fallbacks:
                raise ValueError(
                    f"Unknown R_AARCH64_IRELATIVE resolver 0x{r_addend:x} at file offset 0x{pos:x}. "
                    "Disassemble the resolver in your CDM build to identify its non-MTE fallback "
                    "target and pass --map 0xRESOLVER=0xFALLBACK."
                )
            fallback = fallbacks[r_addend]
            new_info = (r_info & ~0xFFFFFFFF) | R_AARCH64_RELATIVE
            struct.pack_into("<QQq", buf, pos, r_offset, new_info, fallback)
            print(f"  [IRELATIVE]  got=0x{r_offset:x}  resolver=0x{r_addend:x} -> RELATIVE 0x{fallback:x}")
            irel_patched += 1

    if irel_patched == 0:
        print("  [IRELATIVE]  none found (0 entries)")

    out_bytes = bytes(buf)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out_bytes)
    print(f"Output CDM: {dst} ({len(out_bytes)} bytes, sha256={sha256_bytes(out_bytes)})")


def verify_patched(path: Path) -> bool:
    data = path.read_bytes()
    needed, irel = inspect_elf(data)
    print(f"Inspecting: {path} ({len(data)} bytes, sha256={sha256_bytes(data)})")
    print(f"  DT_NEEDED ({len(needed)}): {needed}")
    print(f"  R_AARCH64_IRELATIVE count: {len(irel)}")
    for pos, got, addend in irel:
        print(f"    - file_off=0x{pos:x} got=0x{got:x} resolver=0x{addend:x}")

    ok = True
    allowed = {"libwvs.so", "libc.so"}
    if not needed or any(n not in allowed for n in needed):
        print("  FAIL: DT_NEEDED contains non-OHOS library entries.", file=sys.stderr)
        ok = False
    if "libwvs.so" not in needed or "libc.so" not in needed:
        print("  FAIL: Missing libwvs.so or libc.so in DT_NEEDED.", file=sys.stderr)
        ok = False
    elif needed.index("libwvs.so") > needed.index("libc.so"):
        print("  FAIL: libwvs.so must appear BEFORE libc.so for GNU strerror_r override.", file=sys.stderr)
        ok = False
    if irel:
        print("  FAIL: Remaining R_AARCH64_IRELATIVE entries will fail under OHOS musl ldso.", file=sys.stderr)
        ok = False
    if ok:
        print("  PASS: ELF is compatible with HarmonyOS NEXT (aarch64-linux-ohos).")
    return ok


def parse_map_args(items: List[str]) -> Dict[int, int]:
    mapping: Dict[int, int] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Invalid --map format {item!r}; expected 0xRESOLVER=0xFALLBACK")
        k, v = item.split("=", 1)
        mapping[int(k, 0)] = int(v, 0)
    return mapping


def main() -> int:
    ap = argparse.ArgumentParser(
        description="In-place ELF compatibility patcher for Chrome linux_arm64 libwidevinecdm.so on HarmonyOS NEXT"
    )
    ap.add_argument("input_so", type=Path, help="Input libwidevinecdm.so (original or patched)")
    ap.add_argument("output_so", type=Path, nargs="?", help="Output patched libwidevinecdm.so")
    ap.add_argument(
        "--inspect",
        action="store_true",
        help="Print DT_NEEDED, R_AARCH64_IRELATIVE entries, and SHA-256 without modifying the file",
    )
    ap.add_argument(
        "--verify",
        action="store_true",
        help="Verify that input_so is already patched cleanly for HarmonyOS NEXT (exit non-zero on failure)",
    )
    ap.add_argument(
        "--map",
        action="append",
        default=[],
        metavar="RESOLVER=FALLBACK",
        help="Additional/override R_AARCH64_IRELATIVE mapping (hex or dec) for newer CDM versions",
    )
    args = ap.parse_args()

    if args.inspect:
        data = args.input_so.read_bytes()
        needed, irel = inspect_elf(data)
        print(f"File: {args.input_so} ({len(data)} bytes, sha256={sha256_bytes(data)})")
        print(f"DT_NEEDED ({len(needed)}):")
        for n in needed:
            print(f"  - {n}")
        print(f"R_AARCH64_IRELATIVE ({len(irel)}):")
        for pos, got, addend in irel:
            known = IRELATIVE_FALLBACKS.get(addend)
            suffix = f" (known fallback -> 0x{known:x})" if known is not None else " (unknown)"
            print(f"  - file_off=0x{pos:x} got=0x{got:x} resolver=0x{addend:x}{suffix}")
        return 0

    if args.verify:
        return 0 if verify_patched(args.input_so) else 1

    if not args.output_so:
        ap.error("output_so is required unless --inspect or --verify is specified")

    extra = parse_map_args(args.map)
    patch_elf(args.input_so, args.output_so, extra)
    if not verify_patched(args.output_so):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
