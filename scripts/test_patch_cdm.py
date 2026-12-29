#!/usr/bin/env python3
"""
Unit tests for scripts/patch_cdm.py using synthetic in-memory AArch64 ELF64
shared objects (no proprietary binaries required).

SPDX-License-Identifier: MIT
"""

import struct
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import patch_cdm  # noqa: E402


# Minimal AArch64 instruction encoders for unit-test resolver snippets.
BTI_C = 0xD503245F
NOP = 0xD503201F
RET = 0xD65F03C0


def enc_adr(rd: int, imm_bytes: int) -> int:
    imm = imm_bytes & ((1 << 21) - 1)
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F)


def enc_adrp(rd: int, pc: int, page_target: int) -> int:
    delta_pages = (page_target - (pc & ~0xFFF)) >> 12
    imm = delta_pages & ((1 << 21) - 1)
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return (1 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F)


def enc_add_imm64(rd: int, rn: int, imm12: int) -> int:
    return (1 << 31) | (0x11 << 24) | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def enc_mov_reg64(rd: int, rm: int) -> int:
    # ORR Xd, XZR, Xm
    return (1 << 31) | (1 << 29) | (0x0A << 24) | ((rm & 0x1F) << 16) | (31 << 5) | (rd & 0x1F)


def enc_tbz(rt: int, bit: int, imm_bytes: int) -> int:
    b5 = (bit >> 5) & 1
    b40 = bit & 0x1F
    imm14 = (imm_bytes >> 2) & 0x3FFF
    return (b5 << 31) | (0x36 << 24) | (b40 << 19) | (imm14 << 5) | (rt & 0x1F)


def enc_ldr_uimm64(rt: int, rn: int, offset_bytes: int) -> int:
    assert offset_bytes % 8 == 0
    imm12 = (offset_bytes // 8) & 0xFFF
    return 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def enc_csel_eq64(rd: int, rn: int, rm: int) -> int:
    # CSEL Xd, Xn, Xm, EQ (cond=0)
    return 0x9A800000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def build_synthetic_elf(
    *,
    needed: List[str],
    text_insns: List[int],
    text_vaddr: int = 0x10000,
    irelatives: Optional[List[Tuple[int, int]]] = None,
    irelative_section: str = ".rela.dyn",
    rel_got_entries: Optional[List[Tuple[int, int]]] = None,
    und_syms: Optional[List[Tuple[str, int]]] = None,
    def_syms: Optional[List[Tuple[str, int]]] = None,
    embedded_version: Optional[bytes] = None,
) -> bytes:
    """Build a minimal valid 64-bit little-endian AArch64 ELF shared object."""
    irelatives = irelatives or []
    rel_got_entries = rel_got_entries or []
    und_syms = und_syms or []
    def_syms = def_syms or []

    # Build .dynstr
    dynstr = bytearray(b"\0")
    str_offsets: Dict[str, int] = {}

    def add_dynstr(s: str) -> int:
        if s not in str_offsets:
            str_offsets[s] = len(dynstr)
            dynstr.extend(s.encode("ascii") + b"\0")
        return str_offsets[s]

    for lib in needed:
        add_dynstr(lib)
    for name, _ in und_syms:
        add_dynstr(name)
    for name, _ in def_syms:
        add_dynstr(name)

    # Build .dynamic
    dynamic = bytearray()
    for lib in needed:
        dynamic.extend(struct.pack("<qQ", patch_cdm.DT_NEEDED, str_offsets[lib]))
    dynamic.extend(struct.pack("<qQ", patch_cdm.DT_NULL, 0))

    # Build .dynsym (entry 0 is null symbol)
    dynsym = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for name, bind in und_syms:
        st_info = (bind << 4) | 2  # STT_FUNC
        dynsym.extend(struct.pack("<IBBHQQ", str_offsets[name], st_info, 0, 0, 0, 0))
    for name, bind in def_syms:
        st_info = (bind << 4) | 2
        dynsym.extend(struct.pack("<IBBHQQ", str_offsets[name], st_info, 0, 1, text_vaddr, 4))

    # Build .rela.dyn and optional .rela.plt
    rela_dyn = bytearray()
    rela_plt = bytearray()
    for got_va, target_va in rel_got_entries:
        rela_dyn.extend(struct.pack("<QQq", got_va, patch_cdm.R_AARCH64_RELATIVE, target_va))
    for got_va, resolver_va in irelatives:
        target_buf = rela_plt if irelative_section == ".rela.plt" else rela_dyn
        target_buf.extend(struct.pack("<QQq", got_va, patch_cdm.R_AARCH64_IRELATIVE, resolver_va))

    # Build .text
    text_bytes = bytearray()
    for insn in text_insns:
        text_bytes.extend(struct.pack("<I", insn))
    if not text_bytes:
        text_bytes.extend(struct.pack("<I", RET))

    rodata = bytearray(embedded_version or b"synthetic")

    # Build .shstrtab
    sec_names = ["", ".text", ".rodata", ".dynstr", ".dynsym", ".dynamic", ".rela.dyn"]
    if rela_plt:
        sec_names.append(".rela.plt")
    sec_names.append(".shstrtab")

    shstrtab = bytearray()
    shstr_off_map: Dict[str, int] = {}
    for nm in sec_names:
        shstr_off_map[nm] = len(shstrtab)
        shstrtab.extend(nm.encode("ascii") + b"\0")

    # Layout:
    #   [0x0000 .. 0x0040) ELF64 header
    #   [0x0040 .. 0x00B0) 2 program headers (PT_LOAD RX for .text, PT_LOAD RW for metadata)
    #   [0x1000 ..       ) .text (mapped at text_vaddr)
    #   [0x2000 ..       ) .rodata, .dynstr, .dynsym, .dynamic, .rela.dyn, .rela.plt, .shstrtab, shdrs
    ehdr_size = 64
    phdr_size = 56
    phnum = 2
    text_off = 0x1000
    data_off = 0x2000
    data_vaddr = text_vaddr + 0x10000

    out = bytearray(data_off)
    out[text_off : text_off + len(text_bytes)] = text_bytes

    def append_sec(blob: bytes, align: int = 8) -> Tuple[int, int]:
        while len(out) % align != 0:
            out.append(0)
        off = len(out)
        out.extend(blob)
        return off, len(blob)

    ro_off, ro_sz = append_sec(rodata)
    dynstr_off, dynstr_sz = append_sec(dynstr)
    dynsym_off, dynsym_sz = append_sec(dynsym)
    dynamic_off, dynamic_sz = append_sec(dynamic)
    reladyn_off, reladyn_sz = append_sec(rela_dyn)
    relaplt_off, relaplt_sz = (append_sec(rela_plt) if rela_plt else (0, 0))
    shstr_off, shstr_sz = append_sec(shstrtab)
    data_filesz = len(out) - data_off

    while len(out) % 8 != 0:
        out.append(0)
    shoff = len(out)

    # Section headers
    shdrs: List[bytes] = []
    shdrs.append(struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    shdrs.append(
        struct.pack("<IIQQQQIIQQ", shstr_off_map[".text"], 1, 6, text_vaddr, text_off, len(text_bytes), 0, 0, 4, 0)
    )
    shdrs.append(
        struct.pack("<IIQQQQIIQQ", shstr_off_map[".rodata"], 1, 2, data_vaddr + (ro_off - data_off), ro_off, ro_sz, 0, 0, 8, 0)
    )
    shdrs.append(
        struct.pack("<IIQQQQIIQQ", shstr_off_map[".dynstr"], 3, 2, data_vaddr + (dynstr_off - data_off), dynstr_off, dynstr_sz, 0, 0, 1, 0)
    )
    shdrs.append(
        struct.pack("<IIQQQQIIQQ", shstr_off_map[".dynsym"], 11, 2, data_vaddr + (dynsym_off - data_off), dynsym_off, dynsym_sz, 3, 1, 8, 24)
    )
    shdrs.append(
        struct.pack("<IIQQQQIIQQ", shstr_off_map[".dynamic"], 6, 3, data_vaddr + (dynamic_off - data_off), dynamic_off, dynamic_sz, 3, 0, 8, 16)
    )
    shdrs.append(
        struct.pack("<IIQQQQIIQQ", shstr_off_map[".rela.dyn"], 4, 2, data_vaddr + (reladyn_off - data_off), reladyn_off, reladyn_sz, 4, 0, 8, 24)
    )
    if rela_plt:
        shdrs.append(
            struct.pack("<IIQQQQIIQQ", shstr_off_map[".rela.plt"], 4, 2, data_vaddr + (relaplt_off - data_off), relaplt_off, relaplt_sz, 4, 0, 8, 24)
        )
    shstrndx = len(shdrs)
    shdrs.append(
        struct.pack("<IIQQQQIIQQ", shstr_off_map[".shstrtab"], 3, 0, 0, shstr_off, shstr_sz, 0, 0, 1, 0)
    )
    for sh in shdrs:
        out.extend(sh)

    # ELF64 header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,              # ET_DYN
        183,            # EM_AARCH64
        1,              # EV_CURRENT
        0,              # e_entry
        ehdr_size,      # e_phoff
        shoff,          # e_shoff
        0,              # e_flags
        ehdr_size,      # e_ehsize
        phdr_size,      # e_phentsize
        phnum,          # e_phnum
        64,             # e_shentsize
        len(shdrs),     # e_shnum
        shstrndx,       # e_shstrndx
    )
    out[0:ehdr_size] = ehdr

    # Program headers: PT_LOAD (RX) for .text, PT_LOAD (RW) for metadata/data
    ph_text = struct.pack(
        "<IIQQQQQQ",
        patch_cdm.PT_LOAD,
        0x5,            # PF_R | PF_X
        text_off,
        text_vaddr,
        text_vaddr,
        len(text_bytes),
        len(text_bytes),
        0x1000,
    )
    ph_data = struct.pack(
        "<IIQQQQQQ",
        patch_cdm.PT_LOAD,
        0x6,            # PF_R | PF_W
        data_off,
        data_vaddr,
        data_vaddr,
        data_filesz,
        data_filesz,
        0x1000,
    )
    out[ehdr_size : ehdr_size + phdr_size] = ph_text
    out[ehdr_size + phdr_size : ehdr_size + 2 * phdr_size] = ph_data
    return bytes(out)


class PatchCdmTests(unittest.TestCase):
    def test_auto_resolve_adrp_add_mte_resolver(self) -> None:
        # Layout at 0x10000:
        #   0x10000: fallback target (`bti c; ret`)
        #   0x10010: resolver mimicking Chrome Widevine MTE IFUNC
        #   0x1003c: MTE-enabled target (`bti c; ret`)
        text_va = 0x10000
        insns = [
            BTI_C,                                  # 0x10000 fallback target
            RET,                                    # 0x10004
            NOP,                                    # 0x10008
            NOP,                                    # 0x1000c
            BTI_C,                                  # 0x10010 resolver entry
            enc_mov_reg64(8, 0),                    # 0x10014 mov x8, x0
            enc_adrp(0, 0x10018, 0x10000),          # 0x10018 adrp x0, 0x10000
            enc_add_imm64(0, 0, 0),                 # 0x1001c add x0, x0, #0 -> 0x10000
            enc_tbz(8, 62, 0x18),                   # 0x10020 tbz x8, #62, 0x10038
            enc_ldr_uimm64(8, 1, 16),               # 0x10024 ldr x8, [x1, #16]
            0xF26E011F,                             # 0x10028 tst x8, #0x40000
            NOP,                                    # 0x1002c
            enc_adr(8, 0x0C),                       # 0x10030 adr x8, #12 -> 0x1003c
            enc_csel_eq64(0, 0, 8),                 # 0x10034 csel x0, x0, x8, eq
            RET,                                    # 0x10038 ret
            BTI_C,                                  # 0x1003c MTE target
            RET,                                    # 0x10040
        ]
        elf = build_synthetic_elf(
            needed=["libdl.so.2", "libc.so.6"],
            text_insns=insns,
            text_vaddr=text_va,
            irelatives=[(0x20000, 0x10010)],
        )
        res = patch_cdm.auto_resolve_irelative(elf, 0x10010)
        self.assertTrue(res.ok, res.reason)
        self.assertEqual(res.target_vaddr, 0x10000)
        self.assertEqual(res.target_first_insn, BTI_C)

    def test_auto_resolve_rejects_disagreement_between_legacy_and_ifunc_arg(self) -> None:
        # Resolver returns 0x10000 when bit 62 == 0, but returns 0x10020 when bit 62 == 1.
        insns = [
            BTI_C,                        # 0x10000 target A
            RET,                          # 0x10004
            BTI_C,                        # 0x10008 resolver
            enc_mov_reg64(8, 0),          # 0x1000c mov x8, x0
            enc_adr(0, -0x10),            # 0x10010 x0 = 0x10000
            enc_tbz(8, 62, 0x08),         # 0x10014 tbz x8, #62, 0x1001c
            enc_adr(0, 0x08),             # 0x10018 x0 = 0x10020
            RET,                          # 0x1001c
            BTI_C,                        # 0x10020 target B
            RET,                          # 0x10024
        ]
        elf = build_synthetic_elf(needed=["libdl.so.2", "libc.so.6"], text_insns=insns)
        res = patch_cdm.auto_resolve_irelative(elf, 0x10008)
        self.assertFalse(res.ok)
        self.assertIn("disagrees", res.reason)

    def test_glibc234_dt_needed_reordering_and_rela_plt_patching(self) -> None:
        # Newer glibc 2.34+ style: libc.so.6 comes BEFORE libgcc_s.so.1, no libdl/libpthread,
        # and IRELATIVE placed inside .rela.plt.
        insns = [
            BTI_C,                        # 0x10000 fallback
            RET,                          # 0x10004
            BTI_C,                        # 0x10008 resolver
            enc_adr(0, -0x0C),            # 0x1000c -> 0x10000
            RET,                          # 0x10010
        ]
        elf = build_synthetic_elf(
            needed=["libc.so.6", "libm.so.6", "libgcc_s.so.1"],
            text_insns=insns,
            irelatives=[(0x20008, 0x10008)],
            irelative_section=".rela.plt",
            und_syms=[("strerror_r", patch_cdm.STB_GLOBAL), ("__ctype_b_loc", patch_cdm.STB_GLOBAL)],
        )
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "cdm.orig.so"
            dst = Path(td) / "cdm.patched.so"
            src.write_bytes(elf)
            patch_cdm.patch_elf(src, dst, {}, auto_detect_libc=False)
            needed, irel = patch_cdm.inspect_elf(dst.read_bytes())
            self.assertEqual(irel, [])
            self.assertIn("libwvs.so", needed)
            self.assertIn("libc.so", needed)
            self.assertLess(needed.index("libwvs.so"), needed.index("libc.so"))
            self.assertTrue(patch_cdm.verify_patched(dst, auto_detect_libc=False))

    def test_symbol_compat_detects_missing_global_and_ignores_weak(self) -> None:
        cdm = build_synthetic_elf(
            needed=["libdl.so.2", "libc.so.6"],
            text_insns=[RET],
            und_syms=[
                ("malloc", patch_cdm.STB_GLOBAL),
                ("strerror_r", patch_cdm.STB_GLOBAL),
                ("__ctype_b_loc", patch_cdm.STB_GLOBAL),
                ("new_glibc_238_func", patch_cdm.STB_GLOBAL),
                ("weak_optional_hook", patch_cdm.STB_WEAK),
            ],
        )
        fake_libc = build_synthetic_elf(
            needed=[],
            text_insns=[RET],
            def_syms=[("malloc", patch_cdm.STB_GLOBAL), ("strerror_r", patch_cdm.STB_GLOBAL)],
        )
        fake_shim = build_synthetic_elf(
            needed=[],
            text_insns=[RET],
            def_syms=[("strerror_r", patch_cdm.STB_GLOBAL), ("__ctype_b_loc", patch_cdm.STB_GLOBAL)],
        )
        with tempfile.TemporaryDirectory() as td:
            libc_path = Path(td) / "libc.so"
            libc_path.write_bytes(fake_libc)
            report = patch_cdm.check_symbol_compat(
                cdm, shim_bytes=fake_shim, shim_label="fake_wvs", ohos_libc_path=libc_path
            )
            self.assertFalse(report.ok)
            self.assertEqual(report.missing_global, ["new_glibc_238_func"])
            self.assertEqual(report.missing_weak, ["weak_optional_hook"])
            self.assertEqual(report.shim_overrides, ["strerror_r"])

    def test_symbol_compat_fails_if_shim_lacks_strerror_r(self) -> None:
        cdm = build_synthetic_elf(
            needed=["libdl.so.2", "libc.so.6"],
            text_insns=[RET],
            und_syms=[("strerror_r", patch_cdm.STB_GLOBAL)],
        )
        fake_libc = build_synthetic_elf(
            needed=[],
            text_insns=[RET],
            def_syms=[("strerror_r", patch_cdm.STB_GLOBAL)],
        )
        broken_shim = build_synthetic_elf(needed=[], text_insns=[RET], def_syms=[])
        with tempfile.TemporaryDirectory() as td:
            libc_path = Path(td) / "libc.so"
            libc_path.write_bytes(fake_libc)
            report = patch_cdm.check_symbol_compat(
                cdm, shim_bytes=broken_shim, shim_label="broken_wvs", ohos_libc_path=libc_path
            )
            self.assertFalse(report.ok)
            self.assertEqual(report.missing_critical_overrides, ["strerror_r"])


if __name__ == "__main__":
    unittest.main()
