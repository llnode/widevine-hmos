#!/usr/bin/env python3
"""
In-place ELF compatibility patcher and verifier for loading Google Chrome
linux_arm64 libwidevinecdm.so on HarmonyOS NEXT (aarch64-linux-ohos / OHOS musl).

Capabilities (pure Python 3 stdlib, zero external dependencies):
  1. Known-good CDM version pinning via scripts/cdm_versions.json (matched by
     SHA-256, without distributing any proprietary binaries).
  2. Strict in-place DT_NEEDED rewriting inside .dynstr (and in-place .dynamic
     DT_NEEDED ordering repair if a newer glibc-2.34+ CDM places libc.so.6
     ahead of libwvs.so, so GNU char* strerror_r always shadows OHOS musl's
     XSI int strerror_r).
  3. In-place conversion of R_AARCH64_IRELATIVE (IFUNC, type 1032) entries in
     .rela.dyn / .rela.plt to R_AARCH64_RELATIVE (type 1027):
       - Explicit --map overrides take highest priority
       - Known-good SHA-256 registry mappings take second priority
       - Pure-Python AArch64 static IFUNC baseline evaluator resolves newer CDM
         versions automatically by double-checking both legacy (hwcap=0) and
         _IFUNC_ARG_HWCAP (hwcap=0, hwcap2=0) execution paths.
  4. Dynamic symbol (UND) compatibility audit against libwvs.so and OHOS NDK
     libc.so so newly introduced upstream glibc dependencies are caught at
     patch/build time rather than failing at device dlopen().

SPDX-License-Identifier: MIT
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

R_AARCH64_RELATIVE = 1027   # 0x403
R_AARCH64_IRELATIVE = 1032  # 0x408

PT_LOAD = 1
PF_X = 0x1
DT_NULL = 0
DT_NEEDED = 1

SHN_UNDEF = 0
STB_GLOBAL = 1
STB_WEAK = 2

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

# Known glibc SONAME -> OHOS SONAME mapping (replacement must be <= original).
# For Chrome 4.10.3112.0's 6 DT_NEEDED entries, this preserves exact byte-for-byte
# output parity with v0.1.0 while also supporting newer glibc-2.34+ binaries that
# drop libdl.so.2 / libpthread.so.0 or add librt.so.1.
NEEDED_MAP: Dict[str, str] = {
    "libdl.so.2": "libwvs.so",
    "libpthread.so.0": "libwvs.so",
    "libm.so.6": "libc.so",
    "libgcc_s.so.1": "libwvs.so",
    "libc.so.6": "libc.so",
    "ld-linux-aarch64.so.1": "libwvs.so",
    "librt.so.1": "libwvs.so",
}

# Built-in fallback registry if scripts/cdm_versions.json is not adjacent.
BUILTIN_KNOWN_VERSIONS: List[dict] = [
    {
        "version": "4.10.3112.0",
        "platform": "linux_arm64",
        "cdm_interface_versions": [10],
        "cdm_host_versions": [10, 11],
        "orig_size": 20041928,
        "orig_sha256": "46a70f3a5e37423327c3fb2e3c2b468ddd89bf28470437158ffb51af4ea4da3c",
        "patched_size": 20041928,
        "patched_sha256": "9f3949236c6dca66ea94fa23784e92ed61b870420b350fb5f4863a7e1d549590",
        "irelative_fallbacks": {
            "0x11f0ec0": "0xe56f5c",
            "0x11f0e5c": "0xe56f5c",
            "0x11f0df8": "0xe56f5c",
            "0x11f2acc": "0x11f2b50",
        },
        "notes": "Verified on HarmonyOS NEXT arm64-v8a.",
    }
]

# Legacy alias retained for backward compatibility with external callers.
IRELATIVE_FALLBACKS: Dict[int, int] = {
    0x11F0EC0: 0x0E56F5C,
    0x11F0E5C: 0x0E56F5C,
    0x11F0DF8: 0x0E56F5C,
    0x11F2ACC: 0x11F2B50,
}

# Built-in inventory of symbols exported by native/wv_glibc_shim.c + CMakeLists.txt.
# Used when --shim-so is not supplied.
KNOWN_WVS_EXPORTS: Set[str] = {
    # 13 GLIBC_2.17 shim symbols
    "__ctype_b_loc",
    "__ctype_tolower_loc",
    "__ctype_toupper_loc",
    "__fxstat64",
    "__isoc99_sscanf",
    "__isoc99_vsscanf",
    "__libc_stack_end",
    "__mbrlen",
    "__register_atfork",
    "__xstat64",
    "pthread_getaffinity_np",
    "strtoll_l",
    "strtoull_l",
    # GNU char* strerror_r override
    "strerror_r",
    # GCC_3.0 builtins + libunwind re-exports
    "__udivti3",
    "_Unwind_Backtrace",
    "_Unwind_DeleteException",
    "_Unwind_FindEnclosingFunction",
    "_Unwind_ForcedUnwind",
    "_Unwind_GetDataRelBase",
    "_Unwind_GetGR",
    "_Unwind_GetIP",
    "_Unwind_GetLanguageSpecificData",
    "_Unwind_GetRegionStart",
    "_Unwind_GetTextRelBase",
    "_Unwind_RaiseException",
    "_Unwind_Resume",
    "_Unwind_SetGR",
    "_Unwind_SetIP",
}

# Symbols that exist in OHOS musl libc.so with an incompatible GNU ABI and MUST
# therefore be shadowed by libwvs.so ahead of libc.so.
ABI_CRITICAL_SHIM_OVERRIDES: Set[str] = {
    "strerror_r",
}

# Symbols matching glibc-like naming patterns that are verified present in
# OHOS NDK aarch64-linux-ohos/libc.so (avoids false-positive warnings in
# offline mode when --ohos-libc / DEVECO_SDK_HOME is unavailable).
KNOWN_OHOS_LIBC_GLIBC_COMPAT: Set[str] = {
    "__ctype_get_mb_cur_max",
    "__memcpy_chk",
    "__strncat_chk",
    "__vsnprintf_chk",
    "pthread_getname_np",
    "pthread_setname_np",
    "strftime_l",
    "strtod_l",
    "strtof_l",
    "strtold_l",
}

# Heuristic warning patterns when full OHOS libc.so inspection is unavailable.
OFFLINE_SUSPECT_GLIBC_PATTERNS = (
    re.compile(r"^__.*_chk$"),
    re.compile(r"^__isoc(99|23)_"),
    re.compile(r"^__[fx]?stat"),
    re.compile(r"^__ctype_"),
    re.compile(r"^__libc_"),
    re.compile(r"^pthread_.*_np$"),
    re.compile(r"^backtrace"),
    re.compile(r"^gnu_get_libc_"),
    re.compile(r"^mallinfo"),
    re.compile(r"_l$"),
)

DEFAULT_VERSIONS_JSON = Path(__file__).resolve().with_name("cdm_versions.json")


@dataclass
class ProgramSegment:
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_filesz: int
    p_memsz: int


@dataclass
class IrelativeEntry:
    section: str
    file_offset: int
    got_vaddr: int
    resolver_vaddr: int


@dataclass
class DynSymbol:
    name: str
    bind: int
    shndx: int
    version: str = ""

    @property
    def is_undefined(self) -> bool:
        return self.shndx == SHN_UNDEF

    @property
    def is_weak(self) -> bool:
        return self.bind == STB_WEAK

    @property
    def is_global(self) -> bool:
        return self.bind == STB_GLOBAL

    @property
    def qualified_name(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name


@dataclass
class AutoResolveResult:
    resolver_vaddr: int
    target_vaddr: Optional[int]
    legacy_target: Optional[int]
    ifunc_arg_target: Optional[int]
    target_first_insn: Optional[int]
    reason: str

    @property
    def ok(self) -> bool:
        return self.target_vaddr is not None


@dataclass
class SymbolCompatReport:
    total_und: int
    checked_against_ohos_libc: bool
    ohos_libc_source: Optional[str]
    shim_source: str
    covered_by_libc: List[str] = field(default_factory=list)
    covered_by_shim: List[str] = field(default_factory=list)
    shim_overrides: List[str] = field(default_factory=list)
    missing_global: List[str] = field(default_factory=list)
    missing_weak: List[str] = field(default_factory=list)
    offline_warnings: List[str] = field(default_factory=list)
    missing_critical_overrides: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.missing_global and not self.missing_critical_overrides


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_known_versions(registry_path: Optional[Path] = None) -> List[dict]:
    path = registry_path or DEFAULT_VERSIONS_JSON
    if path.is_file():
        payload = json.loads(path.read_text(encoding="utf-8"))
        versions = payload.get("versions", [])
        if isinstance(versions, list):
            return versions
    return list(BUILTIN_KNOWN_VERSIONS)


def parse_version_fallbacks(entry: dict) -> Dict[int, int]:
    raw = entry.get("irelative_fallbacks", {})
    return {int(str(k), 0): int(str(v), 0) for k, v in raw.items()}


def match_known_version(
    digest: str, versions: List[dict]
) -> Tuple[Optional[dict], Optional[str]]:
    """Return (entry, 'orig'|'patched') if SHA-256 matches a known CDM entry."""
    for entry in versions:
        if entry.get("orig_sha256") == digest:
            return entry, "orig"
        if entry.get("patched_sha256") == digest:
            return entry, "patched"
    return None, None


def detect_embedded_cdm_version(data: bytes) -> Optional[str]:
    """Best-effort extraction of Widevine version string (e.g., 4.10.3112.0)."""
    matches = re.findall(rb"(?<![0-9.])(4\.10\.\d{3,5}\.\d+)(?![0-9.])", data)
    if not matches:
        return None
    # Prefer the most frequent occurrence in read-only strings.
    counts: Dict[bytes, int] = {}
    for m in matches:
        counts[m] = counts.get(m, 0) + 1
    best = max(counts.items(), key=lambda kv: kv[1])[0]
    return best.decode("ascii", errors="ignore")


def parse_program_headers(data: bytes) -> List[ProgramSegment]:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("Not a 64-bit little-endian ELF file")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        raise ValueError(f"Expected EM_AARCH64 (183), got e_machine={e_machine}")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    segs: List[ProgramSegment] = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, off)
        )
        segs.append(ProgramSegment(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))
    return segs


def vaddr_to_file_offset(vaddr: int, segments: List[ProgramSegment]) -> Optional[int]:
    for seg in segments:
        if seg.p_type == PT_LOAD and seg.p_vaddr <= vaddr < seg.p_vaddr + seg.p_filesz:
            return seg.p_offset + (vaddr - seg.p_vaddr)
    return None


def is_executable_vaddr(vaddr: int, segments: List[ProgramSegment]) -> bool:
    for seg in segments:
        if (
            seg.p_type == PT_LOAD
            and (seg.p_flags & PF_X)
            and seg.p_vaddr <= vaddr < seg.p_vaddr + seg.p_filesz
        ):
            return True
    return False


def parse_sections(data: bytes) -> Dict[str, Tuple[int, int, int, int]]:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("Not a 64-bit little-endian ELF file")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        raise ValueError(f"Expected EM_AARCH64 (183), got e_machine={e_machine}")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0 or e_shnum == 0:
        raise ValueError("ELF has no section header table")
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
        name = data[shstr_off + sh_name : end].decode("ascii", errors="replace")
        sections[name] = (sh_offset, sh_size, sh_addr, sh_entsize)
    return sections


def _read_cstr(data: bytes, offset: int) -> str:
    end = data.index(b"\0", offset)
    return data[offset:end].decode("ascii", errors="replace")


def parse_verneed_map(data: bytes, sections: Dict[str, Tuple[int, int, int, int]]) -> Dict[int, str]:
    """Map GNU symbol version index -> version string (e.g. 'GLIBC_2.17')."""
    if ".gnu.version_r" not in sections or ".dynstr" not in sections:
        return {}
    ver_off, ver_sz, _, _ = sections[".gnu.version_r"]
    str_off, _, _, _ = sections[".dynstr"]
    mapping: Dict[int, str] = {}
    pos = ver_off
    end = ver_off + ver_sz
    while pos + 16 <= end:
        _vn_version, vn_cnt, _vn_file, vn_aux, vn_next = struct.unpack_from("<HHIII", data, pos)
        aux_pos = pos + vn_aux
        for _ in range(vn_cnt):
            if aux_pos + 16 > end:
                break
            _vna_hash, _vna_flags, vna_other, vna_name, vna_next = struct.unpack_from(
                "<IHHII", data, aux_pos
            )
            mapping[vna_other & 0x7FFF] = _read_cstr(data, str_off + vna_name)
            if vna_next == 0:
                break
            aux_pos += vna_next
        if vn_next == 0:
            break
        pos += vn_next
    return mapping


def parse_dynsyms(data: bytes) -> List[DynSymbol]:
    sections = parse_sections(data)
    if ".dynsym" not in sections or ".dynstr" not in sections:
        return []
    sym_off, sym_sz, _, sym_entsz = sections[".dynsym"]
    str_off, _, _, _ = sections[".dynstr"]
    if sym_entsz == 0:
        sym_entsz = 24

    versym_off = sections[".gnu.version"][0] if ".gnu.version" in sections else None
    verneed_map = parse_verneed_map(data, sections) if versym_off is not None else {}

    syms: List[DynSymbol] = []
    count = sym_sz // sym_entsz
    for idx in range(count):
        off = sym_off + idx * sym_entsz
        st_name, st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
            "<IBBHQQ", data, off
        )
        if st_name == 0:
            continue
        name = _read_cstr(data, str_off + st_name)
        if not name:
            continue
        bind = (st_info >> 4) & 0xF
        version = ""
        if versym_off is not None:
            ver_idx = struct.unpack_from("<H", data, versym_off + idx * 2)[0] & 0x7FFF
            version = verneed_map.get(ver_idx, "")
        syms.append(DynSymbol(name=name, bind=bind, shndx=st_shndx, version=version))
    return syms


def get_exported_symbols(data: bytes) -> Set[str]:
    return {
        s.name
        for s in parse_dynsyms(data)
        if not s.is_undefined and s.bind in (STB_GLOBAL, STB_WEAK)
    }


def get_undefined_symbols(data: bytes) -> List[DynSymbol]:
    return [
        s
        for s in parse_dynsyms(data)
        if s.is_undefined and s.bind in (STB_GLOBAL, STB_WEAK)
    ]


def collect_irelative_entries(data: bytes) -> List[IrelativeEntry]:
    sections = parse_sections(data)
    entries: List[IrelativeEntry] = []
    for sec_name in (".rela.dyn", ".rela.plt"):
        if sec_name not in sections:
            continue
        rela_off, rela_sz, _, rela_entsz = sections[sec_name]
        if rela_entsz == 0:
            rela_entsz = 24
        for pos in range(rela_off, rela_off + rela_sz, rela_entsz):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
            if (r_info & 0xFFFFFFFF) == R_AARCH64_IRELATIVE:
                entries.append(
                    IrelativeEntry(
                        section=sec_name,
                        file_offset=pos,
                        got_vaddr=r_offset,
                        resolver_vaddr=r_addend,
                    )
                )
    return entries


def collect_relative_got_map(data: bytes) -> Dict[int, int]:
    """Map GOT/data vaddr -> R_AARCH64_RELATIVE addend for static emulation."""
    sections = parse_sections(data)
    rel_map: Dict[int, int] = {}
    if ".rela.dyn" not in sections:
        return rel_map
    rela_off, rela_sz, _, rela_entsz = sections[".rela.dyn"]
    if rela_entsz == 0:
        rela_entsz = 24
    for pos in range(rela_off, rela_off + rela_sz, rela_entsz):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
        if (r_info & 0xFFFFFFFF) == R_AARCH64_RELATIVE:
            rel_map[r_offset] = r_addend & MASK64
    return rel_map


def inspect_elf(data: bytes) -> Tuple[List[str], List[Tuple[int, int, int]]]:
    """Return (DT_NEEDED list, [(file_offset, got_vaddr, resolver_vaddr), ...])."""
    sections = parse_sections(data)
    dyn_off, dyn_sz, _, _ = sections[".dynamic"]
    str_off, _str_sz, _, _ = sections[".dynstr"]

    needed: List[str] = []
    for pos in range(dyn_off, dyn_off + dyn_sz, 16):
        d_tag, d_val = struct.unpack_from("<qQ", data, pos)
        if d_tag == DT_NULL:
            break
        if d_tag == DT_NEEDED:
            needed.append(_read_cstr(data, str_off + d_val))

    irelatives = [
        (e.file_offset, e.got_vaddr, e.resolver_vaddr)
        for e in collect_irelative_entries(data)
    ]
    return needed, irelatives


# ---------------------------------------------------------------------------
# Pure-Python AArch64 IFUNC baseline static evaluator
# ---------------------------------------------------------------------------

def _sign_extend(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _ror(val: int, shift: int, width: int) -> int:
    shift %= width
    mask = (1 << width) - 1
    val &= mask
    return ((val >> shift) | (val << (width - shift))) & mask


def _decode_bitmask_imm(n_bit: int, imms: int, immr: int, datasize: int) -> Optional[int]:
    """ARMv8 DecodeBitMasks(N, imms, immr) -> wmask."""
    combined = (n_bit << 6) | (~imms & 0x3F)
    if combined == 0:
        return None
    length = combined.bit_length() - 1
    if length < 1:
        return None
    esize = 1 << length
    if esize > datasize:
        return None
    levels = esize - 1
    s = imms & levels
    r = immr & levels
    if s == levels:
        return None
    welem = (1 << (s + 1)) - 1
    rotated = _ror(welem, r, esize)
    # Replicate esize-bit pattern across datasize bits.
    result = 0
    for shift in range(0, datasize, esize):
        result |= rotated << shift
    return result & ((1 << datasize) - 1)


def _cond_holds(cond: int, nzcv: Tuple[int, int, int, int]) -> bool:
    n, z, c, v = nzcv
    base = cond >> 1
    if base == 0:    # EQ / NE
        res = z == 1
    elif base == 1:  # CS / CC
        res = c == 1
    elif base == 2:  # MI / PL
        res = n == 1
    elif base == 3:  # VS / VC
        res = v == 1
    elif base == 4:  # HI / LS
        res = (c == 1) and (z == 0)
    elif base == 5:  # GE / LT
        res = n == v
    elif base == 6:  # GT / LE
        res = (z == 0) and (n == v)
    else:            # AL / NV
        res = True
    if (cond & 1) and cond != 0xF:
        res = not res
    return res


def _add_with_flags(a: int, b: int, carry_in: int, width: int) -> Tuple[int, Tuple[int, int, int, int]]:
    mask = (1 << width) - 1
    sign_bit = 1 << (width - 1)
    ua = a & mask
    ub = b & mask
    u_sum = ua + ub + carry_in
    result = u_sum & mask
    sa = ua - (1 << width) if (ua & sign_bit) else ua
    sb = ub - (1 << width) if (ub & sign_bit) else ub
    s_sum = sa + sb + carry_in
    s_res = result - (1 << width) if (result & sign_bit) else result
    n = 1 if (result & sign_bit) else 0
    z = 1 if result == 0 else 0
    c = 1 if u_sum > mask else 0
    v = 1 if s_sum != s_res else 0
    return result, (n, z, c, v)


def _apply_shift(val: int, shift_type: int, amount: int, width: int) -> int:
    mask = (1 << width) - 1
    val &= mask
    if amount == 0:
        return val
    if shift_type == 0:    # LSL
        return (val << amount) & mask
    if shift_type == 1:    # LSR
        return val >> amount
    if shift_type == 2:    # ASR
        sign_bit = 1 << (width - 1)
        sval = val - (1 << width) if (val & sign_bit) else val
        return (sval >> amount) & mask
    return _ror(val, amount, width)  # ROR


def _emulate_aarch64_resolver(
    data: bytes,
    segments: List[ProgramSegment],
    rel_got: Dict[int, int],
    resolver_vaddr: int,
    x0_init: int,
    x1_init: int,
    synth_arg_addr: int,
    max_steps: int = 64,
) -> Tuple[Optional[int], str]:
    regs = [0] * 32  # regs[31] acts as SP when used as base/SP; XZR handled explicitly
    regs[0] = x0_init & MASK64
    regs[1] = x1_init & MASK64
    regs[30] = 0xDEAD000000000000  # sentinel LR
    regs[31] = 0x7FFF00000000  # dummy SP
    nzcv = (0, 0, 0, 0)
    pc = resolver_vaddr

    # Synthetic __ifunc_arg_t with zeroed hwcap / hwcap2 (baseline non-MTE CPU).
    synth_arg_words = {
        0: 32,   # _size >= sizeof(__ifunc_arg_t)
        8: 0,    # _hwcap
        16: 0,   # _hwcap2
        24: 0,   # _hwcap3 (future-proof)
    }

    def read_reg(idx: int, is_sp: bool = False) -> int:
        if idx == 31 and not is_sp:
            return 0
        return regs[idx] & MASK64

    def write_reg(idx: int, val: int, is_sp: bool = False) -> None:
        if idx == 31 and not is_sp:
            return
        regs[idx] = val & MASK64

    def read_mem(addr: int, size_bytes: int) -> Optional[int]:
        if synth_arg_addr <= addr < synth_arg_addr + 32:
            off = addr - synth_arg_addr
            if size_bytes == 8 and off in synth_arg_words:
                return synth_arg_words[off]
            if size_bytes == 4 and (off & ~7) in synth_arg_words:
                word = synth_arg_words[off & ~7]
                return (word >> ((off & 4) * 8)) & MASK32
            return 0
        if size_bytes == 8 and addr in rel_got:
            return rel_got[addr]
        foff = vaddr_to_file_offset(addr, segments)
        if foff is None or foff + size_bytes > len(data):
            return None
        fmt = "<Q" if size_bytes == 8 else "<I"
        return struct.unpack_from(fmt, data, foff)[0]

    for _step in range(max_steps):
        if (pc & 3) != 0:
            return None, f"unaligned PC 0x{pc:x}"
        foff = vaddr_to_file_offset(pc, segments)
        if foff is None or foff + 4 > len(data):
            return None, f"PC 0x{pc:x} outside mapped ELF segments"
        insn = struct.unpack_from("<I", data, foff)[0]
        next_pc = pc + 4

        # 1. HINT / BTI / NOP / PACIASP / AUTIASP
        if (insn & 0xFFFFF01F) == 0xD503201F:
            pc = next_pc
            continue

        # 2. RET
        if (insn & 0xFFFFFC1F) == 0xD65F0000:
            return regs[0] & MASK64, "ok"

        # 3. ADR / ADRP
        if (insn & 0x1F000000) == 0x10000000:
            op = (insn >> 31) & 1
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            rd = insn & 0x1F
            imm21 = _sign_extend((immhi << 2) | immlo, 21)
            if op == 0:  # ADR
                val = (pc + imm21) & MASK64
            else:        # ADRP
                val = ((pc & ~0xFFF) + (imm21 << 12)) & MASK64
            write_reg(rd, val)
            pc = next_pc
            continue

        # 4. ADD / ADDS / SUB / SUBS (immediate)
        if (insn & 0x1F800000) == 0x11000000:
            sf = (insn >> 31) & 1
            op = (insn >> 30) & 1
            s_flag = (insn >> 29) & 1
            sh = (insn >> 22) & 1
            imm = ((insn >> 10) & 0xFFF) << (12 if sh else 0)
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            width = 64 if sf else 32
            mask = (1 << width) - 1
            lhs = read_reg(rn, is_sp=True) & mask
            rhs = (~imm & mask) if op else (imm & mask)
            res, flags = _add_with_flags(lhs, rhs, 1 if op else 0, width)
            if s_flag:
                nzcv = flags
                write_reg(rd, res, is_sp=False)
            else:
                write_reg(rd, res, is_sp=True)
            pc = next_pc
            continue

        # 5. Logical (immediate): AND / ORR / EOR / ANDS (TST)
        if (insn & 0x1F800000) == 0x12000000:
            sf = (insn >> 31) & 1
            opc = (insn >> 29) & 0x3
            n_bit = (insn >> 22) & 1
            immr = (insn >> 16) & 0x3F
            imms = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            width = 64 if sf else 32
            mask = (1 << width) - 1
            imm = _decode_bitmask_imm(n_bit, imms, immr, width)
            if imm is None:
                return None, f"invalid logical immediate 0x{insn:08x} at 0x{pc:x}"
            lhs = read_reg(rn) & mask
            if opc == 0:    # AND
                res = lhs & imm
            elif opc == 1:  # ORR
                res = lhs | imm
            elif opc == 2:  # EOR
                res = lhs ^ imm
            else:           # ANDS / TST
                res = lhs & imm
                nzcv = (1 if (res & (1 << (width - 1))) else 0, 1 if res == 0 else 0, 0, 0)
            write_reg(rd, res, is_sp=(opc != 3))
            pc = next_pc
            continue

        # 6. Move wide (immediate): MOVN / MOVZ / MOVK
        if (insn & 0x1F800000) == 0x12800000:
            sf = (insn >> 31) & 1
            opc = (insn >> 29) & 0x3
            hw = (insn >> 21) & 0x3
            imm16 = (insn >> 5) & 0xFFFF
            rd = insn & 0x1F
            width = 64 if sf else 32
            mask = (1 << width) - 1
            shift = hw * 16
            if shift >= width:
                return None, f"invalid mov wide shift at 0x{pc:x}"
            if opc == 0:    # MOVN
                res = (~(imm16 << shift)) & mask
            elif opc == 2:  # MOVZ
                res = (imm16 << shift) & mask
            elif opc == 3:  # MOVK
                cur = read_reg(rd) & mask
                res = (cur & ~(0xFFFF << shift)) | (imm16 << shift)
            else:
                return None, f"unsupported mov wide opc={opc} at 0x{pc:x}"
            write_reg(rd, res)
            pc = next_pc
            continue

        # 7. UBFM (LSR / LSL / UBFX / UXTB / UXTH)
        if (insn & 0x7F800000) == 0x53000000:
            sf = (insn >> 31) & 1
            n_bit = (insn >> 22) & 1
            immr = (insn >> 16) & 0x3F
            imms = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            width = 64 if sf else 32
            if n_bit != sf:
                return None, f"invalid UBFM N/sf at 0x{pc:x}"
            src = read_reg(rn) & ((1 << width) - 1)
            if imms >= immr:
                res = (src >> immr) & ((1 << (imms - immr + 1)) - 1)
            else:
                res = ((src & ((1 << (imms + 1)) - 1)) << (width - immr)) & ((1 << width) - 1)
            write_reg(rd, res)
            pc = next_pc
            continue

        # 8. Logical (shifted register): AND / BIC / ORR (MOV) / ORN / EOR / EON / ANDS / BICS
        if (insn & 0x1F000000) == 0x0A000000:
            sf = (insn >> 31) & 1
            opc = (insn >> 29) & 0x3
            shift_type = (insn >> 22) & 0x3
            invert = (insn >> 21) & 1
            rm = (insn >> 16) & 0x1F
            imm6 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            width = 64 if sf else 32
            mask = (1 << width) - 1
            op2 = _apply_shift(read_reg(rm), shift_type, imm6, width)
            if invert:
                op2 = (~op2) & mask
            op1 = read_reg(rn) & mask
            if opc == 0:
                res = op1 & op2
            elif opc == 1:
                res = op1 | op2
            elif opc == 2:
                res = op1 ^ op2
            else:
                res = op1 & op2
                nzcv = (1 if (res & (1 << (width - 1))) else 0, 1 if res == 0 else 0, 0, 0)
            write_reg(rd, res)
            pc = next_pc
            continue

        # 9. ADD / ADDS / SUB / SUBS (shifted register)
        if (insn & 0x1F200000) == 0x0B000000:
            sf = (insn >> 31) & 1
            op = (insn >> 30) & 1
            s_flag = (insn >> 29) & 1
            shift_type = (insn >> 22) & 0x3
            rm = (insn >> 16) & 0x1F
            imm6 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            width = 64 if sf else 32
            mask = (1 << width) - 1
            op1 = read_reg(rn) & mask
            op2 = _apply_shift(read_reg(rm), shift_type, imm6, width)
            rhs = (~op2 & mask) if op else op2
            res, flags = _add_with_flags(op1, rhs, 1 if op else 0, width)
            if s_flag:
                nzcv = flags
            write_reg(rd, res)
            pc = next_pc
            continue

        # 10. Conditional select: CSEL / CSINC / CSINV / CSNEG
        if (insn & 0x1FE00800) == 0x1A800000:
            sf = (insn >> 31) & 1
            op = (insn >> 30) & 1
            rm = (insn >> 16) & 0x1F
            cond = (insn >> 12) & 0xF
            op2 = (insn >> 10) & 1
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            width = 64 if sf else 32
            mask = (1 << width) - 1
            if _cond_holds(cond, nzcv):
                res = read_reg(rn) & mask
            else:
                res = read_reg(rm) & mask
                if op == 1:
                    res = (~res) & mask
                if op2 == 1:
                    res = (res + 1) & mask
            write_reg(rd, res)
            pc = next_pc
            continue

        # 11. TBZ / TBNZ
        if (insn & 0x7E000000) == 0x36000000:
            bit_pos = (((insn >> 31) & 1) << 5) | ((insn >> 19) & 0x1F)
            op = (insn >> 24) & 1
            imm14 = _sign_extend((insn >> 5) & 0x3FFF, 14) << 2
            rt = insn & 0x1F
            bit_val = (read_reg(rt) >> bit_pos) & 1
            if (op == 0 and bit_val == 0) or (op == 1 and bit_val == 1):
                pc = (pc + imm14) & MASK64
            else:
                pc = next_pc
            continue

        # 12. CBZ / CBNZ
        if (insn & 0x7E000000) == 0x34000000:
            sf = (insn >> 31) & 1
            op = (insn >> 24) & 1
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            rt = insn & 0x1F
            mask = MASK64 if sf else MASK32
            val = read_reg(rt) & mask
            if (op == 0 and val == 0) or (op == 1 and val != 0):
                pc = (pc + imm19) & MASK64
            else:
                pc = next_pc
            continue

        # 13. B.cond
        if (insn & 0xFF000010) == 0x54000000:
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            cond = insn & 0xF
            if _cond_holds(cond, nzcv):
                pc = (pc + imm19) & MASK64
            else:
                pc = next_pc
            continue

        # 14. B (unconditional)
        if (insn & 0xFC000000) == 0x14000000:
            imm26 = _sign_extend(insn & 0x3FFFFFF, 26) << 2
            pc = (pc + imm26) & MASK64
            continue

        # 15. LDR Wt/Xt, [Xn, #pimm] (unsigned immediate)
        if (insn & 0xBFC00000) == 0xB9400000:
            is_64 = ((insn >> 30) & 1) == 1
            size_bytes = 8 if is_64 else 4
            imm12 = (insn >> 10) & 0xFFF
            rn = (insn >> 5) & 0x1F
            rt = insn & 0x1F
            addr = (read_reg(rn, is_sp=True) + imm12 * size_bytes) & MASK64
            loaded = read_mem(addr, size_bytes)
            if loaded is None:
                return None, f"unmapped LDR from 0x{addr:x} at PC 0x{pc:x}"
            write_reg(rt, loaded)
            pc = next_pc
            continue

        # 16. LDR Wt/Xt, label (PC-relative literal)
        if (insn & 0xBF000000) == 0x18000000:
            is_64 = ((insn >> 30) & 1) == 1
            size_bytes = 8 if is_64 else 4
            imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19) << 2
            rt = insn & 0x1F
            addr = (pc + imm19) & MASK64
            loaded = read_mem(addr, size_bytes)
            if loaded is None:
                return None, f"unmapped literal LDR from 0x{addr:x} at PC 0x{pc:x}"
            write_reg(rt, loaded)
            pc = next_pc
            continue

        return None, f"unsupported AArch64 instruction 0x{insn:08x} at PC 0x{pc:x}"

    return None, f"exceeded {max_steps}-instruction limit starting at 0x{resolver_vaddr:x}"


def auto_resolve_irelative(
    data: bytes,
    resolver_vaddr: int,
    segments: Optional[List[ProgramSegment]] = None,
    rel_got: Optional[Dict[int, int]] = None,
) -> AutoResolveResult:
    """
    Statically evaluate an AArch64 IFUNC resolver under zero-capability baseline
    conditions (no ARM MTE / no optional hwcap extensions).

    Double-checks BOTH:
      - Legacy invocation:          x0 = 0, x1 = 0
      - _IFUNC_ARG_HWCAP invocation: x0 = 1 << 62, x1 = &__ifunc_arg_t{hwcap=0, hwcap2=0}
    """
    segs = segments if segments is not None else parse_program_headers(data)
    got_map = rel_got if rel_got is not None else collect_relative_got_map(data)
    synth_arg_addr = 0x7FFE00000000

    t_legacy, r_legacy = _emulate_aarch64_resolver(
        data, segs, got_map, resolver_vaddr, 0, 0, synth_arg_addr
    )
    if t_legacy is None:
        return AutoResolveResult(
            resolver_vaddr, None, None, None, None, f"legacy path failed: {r_legacy}"
        )

    t_ifunc_arg, r_ifunc_arg = _emulate_aarch64_resolver(
        data, segs, got_map, resolver_vaddr, (1 << 62), synth_arg_addr, synth_arg_addr
    )
    if t_ifunc_arg is None:
        return AutoResolveResult(
            resolver_vaddr,
            None,
            t_legacy,
            None,
            None,
            f"IFUNC_ARG_HWCAP path failed: {r_ifunc_arg}",
        )

    if t_legacy != t_ifunc_arg:
        return AutoResolveResult(
            resolver_vaddr,
            None,
            t_legacy,
            t_ifunc_arg,
            None,
            f"legacy path (0x{t_legacy:x}) disagrees with IFUNC_ARG_HWCAP path (0x{t_ifunc_arg:x})",
        )

    target = t_legacy
    if target == 0 or (target & 3) != 0:
        return AutoResolveResult(
            resolver_vaddr, None, t_legacy, t_ifunc_arg, None, f"invalid target vaddr 0x{target:x}"
        )
    if target == resolver_vaddr:
        return AutoResolveResult(
            resolver_vaddr, None, t_legacy, t_ifunc_arg, None, "target equals resolver address"
        )
    if not is_executable_vaddr(target, segs):
        return AutoResolveResult(
            resolver_vaddr,
            None,
            t_legacy,
            t_ifunc_arg,
            None,
            f"target 0x{target:x} is not in an executable (PF_X) PT_LOAD segment",
        )

    foff = vaddr_to_file_offset(target, segs)
    first_insn = (
        struct.unpack_from("<I", data, foff)[0]
        if foff is not None and foff + 4 <= len(data)
        else None
    )
    return AutoResolveResult(
        resolver_vaddr=resolver_vaddr,
        target_vaddr=target,
        legacy_target=t_legacy,
        ifunc_arg_target=t_ifunc_arg,
        target_first_insn=first_insn,
        reason="verified (legacy hwcap=0 and IFUNC_ARG_HWCAP hwcap2=0 paths agree)",
    )


# ---------------------------------------------------------------------------
# Dynamic undefined symbol compatibility audit (libwvs.so + OHOS libc.so)
# ---------------------------------------------------------------------------

def detect_ohos_libc(explicit_path: Optional[Path] = None, auto_detect: bool = True) -> Optional[Path]:
    if explicit_path is not None:
        if not explicit_path.is_file():
            raise FileNotFoundError(f"Specified --ohos-libc not found: {explicit_path}")
        return explicit_path
    if not auto_detect:
        return None
    candidates: List[Path] = []
    for env_var in ("DEVECO_SDK_HOME", "OHOS_SDK_HOME"):
        root = os.environ.get(env_var)
        if root:
            candidates.append(
                Path(root) / "default/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos/libc.so"
            )
    ohos_native = os.environ.get("OHOS_SDK_NATIVE")
    if ohos_native:
        candidates.append(Path(ohos_native) / "sysroot/usr/lib/aarch64-linux-ohos/libc.so")
    for c in candidates:
        if c.is_file():
            return c
    return None


def check_symbol_compat(
    cdm_data: bytes,
    shim_bytes: Optional[bytes] = None,
    shim_label: Optional[str] = None,
    ohos_libc_path: Optional[Path] = None,
    auto_detect_libc: bool = True,
) -> SymbolCompatReport:
    und_syms = get_undefined_symbols(cdm_data)
    if shim_bytes is not None:
        shim_exports = get_exported_symbols(shim_bytes)
        shim_src = shim_label or "provided libwvs.so"
    else:
        shim_exports = set(KNOWN_WVS_EXPORTS)
        shim_src = "built-in KNOWN_WVS_EXPORTS"

    libc_path = detect_ohos_libc(ohos_libc_path, auto_detect=auto_detect_libc)
    libc_exports: Optional[Set[str]] = None
    if libc_path is not None:
        libc_exports = get_exported_symbols(libc_path.read_bytes())

    report = SymbolCompatReport(
        total_und=len(und_syms),
        checked_against_ohos_libc=libc_exports is not None,
        ohos_libc_source=str(libc_path) if libc_path is not None else None,
        shim_source=shim_src,
    )

    for sym in sorted(und_syms, key=lambda s: (s.name, s.version)):
        base = sym.name
        qname = sym.qualified_name

        # Critical ABI override check (e.g. GNU strerror_r must be exported by libwvs.so).
        if base in ABI_CRITICAL_SHIM_OVERRIDES:
            if base in shim_exports:
                report.shim_overrides.append(qname)
            else:
                report.missing_critical_overrides.append(qname)

        if libc_exports is not None:
            in_libc = base in libc_exports
            in_shim = base in shim_exports
            if in_shim and not in_libc:
                report.covered_by_shim.append(qname)
            elif in_libc:
                report.covered_by_libc.append(qname)
            elif sym.is_weak:
                report.missing_weak.append(qname)
            else:
                report.missing_global.append(qname)
        else:
            if base in shim_exports:
                report.covered_by_shim.append(qname)
            elif not sym.is_weak and base not in KNOWN_OHOS_LIBC_GLIBC_COMPAT:
                # Without OHOS libc.so, flag known glibc-only / post-2.17 patterns.
                suspicious_ver = (
                    sym.version.startswith("GLIBC_")
                    and sym.version != "GLIBC_2.17"
                    and sym.version != "GLIBC_2.2.5"
                )
                suspicious_name = any(p.search(base) for p in OFFLINE_SUSPECT_GLIBC_PATTERNS)
                if suspicious_ver or suspicious_name:
                    report.offline_warnings.append(qname)

    return report


def print_symbol_compat_report(report: SymbolCompatReport, indent: str = "  ") -> None:
    print(f"{indent}Symbol audit ({report.total_und} UND dynamic symbols; shim={report.shim_source}):")
    if report.checked_against_ohos_libc:
        print(f"{indent}  OHOS libc.so: {report.ohos_libc_source}")
        print(
            f"{indent}  Covered: {len(report.covered_by_libc)} via OHOS libc.so, "
            f"{len(report.covered_by_shim)} via libwvs.so"
            + (f" (+ {len(report.shim_overrides)} ABI override: {', '.join(report.shim_overrides)})"
               if report.shim_overrides else "")
        )
        if report.missing_weak:
            print(f"{indent}  Weak unresolved ({len(report.missing_weak)}, benign): {', '.join(report.missing_weak)}")
        if report.missing_global:
            print(
                f"{indent}  FAIL: Missing GLOBAL symbols not in OHOS libc.so or libwvs.so ({len(report.missing_global)}):",
                file=sys.stderr,
            )
            for s in report.missing_global:
                print(f"{indent}    - {s}", file=sys.stderr)
        else:
            print(f"{indent}  PASS: 100% of non-weak UND symbols satisfied by libwvs.so + OHOS libc.so.")
    else:
        print(
            f"{indent}  OHOS libc.so: not provided/detected (pass --ohos-libc or source DevEco env.sh for full audit)"
        )
        print(
            f"{indent}  Matched in libwvs.so inventory: {len(report.covered_by_shim)}"
            + (f" (+ {len(report.shim_overrides)} ABI override: {', '.join(report.shim_overrides)})"
               if report.shim_overrides else "")
        )
        if report.offline_warnings:
            print(
                f"{indent}  WARN: Potential glibc-specific symbols not in libwvs.so ({len(report.offline_warnings)}): "
                + ", ".join(report.offline_warnings)
            )
    if report.missing_critical_overrides:
        print(
            f"{indent}  FAIL: Critical ABI overrides missing from libwvs.so: "
            + ", ".join(report.missing_critical_overrides),
            file=sys.stderr,
        )


# ---------------------------------------------------------------------------
# In-place ELF Patcher & Verifier
# ---------------------------------------------------------------------------

def _plan_needed_replacements(orig_names: List[str]) -> Dict[str, str]:
    """Build per-entry replacement map for original DT_NEEDED names."""
    plan: Dict[str, str] = {}
    for name in orig_names:
        if name not in NEEDED_MAP:
            raise ValueError(
                f"Unexpected DT_NEEDED entry: {name!r}. "
                "Verify whether this library exists on HarmonyOS NEXT or needs a shim."
            )
        new_name = NEEDED_MAP[name]
        if len(new_name) > len(name):
            raise ValueError(f"Replacement {new_name!r} longer than original {name!r}")
        plan[name] = new_name

    mapped_values = [plan[n] for n in orig_names]
    if "libc.so" not in mapped_values:
        raise ValueError(f"Patched DT_NEEDED would lack libc.so: {orig_names}")
    if "libwvs.so" not in mapped_values:
        # e.g. a future glibc-2.34+ binary that ONLY imports libm.so.6 + libc.so.6.
        # libm.so.6 (9 bytes) can safely hold libwvs.so (9 bytes).
        for candidate in orig_names:
            if candidate != "libc.so.6" and len(candidate) >= len("libwvs.so"):
                plan[candidate] = "libwvs.so"
                break
        mapped_values = [plan[n] for n in orig_names]
        if "libwvs.so" not in mapped_values:
            raise ValueError(
                f"Cannot ensure both libwvs.so and libc.so in DT_NEEDED for {orig_names}"
            )
    return plan


def patch_elf(
    src: Path,
    dst: Path,
    extra_fallbacks: Dict[int, int],
    *,
    versions: Optional[List[dict]] = None,
    strict_known: bool = False,
    require_version: Optional[str] = None,
    allow_auto: bool = True,
    shim_so: Optional[Path] = None,
    ohos_libc: Optional[Path] = None,
    auto_detect_libc: bool = True,
    emit_lock_entry: bool = False,
) -> dict:
    raw = src.read_bytes()
    orig_sha = sha256_bytes(raw)
    known_versions = versions if versions is not None else load_known_versions()
    known_entry, match_kind = match_known_version(orig_sha, known_versions)

    if match_kind == "patched":
        raise ValueError(
            f"Input file already matches patched SHA-256 of known version "
            f"{known_entry['version']}. Pass --verify instead of patching twice."
        )
    if require_version is not None:
        if known_entry is None or known_entry.get("version") != require_version:
            found_ver = known_entry.get("version") if known_entry else "unknown"
            raise ValueError(
                f"--require-version {require_version} failed: input SHA-256 {orig_sha} "
                f"matched {found_ver!r}."
            )
    if strict_known and known_entry is None:
        raise ValueError(
            f"--strict-known failed: input SHA-256 {orig_sha} is not registered in "
            f"{DEFAULT_VERSIONS_JSON.name}."
        )

    buf = bytearray(raw)
    sections = parse_sections(raw)
    segments = parse_program_headers(raw)
    rel_got = collect_relative_got_map(raw)
    detected_ver = detect_embedded_cdm_version(raw)

    dyn_off, dyn_sz, _, _ = sections[".dynamic"]
    str_off, _str_sz, _, _ = sections[".dynstr"]

    ver_desc = (
        f"KNOWN {known_entry['version']}"
        if known_entry
        else f"UNKNOWN (detected string: {detected_ver or 'n/a'})"
    )
    print(f"Input  CDM: {src} ({len(raw)} bytes, sha256={orig_sha})")
    print(f"Registry  : {ver_desc}")

    # 1. Collect and patch DT_NEEDED strings in-place inside .dynstr
    needed_slots: List[Tuple[int, int, str]] = []  # (dyn_pos, d_val, old_name)
    for pos in range(dyn_off, dyn_off + dyn_sz, 16):
        d_tag, d_val = struct.unpack_from("<qQ", buf, pos)
        if d_tag == DT_NULL:
            break
        if d_tag == DT_NEEDED:
            s_start = str_off + d_val
            s_end = buf.index(b"\0", s_start)
            old_name = buf[s_start:s_end].decode("ascii")
            needed_slots.append((pos, d_val, old_name))

    if not needed_slots:
        raise ValueError("ELF has no DT_NEEDED entries")

    replacement_plan = _plan_needed_replacements([n for _, _, n in needed_slots])
    patched_dvals: Dict[int, str] = {}
    for _pos, d_val, old_name in needed_slots:
        new_name = replacement_plan[old_name]
        if d_val not in patched_dvals:
            s_start = str_off + d_val
            s_end = buf.index(b"\0", s_start)
            encoded = new_name.encode("ascii") + b"\0" * (len(old_name) - len(new_name) + 1)
            buf[s_start : s_end + 1] = encoded
            patched_dvals[d_val] = new_name
        print(f"  [DT_NEEDED]  {old_name:24s} -> {new_name}")

    # Ensure libwvs.so precedes libc.so in .dynamic. For 4.10.3112.0 this is already
    # true so .dynamic is untouched (preserving exact v0.1.0 SHA-256 parity).
    mapped_order = [replacement_plan[n] for _, _, n in needed_slots]
    if mapped_order.index("libwvs.so") > mapped_order.index("libc.so"):
        wvs_dvals = [d_val for _, d_val, n in needed_slots if replacement_plan[n] == "libwvs.so"]
        other_dvals = [d_val for _, d_val, n in needed_slots if replacement_plan[n] != "libwvs.so"]
        reordered = wvs_dvals + other_dvals
        for (pos, _old_dval, _old_name), new_dval in zip(needed_slots, reordered):
            struct.pack_into("<qQ", buf, pos, DT_NEEDED, new_dval)
        print("  [DT_NEEDED]  Reordered .dynamic DT_NEEDED slots in-place so libwvs.so precedes libc.so")

    # 2. Patch R_AARCH64_IRELATIVE -> R_AARCH64_RELATIVE in .rela.dyn / .rela.plt
    pinned_fallbacks = parse_version_fallbacks(known_entry) if known_entry else {}
    irel_entries = collect_irelative_entries(raw)
    used_fallbacks: Dict[str, str] = {}

    for entry in irel_entries:
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", buf, entry.file_offset)
        if r_addend in extra_fallbacks:
            fallback = extra_fallbacks[r_addend]
            source_tag = "CLI --map"
        elif r_addend in pinned_fallbacks:
            fallback = pinned_fallbacks[r_addend]
            source_tag = f"PINNED {known_entry['version']}"
            # Cross-check auto-resolver against pinned entry as a sanity check.
            auto_chk = auto_resolve_irelative(raw, r_addend, segments, rel_got)
            if auto_chk.ok and auto_chk.target_vaddr != fallback:
                print(
                    f"  [WARN]       Auto-resolver returned 0x{auto_chk.target_vaddr:x} vs pinned "
                    f"0x{fallback:x} for 0x{r_addend:x}; keeping pinned target.",
                    file=sys.stderr,
                )
        elif allow_auto and not strict_known:
            auto_res = auto_resolve_irelative(raw, r_addend, segments, rel_got)
            if not auto_res.ok or auto_res.target_vaddr is None:
                raise ValueError(
                    f"Could not auto-resolve R_AARCH64_IRELATIVE resolver 0x{r_addend:x} "
                    f"in {entry.section} (file offset 0x{entry.file_offset:x}): {auto_res.reason}.\n"
                    "Disassemble the resolver with llvm-objdump and pass --map 0xRESOLVER=0xFALLBACK."
                )
            fallback = auto_res.target_vaddr
            source_tag = "AUTO-RESOLVED"
        else:
            raise ValueError(
                f"Unknown R_AARCH64_IRELATIVE resolver 0x{r_addend:x} at file offset 0x{entry.file_offset:x}. "
                "Pass --map 0xRESOLVER=0xFALLBACK or omit --strict-known/--no-auto-resolve."
            )

        new_info = (r_info & ~0xFFFFFFFF) | R_AARCH64_RELATIVE
        struct.pack_into("<QQq", buf, entry.file_offset, r_offset, new_info, fallback)
        used_fallbacks[f"0x{r_addend:x}"] = f"0x{fallback:x}"
        print(
            f"  [IRELATIVE]  sec={entry.section:9s} got=0x{r_offset:x}  "
            f"resolver=0x{r_addend:x} -> RELATIVE 0x{fallback:x}  [{source_tag}]"
        )

    if not irel_entries:
        print("  [IRELATIVE]  none found (0 entries)")

    # 3. Audit undefined dynamic symbols against libwvs.so + OHOS libc.so
    shim_bytes = shim_so.read_bytes() if shim_so else None
    sym_report = check_symbol_compat(
        raw,
        shim_bytes=shim_bytes,
        shim_label=str(shim_so) if shim_so else None,
        ohos_libc_path=ohos_libc,
        auto_detect_libc=auto_detect_libc,
    )
    print_symbol_compat_report(sym_report)
    if not sym_report.ok:
        raise ValueError(
            "Symbol compatibility check failed: libwidevinecdm.so requires GLOBAL symbols "
            "not provided by libwvs.so + OHOS libc.so. Update native/wv_glibc_shim.c first."
        )

    out_bytes = bytes(buf)
    out_sha = sha256_bytes(out_bytes)

    if known_entry and known_entry.get("patched_sha256"):
        expected_sha = known_entry["patched_sha256"]
        if not extra_fallbacks and out_sha != expected_sha:
            raise ValueError(
                f"Patched SHA-256 mismatch for known version {known_entry['version']}:\n"
                f"  expected: {expected_sha}\n"
                f"  actual  : {out_sha}"
            )

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out_bytes)
    print(f"Output CDM: {dst} ({len(out_bytes)} bytes, sha256={out_sha})")

    lock_entry = {
        "version": known_entry["version"] if known_entry else (detected_ver or "UNKNOWN"),
        "platform": "linux_arm64",
        "orig_size": len(raw),
        "orig_sha256": orig_sha,
        "patched_size": len(out_bytes),
        "patched_sha256": out_sha,
        "irelative_fallbacks": used_fallbacks,
        "notes": "Update after device playback verification.",
    }
    if emit_lock_entry:
        print("\nSuggested scripts/cdm_versions.json entry:")
        print(json.dumps(lock_entry, indent=2))
    return lock_entry


def verify_patched(
    path: Path,
    *,
    versions: Optional[List[dict]] = None,
    strict_known: bool = False,
    require_version: Optional[str] = None,
    shim_so: Optional[Path] = None,
    ohos_libc: Optional[Path] = None,
    auto_detect_libc: bool = True,
) -> bool:
    data = path.read_bytes()
    digest = sha256_bytes(data)
    known_versions = versions if versions is not None else load_known_versions()
    known_entry, match_kind = match_known_version(digest, known_versions)
    needed, irel = inspect_elf(data)

    print(f"Inspecting: {path} ({len(data)} bytes, sha256={digest})")
    if known_entry and match_kind == "patched":
        print(f"  Registry : KNOWN patched CDM {known_entry['version']} (exact SHA-256 match)")
    elif known_entry and match_kind == "orig":
        print(f"  Registry : UNPATCHED original CDM {known_entry['version']}", file=sys.stderr)
    else:
        det = detect_embedded_cdm_version(data)
        print(f"  Registry : not in cdm_versions.json (detected string: {det or 'n/a'})")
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

    if strict_known and not (known_entry and match_kind == "patched"):
        print(
            f"  FAIL: --strict-known requires a registered patched_sha256 in {DEFAULT_VERSIONS_JSON.name}.",
            file=sys.stderr,
        )
        ok = False
    if require_version is not None:
        if not (known_entry and match_kind == "patched" and known_entry.get("version") == require_version):
            print(
                f"  FAIL: --require-version {require_version} did not match patched_sha256.",
                file=sys.stderr,
            )
            ok = False

    shim_bytes = shim_so.read_bytes() if shim_so else None
    sym_report = check_symbol_compat(
        data,
        shim_bytes=shim_bytes,
        shim_label=str(shim_so) if shim_so else None,
        ohos_libc_path=ohos_libc,
        auto_detect_libc=auto_detect_libc,
    )
    print_symbol_compat_report(sym_report)
    if not sym_report.ok:
        ok = False

    if ok:
        print("  PASS: ELF is compatible with HarmonyOS NEXT (aarch64-linux-ohos).")
    return ok


def inspect_command(
    path: Path,
    *,
    versions: Optional[List[dict]] = None,
    shim_so: Optional[Path] = None,
    ohos_libc: Optional[Path] = None,
    auto_detect_libc: bool = True,
    emit_lock_entry: bool = False,
) -> int:
    data = path.read_bytes()
    digest = sha256_bytes(data)
    known_versions = versions if versions is not None else load_known_versions()
    known_entry, match_kind = match_known_version(digest, known_versions)
    detected_ver = detect_embedded_cdm_version(data)
    needed, _ = inspect_elf(data)
    irel_entries = collect_irelative_entries(data)
    segments = parse_program_headers(data)
    rel_got = collect_relative_got_map(data)
    pinned_fallbacks = parse_version_fallbacks(known_entry) if known_entry else {}

    print(f"File     : {path} ({len(data)} bytes, sha256={digest})")
    if known_entry:
        print(f"Registry : KNOWN {known_entry['version']} ({match_kind})")
    else:
        print(f"Registry : UNKNOWN (detected version string: {detected_ver or 'n/a'})")
    print(f"DT_NEEDED ({len(needed)}):")
    for n in needed:
        mapped = NEEDED_MAP.get(n)
        suffix = f" -> {mapped}" if mapped else (" (OHOS)" if n in {"libwvs.so", "libc.so"} else " (UNKNOWN!)")
        print(f"  - {n}{suffix}")

    print(f"R_AARCH64_IRELATIVE ({len(irel_entries)}):")
    resolved_map: Dict[str, str] = {}
    for e in irel_entries:
        known_target = pinned_fallbacks.get(e.resolver_vaddr)
        auto_res = auto_resolve_irelative(data, e.resolver_vaddr, segments, rel_got)
        parts: List[str] = []
        if known_target is not None:
            parts.append(f"pinned -> 0x{known_target:x}")
        if auto_res.ok and auto_res.target_vaddr is not None:
            bti_hint = " [bti c]" if auto_res.target_first_insn == 0xD503245F else ""
            parts.append(f"auto -> 0x{auto_res.target_vaddr:x}{bti_hint}")
            if known_target is not None and known_target == auto_res.target_vaddr:
                parts.append("MATCH")
            resolved_map[f"0x{e.resolver_vaddr:x}"] = f"0x{auto_res.target_vaddr:x}"
        else:
            parts.append(f"auto failed: {auto_res.reason}")
        print(
            f"  - sec={e.section} file_off=0x{e.file_offset:x} got=0x{e.got_vaddr:x} "
            f"resolver=0x{e.resolver_vaddr:x} ({'; '.join(parts)})"
        )

    shim_bytes = shim_so.read_bytes() if shim_so else None
    sym_report = check_symbol_compat(
        data,
        shim_bytes=shim_bytes,
        shim_label=str(shim_so) if shim_so else None,
        ohos_libc_path=ohos_libc,
        auto_detect_libc=auto_detect_libc,
    )
    print_symbol_compat_report(sym_report, indent="")

    if emit_lock_entry:
        entry = {
            "version": known_entry["version"] if known_entry else (detected_ver or "UNKNOWN"),
            "platform": "linux_arm64",
            "orig_size": len(data),
            "orig_sha256": digest,
            "irelative_fallbacks": resolved_map,
        }
        print("\nDraft metadata snippet:")
        print(json.dumps(entry, indent=2))
    return 0 if sym_report.ok else 1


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
        description="In-place ELF compatibility patcher & auditor for Chrome linux_arm64 libwidevinecdm.so on HarmonyOS NEXT"
    )
    ap.add_argument("input_so", type=Path, help="Input libwidevinecdm.so (original or patched)")
    ap.add_argument("output_so", type=Path, nargs="?", help="Output patched libwidevinecdm.so")
    ap.add_argument(
        "--inspect",
        action="store_true",
        help="Inspect DT_NEEDED, R_AARCH64_IRELATIVE auto-resolution, registry match, and UND symbols without modifying",
    )
    ap.add_argument(
        "--verify",
        action="store_true",
        help="Verify that input_so is cleanly patched for HarmonyOS NEXT (exit non-zero on failure)",
    )
    ap.add_argument(
        "--map",
        action="append",
        default=[],
        metavar="RESOLVER=FALLBACK",
        help="Explicit R_AARCH64_IRELATIVE mapping (hex or dec); overrides registry and auto-resolver",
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
        help="Require input (or verified patched) SHA-256 to match a pinned entry in cdm_versions.json",
    )
    ap.add_argument(
        "--require-version",
        default=None,
        metavar="VER",
        help="Require exact CDM version match in cdm_versions.json (e.g. 4.10.3112.0)",
    )
    ap.add_argument(
        "--no-auto-resolve",
        action="store_true",
        help="Disable pure-Python AArch64 static IFUNC resolver analysis for unknown CDM versions",
    )
    ap.add_argument(
        "--shim-so",
        type=Path,
        default=None,
        help="Path to compiled libwvs.so to verify actual exported symbols instead of built-in list",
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
    ap.add_argument(
        "--emit-lock-entry",
        action="store_true",
        help="Print a JSON entry suitable for adding to scripts/cdm_versions.json",
    )
    args = ap.parse_args()

    try:
        versions = load_known_versions(args.versions_file)
        auto_libc = not args.no_auto_ohos_libc

        if args.inspect:
            return inspect_command(
                args.input_so,
                versions=versions,
                shim_so=args.shim_so,
                ohos_libc=args.ohos_libc,
                auto_detect_libc=auto_libc,
                emit_lock_entry=args.emit_lock_entry,
            )

        if args.verify:
            ok = verify_patched(
                args.input_so,
                versions=versions,
                strict_known=args.strict_known,
                require_version=args.require_version,
                shim_so=args.shim_so,
                ohos_libc=args.ohos_libc,
                auto_detect_libc=auto_libc,
            )
            return 0 if ok else 1

        if not args.output_so:
            ap.error("output_so is required unless --inspect or --verify is specified")

        extra = parse_map_args(args.map)
        patch_elf(
            args.input_so,
            args.output_so,
            extra,
            versions=versions,
            strict_known=args.strict_known,
            require_version=args.require_version,
            allow_auto=not args.no_auto_resolve,
            shim_so=args.shim_so,
            ohos_libc=args.ohos_libc,
            auto_detect_libc=auto_libc,
            emit_lock_entry=args.emit_lock_entry,
        )
        ok = verify_patched(
            args.output_so,
            versions=versions,
            strict_known=args.strict_known,
            require_version=args.require_version,
            shim_so=args.shim_so,
            ohos_libc=args.ohos_libc,
            auto_detect_libc=auto_libc,
        )
        return 0 if ok else 1
    except (ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
