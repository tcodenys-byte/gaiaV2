"""Minimal ELF32 little-endian ARM writer (program headers, sections, symbols)."""
from __future__ import annotations

import struct

EM_ARM = 40
ET_EXEC = 2
PT_LOAD = 1
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 1, 2, 3, 8
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
STT_OBJECT, STT_FUNC = 1, 2
STB_GLOBAL = 1
# EABI v5, hard-float ABI
EF_ARM = 0x05000400


class _Strtab:
    def __init__(self):
        self.buf = bytearray(b"\0")
        self.idx = {"": 0}

    def add(self, s):
        if s not in self.idx:
            self.idx[s] = len(self.buf)
            self.buf += s.encode() + b"\0"
        return self.idx[s]


def write_elf(path, segments, symbols, entry):
    """segments: objects with name, addr, data, memsize, flags ('rwx').
    symbols: (name, addr, is_func). Thumb functions get bit 0 set (ARM ELF convention)."""
    segments = sorted(segments, key=lambda s: s.addr)
    ehsize, phentsize, shentsize = 52, 32, 40
    phoff = ehsize
    off = phoff + phentsize * len(segments)

    # place segment data, 4 KiB aligned in the file is not required; 16-byte align
    placed = []
    for s in segments:
        off = (off + 15) & ~15
        placed.append(off)
        off += len(s.data)

    shstr, strtab = _Strtab(), _Strtab()
    # sections: null, one (or two: data + bss) per segment, .symtab, .strtab, .shstrtab
    sections = [None]
    for s, foff in zip(segments, placed):
        fl = SHF_ALLOC | (SHF_WRITE if "w" in s.flags else 0) | (SHF_EXECINSTR if "x" in s.flags else 0)
        if s.data:
            sections.append((shstr.add("." + s.name), SHT_PROGBITS, fl, s.addr, foff, len(s.data), 0, 0, 4, 0))
        if s.memsize > len(s.data):
            nm = "." + s.name + (".bss" if s.data else "")
            sections.append((shstr.add(nm), SHT_NOBITS, fl, s.addr + len(s.data), foff + len(s.data),
                             s.memsize - len(s.data), 0, 0, 4, 0))

    def shndx_for(addr):
        for i, sec in enumerate(sections[1:], 1):
            if sec[3] <= addr < sec[3] + sec[5]:
                return i
        return 0xFFF1  # SHN_ABS

    symtab = bytearray(b"\0" * 16)
    for name, addr, is_func in sorted(symbols, key=lambda x: x[1]):
        val = addr | 1 if is_func else addr
        info = (STB_GLOBAL << 4) | (STT_FUNC if is_func else STT_OBJECT)
        symtab += struct.pack("<IIIBBH", strtab.add(name), val, 0, info, 0, shndx_for(addr))

    off = (off + 3) & ~3
    symtab_off = off; off += len(symtab)
    strtab_off = off; off += len(strtab.buf)
    symtab_idx = len(sections)
    sections.append((shstr.add(".symtab"), SHT_SYMTAB, 0, 0, symtab_off, len(symtab), symtab_idx + 1, 1, 4, 16))
    sections.append((shstr.add(".strtab"), SHT_STRTAB, 0, 0, strtab_off, len(strtab.buf), 0, 0, 1, 0))
    shstr_name = shstr.add(".shstrtab")
    shstr_off = off; off += len(shstr.buf)
    sections.append((shstr_name, SHT_STRTAB, 0, 0, shstr_off, len(shstr.buf), 0, 0, 1, 0))
    off = (off + 3) & ~3
    shoff = off

    out = bytearray(shoff + shentsize * len(sections))
    struct.pack_into("<4sBBBB8xHHIIIIIHHHHHH", out, 0, b"\x7fELF", 1, 1, 1, 0,
                     ET_EXEC, EM_ARM, 1, entry, phoff, shoff, EF_ARM,
                     ehsize, phentsize, len(segments), shentsize, len(sections), len(sections) - 1)
    for i, (s, foff) in enumerate(zip(segments, placed)):
        pf = (4 if "r" in s.flags else 0) | (2 if "w" in s.flags else 0) | (1 if "x" in s.flags else 0)
        struct.pack_into("<IIIIIIII", out, phoff + i * phentsize, PT_LOAD, foff, s.addr, s.addr,
                         len(s.data), s.memsize, pf, 4)
        out[foff:foff + len(s.data)] = s.data
    out[symtab_off:symtab_off + len(symtab)] = symtab
    out[strtab_off:strtab_off + len(strtab.buf)] = strtab.buf
    out[shstr_off:shstr_off + len(shstr.buf)] = shstr.buf
    for i, sec in enumerate(sections):
        if sec:
            struct.pack_into("<IIIIIIIIII", out, shoff + i * shentsize, *sec)
    with open(path, "wb") as f:
        f.write(out)
    return len(out)
