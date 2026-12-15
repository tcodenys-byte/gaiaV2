"""Core 1 (synth engine) image reconstruction for the Roland GAIA-2.

Core 1 is an ARMv7-M (Thumb-2, Cortex-M class) CPU. Its program lives in the
C1A QSPI flash as two blobs:

    idm1.bin   -> 0x01100000   vector table, reset handler, low-level/IRQ code,
                               init data for the 0x2008xxxx / 0xE0043xxx RAM
    sdram1.bin -> 0x61000000   ARM Compiler __main/__scatterload, C library and
                               the bulk of the engine (voice, LFO, ENV, DSP driver)

The load addresses are not stored in the file. They were recovered from the
vector table (reset handler at 0x01100DF5 lands on a register-clearing
prologue) and from the Thumb function pointer alignment in sdram1, and are
cross-checked here at run time.

The reset handler ends with `bx 0x61000001` (armlink __main). __main runs
__scatterload, which walks Region$$Table and copies / decompresses / zeroes the
RW and ZI execution regions. This module reproduces that so that a
disassembler sees initialised data, and the result is verified against the
firmware's own routine in tests/test_scatterload_emu.py.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

IDM1_BASE = 0x01100000
SDRAM1_BASE = 0x61000000

# Region$$Table "function" pointers found in this firmware (armlink runtime).
SCATTER_COPY = 0x610000A0
SCATTER_DECOMPRESS = 0x6100003C
SCATTER_ZEROINIT = 0x610000BC

ARMV7M_EXC = [
    "__initial_sp", "Reset_Handler", "NMI_Handler", "HardFault_Handler",
    "MemManage_Handler", "BusFault_Handler", "UsageFault_Handler", None, None,
    None, None, "SVC_Handler", "DebugMon_Handler", None, "PendSV_Handler",
    "SysTick_Handler",
]


@dataclass
class Segment:
    name: str
    addr: int
    data: bytes = field(repr=False)
    memsize: int = 0          # >= len(data); the tail beyond data is zero-initialised
    flags: str = "r"          # combination of r/w/x
    comment: str = ""

    def __post_init__(self):
        self.memsize = max(self.memsize, len(self.data))

    @property
    def end(self):
        return self.addr + self.memsize


@dataclass
class ScatterEntry:
    src: int
    dst: int
    size: int
    func: int

    @property
    def kind(self):
        return {SCATTER_COPY: "copy", SCATTER_DECOMPRESS: "decompress",
                SCATTER_ZEROINIT: "zero"}.get(self.func, f"unknown@{self.func:#x}")


def decompress1(src: bytes, pos: int, out_len: int) -> bytes:
    """armlink __decompress1 (the LZ77 variant used for compressed RW data).

    Transcribed from the firmware routine at 0x6100003C:
      token = byte; lit = token & 3 (0 -> next byte); mlen = token >> 4 (0 -> next byte)
      copy lit-1 literal bytes
      if mlen: dist = byte + ((token & 0xC) << 6)  or  byte + (next byte << 8) when (token & 0xC) == 0xC
               copy mlen+2 bytes from out[-dist]
    """
    out = bytearray()
    t = src[pos]; pos += 1
    while True:
        lit = t & 3
        if lit == 0:
            lit = src[pos]; pos += 1
        mlen = t >> 4
        if mlen == 0:
            mlen = src[pos]; pos += 1
        for _ in range(lit - 1):
            out.append(src[pos]); pos += 1
        if mlen:
            dist = src[pos]; pos += 1
            if (t & 0xC) == 0xC:
                dist += src[pos] << 8; pos += 1
            else:
                dist += (t & 0xC) << 6
            start = len(out) - dist
            for k in range(mlen + 2):
                out.append(out[start + k])
        if len(out) >= out_len:
            return bytes(out[:out_len])
        t = src[pos]; pos += 1


class Core1Image:
    def __init__(self, idm1: bytes, sdram1: bytes,
                 idm1_base: int = IDM1_BASE, sdram1_base: int = SDRAM1_BASE):
        self.idm1, self.sdram1 = idm1, sdram1
        self.idm1_base, self.sdram1_base = idm1_base, sdram1_base
        self.load_segments = [
            Segment("idm1", idm1_base, idm1, flags="rx",
                    comment="core1 vector table + low-level code (from QSPI idm1.bin)"),
            Segment("sdram1", sdram1_base, sdram1, flags="rx",
                    comment="core1 main program (from QSPI sdram1.bin)"),
        ]
        self.vectors = self._read_vectors()
        self.scatter_table_addr, self.scatter = self._read_scatter_table()
        self.exec_segments = self._build_exec_segments()

    # -- address helpers --------------------------------------------------
    def read(self, addr: int, n: int) -> bytes:
        for s in self.load_segments:
            if s.addr <= addr and addr + n <= s.addr + len(s.data):
                o = addr - s.addr
                return s.data[o:o + n]
        raise ValueError(f"address {addr:#x} not in a load region")

    def u32(self, addr: int) -> int:
        return struct.unpack("<I", self.read(addr, 4))[0]

    def _in_load(self, addr):
        return any(s.addr <= addr < s.addr + len(s.data) for s in self.load_segments)

    # -- vector table -----------------------------------------------------
    def _read_vectors(self):
        vec = []
        a = self.idm1_base
        sp = self.u32(a)
        if not 0x20000000 <= sp < 0x40000000:
            raise ValueError(f"idm1 does not start with a Cortex-M vector table (sp={sp:#x})")
        vec.append(sp)
        a += 4
        while a < self.idm1_base + 0x400:
            v = self.u32(a)
            if v and not (v & 1 and self._in_load(v & ~1)):
                break
            vec.append(v)
            a += 4
        reset = vec[1] & ~1
        # sanity: reset handler starts with mov.w r0,#0 (f04f 0000)
        if self.read(reset, 4) != b"\x4f\xf0\x00\x00":
            raise ValueError("reset handler signature mismatch - wrong base address?")
        return vec

    def vector_names(self):
        from collections import Counter
        uses = Counter(v & ~1 for v in self.vectors[1:] if v)
        names = {a: "Default_Handler" for a, n in uses.items() if n > 2}
        for i, v in enumerate(self.vectors):
            if i == 0 or not v:
                continue
            nm = ARMV7M_EXC[i] if i < 16 else f"IRQ{i - 16}_Handler"
            if nm:
                names.setdefault(v & ~1, nm)
        return names

    # -- __scatterload ----------------------------------------------------
    def _read_scatter_table(self):
        main = self.sdram1_base
        # __main: bl __scatterload ; bl __rt_entry   /   __scatterload: adr r0,#imm ; ldm r0,{r10,r11}
        ins = struct.unpack("<H", self.read(main + 8, 2))[0]
        if ins & 0xF800 != 0xA000:
            raise ValueError("__scatterload signature not found at sdram1+8")
        lit = ((main + 8 + 4) & ~3) + ((ins & 0xFF) << 2)
        a, b = struct.unpack("<ii", self.read(lit, 8))
        t0, t1 = lit + a, lit + b
        ents = [ScatterEntry(*struct.unpack("<IIII", self.read(e, 16))) for e in range(t0, t1, 16)]
        return t0, ents

    def _build_exec_segments(self):
        segs = []
        for i, e in enumerate(self.scatter):
            if e.kind == "copy":
                data = self.read(e.src, e.size)
            elif e.kind == "decompress":
                # compressed length is unknown up front; give the decoder the rest of the region
                src_seg = next(s for s in self.load_segments if s.addr <= e.src < s.addr + len(s.data))
                data = decompress1(src_seg.data, e.src - src_seg.addr, e.size)
            elif e.kind == "zero":
                data = b""
            else:
                raise ValueError(f"unknown scatter function {e.func:#x}")
            segs.append(Segment(f"er{i}_{e.kind}_{e.dst:08x}", e.dst, data,
                                memsize=e.size, flags="rw",
                                comment=f"{e.kind} from {e.src:#x}, {e.size:#x} bytes"))
        return merge_segments(segs)

    # -- symbols ----------------------------------------------------------
    def symbols(self):
        """(name, address, is_function) tuples for the loader to apply."""
        syms = [(n, a, True) for a, n in self.vector_names().items()]
        rt_entry = self._bl_target(self.sdram1_base + 4)
        syms += [
            ("__vectors", self.idm1_base, False),
            ("__main", self.sdram1_base, True),
            ("__scatterload", self.sdram1_base + 8, True),
            ("__rt_entry", rt_entry, True),
            ("__decompress1", SCATTER_DECOMPRESS, True),
            ("__scatterload_copy", SCATTER_COPY, True),
            ("__scatterload_zeroinit", SCATTER_ZEROINIT, True),
            ("Region$$Table$$Base", self.scatter_table_addr, False),
            ("Region$$Table$$Limit", self.scatter_table_addr + 16 * len(self.scatter), False),
        ]
        # Reset_Handler: ... ldr r0,=f ; blx r0 ; ldr r0,=g ; blx r0 ; ldr r0,=__main ; bx r0
        reset = self.vectors[1] & ~1
        calls = self._reset_calls(reset)
        for nm, tgt in zip(("SystemInit", "SystemInit2"), calls[:-1]):
            syms.append((nm, tgt & ~1, True))
        return syms

    def _bl_target(self, addr):
        h1, h2 = struct.unpack("<HH", self.read(addr, 4))
        s = (h1 >> 10) & 1
        imm10, imm11 = h1 & 0x3FF, h2 & 0x7FF
        j1, j2 = (h2 >> 13) & 1, (h2 >> 11) & 1
        i1, i2 = 1 - (j1 ^ s), 1 - (j2 ^ s)
        off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        if s:
            off -= 1 << 25
        return addr + 4 + off

    def _reset_calls(self, reset):
        out = []
        a = reset
        while a < reset + 0x100:
            h = struct.unpack("<H", self.read(a, 2))[0]
            if h & 0xF800 == 0x4800:  # ldr rX,[pc,#imm]
                lit = ((a + 4) & ~3) + ((h & 0xFF) << 2)
                out.append(self.u32(lit))
                if out[-1] == self.sdram1_base | 1:
                    break
            a += 2
        return out

    @property
    def all_segments(self):
        return self.load_segments + self.exec_segments

    def memory_map(self):
        rows = []
        for s in self.all_segments:
            rows.append(dict(name=s.name, start=s.addr, end=s.end, init=len(s.data),
                             flags=s.flags, comment=s.comment))
        return rows


def merge_segments(segs):
    """Merge adjacent execution regions (e.g. RW copy + ZI) into one segment."""
    segs = sorted(segs, key=lambda s: s.addr)
    out = []
    for s in segs:
        if out and out[-1].end == s.addr and len(out[-1].data) == out[-1].memsize:
            p = out[-1]
            out[-1] = Segment(f"ram_{p.addr:08x}", p.addr, p.data + s.data,
                              memsize=p.memsize + s.memsize, flags="rw",
                              comment=f"{p.comment}; {s.comment}")
        else:
            out.append(s)
    for s in out:
        if not s.name.startswith("ram_"):
            s.name = f"ram_{s.addr:08x}"
    return out
