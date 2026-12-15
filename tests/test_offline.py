"""Tests that do not need the Roland firmware."""
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from gaia2fw.container import parse_flash, sum16  # noqa: E402
from gaia2fw.core1 import Segment, decompress1, merge_segments  # noqa: E402
from gaia2fw.elf import write_elf  # noqa: E402


def test_sum16():
    assert sum16(b"\x01\x00\x02\x00") == 3
    assert sum16(b"\xff\xff\x02\x00") == 1
    assert sum16(b"\x05") == 5


def _flash(entries):
    img = bytearray(0x1000)
    img[0:4] = b"QSPI"
    struct.pack_into("<III", img, 4, 0x20, 0x20, len(entries))
    off = 0x100
    for i, (name, data) in enumerate(entries):
        o = 0x10 + i * 0x20
        img[o:o + 16] = name.encode().ljust(16, b"\0")[:16]
        struct.pack_into("<IIII", img, o + 16, off, len(data), sum16(data), 0)
        img[off:off + len(data)] = data
        off += (len(data) + 0xFF) & ~0xFF
    trailer = b"Roland GAIA2_TSTVER.1.00BLD.0001".ljust(0x30, b"\0")
    return struct.pack("<I", 0x20 + len(img)) + b"\0" * 28 + bytes(img) + trailer


def test_parse_flash():
    fl = parse_flash("t", _flash([("a.bin", b"hello world!"), ("bbbbbbbbbbbbbbbbbbbb.bin", b"\1\2\3\4")]))
    assert [e.name for e in fl.entries] == ["a.bin", "bbbbbbbbbbbbbbbb"]
    assert all(e.checksum_ok for e in fl.entries)
    assert fl.entries[0].data == b"hello world!"
    assert fl.trailer.startswith("Roland GAIA2_TST")


def test_decompress_literals_and_match():
    # token 0x?2 : lit=2 -> 1 literal byte; mlen=(t>>4)=1 -> copy 3 bytes, dist byte=1
    # second token 0x02: lit=2 -> one literal, mlen nibble 0 -> explicit length byte 0 (no match)
    src = bytes([0x12, ord("a"), 0x01, 0x02, 0x00, ord("b")])
    out = decompress1(src, 0, 5)
    assert out == b"aaaab"


def test_merge_and_elf_roundtrip():
    segs = merge_segments([Segment("x", 0x20000000, b"\1" * 8, flags="rw"),
                           Segment("y", 0x20000008, b"", memsize=0x10, flags="rw")])
    assert len(segs) == 1 and segs[0].memsize == 0x18
    code = Segment("code", 0x01000000, b"\x00\xbf" * 8, flags="rx")
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.elf")
        write_elf(p, [code] + segs, [("f", 0x01000000, True), ("v", 0x20000000, False)], 0x01000001)
        try:
            from elftools.elf.elffile import ELFFile
        except ImportError:
            return
        e = ELFFile(open(p, "rb"))
        assert e["e_machine"] == "EM_ARM" and e["e_entry"] == 0x01000001
        segs_ = list(e.iter_segments())
        assert [s["p_vaddr"] for s in segs_] == [0x01000000, 0x20000000]
        assert segs_[1]["p_memsz"] == 0x18 and segs_[1]["p_filesz"] == 8
        syms = {s.name: s["st_value"] for s in e.get_section_by_name(".symtab").iter_symbols()}
        assert syms["f"] == 0x01000001 and syms["v"] == 0x20000000
