"""Parsers for the Roland GAIA-2 firmware update package (GAIA2_UPA_up.bin).

Layout, as observed in the v1.12 (build 0072) update:

    GAIA2_UPA_up.bin          GNU tar archive containing ./_tmp/*.bin
      GAIA2_C0A_up.bin        core 0 application  ("App1_Main" header, encrypted payload)
      GAIA2_C0C_up.bin        core 0 QSPI flash    (presets / tone banks)
      GAIA2_C1A_up.bin        core 1 QSPI flash    (synth engine code: idm1.bin + sdram1.bin)
      GAIA2_C1C_up.bin        core 1 QSPI flash    (wave tables / wave info)
      GAIA2_PAD_up.bin        Motional Pad controller firmware

"Flash" style update files (C0C, C1A, C1C):

    +0x00  u32   offset of the ASCII trailer (= 0x20 + flash image length)
    +0x04  28 x 00
    +0x20  flash image ......................................
    +N     0x30 byte ASCII trailer "Roland GAIA2_C1AVER.1.12BLD.0072Commit:..."

Flash image (offsets below are relative to the start of the flash image):

    +0x00  "QSPI"
    +0x04  u32  directory entry size (0x20)
    +0x08  u32  offset of the first entry (0x20)
    +0x0c  u32  entry count
    +0x10  directory entries, 0x20 bytes each:
             char name[16]   (NUL padded, truncated - not always NUL terminated)
             u32  offset     (relative to flash image)
             u32  size
             u32  checksum   (16-bit little-endian word sum of the payload)
             u32  reserved
"""
from __future__ import annotations

import io
import struct
import tarfile
from dataclasses import dataclass, field

TRAILER_LEN = 0x30
UPDATE_HDR_LEN = 0x20


def sum16(data: bytes) -> int:
    """16-bit sum of little-endian halfwords (Roland QSPI directory checksum)."""
    if len(data) & 1:
        data = data + b"\0"
    return sum(struct.unpack_from(f"<{len(data) // 2}H", data)) & 0xFFFF


@dataclass
class QspiEntry:
    name: str
    offset: int
    size: int
    checksum: int
    data: bytes = field(repr=False, default=b"")

    @property
    def checksum_ok(self) -> bool:
        return sum16(self.data) == self.checksum


@dataclass
class FlashImage:
    name: str
    image: bytes = field(repr=False)
    trailer: str
    entries: list[QspiEntry]

    def entry(self, name: str) -> QspiEntry:
        for e in self.entries:
            if e.name == name or e.name.startswith(name[:16]):
                return e
        raise KeyError(name)


@dataclass
class AppImage:
    """Core-0 'App1_Main' image. The payload is encrypted; only the header is parsed."""
    name: str
    title: str
    date: str
    version: str
    header: bytes = field(repr=False)
    payload: bytes = field(repr=False)
    trailer: str
    load_address: int | None = None


def read_trailer(blob: bytes) -> str:
    i = blob.rfind(b"Roland GAIA2")
    return blob[i:].decode("ascii", "replace") if i >= 0 else ""


def parse_flash(name: str, blob: bytes) -> FlashImage:
    trailer_off = struct.unpack_from("<I", blob, 0)[0]
    if not (UPDATE_HDR_LEN <= trailer_off <= len(blob)):
        raise ValueError(f"{name}: bad trailer offset {trailer_off:#x}")
    image = blob[UPDATE_HDR_LEN:trailer_off]
    if image[:4] != b"QSPI":
        raise ValueError(f"{name}: no QSPI directory")
    ent_size, first, count = struct.unpack_from("<III", image, 4)
    entries = []
    for i in range(count):
        o = 0x10 + i * ent_size
        raw = image[o:o + 16]
        nm = raw.split(b"\0")[0].decode("ascii", "replace")
        off, size, ck = struct.unpack_from("<III", image, o + 16)
        entries.append(QspiEntry(nm, off, size, ck, image[off:off + size]))
    return FlashImage(name, image, read_trailer(blob[trailer_off:]), entries)


def parse_app(name: str, blob: bytes) -> AppImage:
    title = blob[0:16].split(b"\0")[0].decode("ascii", "replace")
    date = blob[16:32].split(b"\0")[0].decode("ascii", "replace")
    version = blob[32:40].split(b"\0")[0].decode("ascii", "replace")
    # Observed fields (meaning partly guessed): u32 @0x28 = 0x60000000 (core-0 SDRAM
    # load address), u32 @0x44 = payload size, u32 @0x48 = 0x60000000 again.
    load = struct.unpack_from("<I", blob, 0x28)[0]
    psize = struct.unpack_from("<I", blob, 0x44)[0]
    hdr_len = 0x60
    payload = blob[hdr_len:hdr_len + psize] if 0 < psize <= len(blob) else blob[hdr_len:]
    return AppImage(name, title, date, version, blob[:hdr_len], payload, read_trailer(blob), load)


def open_update(path: str) -> dict[str, bytes]:
    """Return {member basename: bytes} for the tar update, or the single file given."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data))
    except tarfile.ReadError:
        return {path.rsplit("/", 1)[-1]: data}
    out = {}
    for m in tf.getmembers():
        if m.isfile():
            out[m.name.rsplit("/", 1)[-1]] = tf.extractfile(m).read()
    return out


def parse_member(name: str, blob: bytes):
    if blob[:9] == b"App1_Main":
        return parse_app(name, blob)
    if blob[UPDATE_HDR_LEN:UPDATE_HDR_LEN + 4] == b"QSPI":
        return parse_flash(name, blob)
    return None  # e.g. the PAD controller firmware: raw, format not decoded
