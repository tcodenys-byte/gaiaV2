"""Check the Python RW/ZI reconstruction against the firmware's own __scatterload.

Runs the real __scatterload (0x61000008) from sdram1 under Unicorn until it
branches to __rt_entry, then compares every execution region byte-for-byte
with what gaia2fw.core1 produced.

    GAIA2_UPDATE=/path/to/GAIA2_UPA_up.bin python -m pytest tests/
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from gaia2fw.__main__ import load_core1  # noqa: E402

UPDATE = os.environ.get("GAIA2_UPDATE", "GAIA2_UPA_up.bin")
unicorn = pytest.importorskip("unicorn")
from unicorn import UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, Uc, UC_HOOK_CODE  # noqa: E402
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP  # noqa: E402


def page(a):
    return a & ~0xFFF


def page_end(a):
    return (a + 0xFFF) & ~0xFFF


@pytest.mark.skipif(not os.path.exists(UPDATE), reason="firmware update not available")
def test_scatterload_matches_firmware():
    img = load_core1(UPDATE)
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    spans = []
    for s in img.all_segments:
        spans.append([page(s.addr), page_end(s.end)])
    spans.append([0x20000000, 0x20100000])          # stack
    spans.sort()
    merged = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    for a, b in merged:
        uc.mem_map(a, b - a)
    for s in img.exec_segments:   # poison RAM so zero-init is actually checked
        uc.mem_write(s.addr, b"\xa5" * s.memsize)
    for s in img.load_segments:
        uc.mem_write(s.addr, s.data)

    rt_entry = next(a for n, a, _ in img.symbols() if n == "__rt_entry")
    uc.reg_write(UC_ARM_REG_SP, 0x200FFF00)
    uc.reg_write(UC_ARM_REG_LR, 0xFFFFFFFF)
    uc.emu_start(img.sdram1_base + 8 | 1, rt_entry, count=50_000_000)

    for s in img.exec_segments:
        got = bytes(uc.mem_read(s.addr, s.memsize))
        want = s.data + b"\0" * (s.memsize - len(s.data))
        assert got == want, f"region {s.name} differs"
