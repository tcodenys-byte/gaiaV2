"""gaia2fw - Roland GAIA-2 firmware unpacker and core-1 (synth engine) loader.

    python -m gaia2fw info   GAIA2_UPA_up.bin
    python -m gaia2fw unpack GAIA2_UPA_up.bin out/
    python -m gaia2fw elf    GAIA2_UPA_up.bin gaia2_core1.elf [--map map.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .container import AppImage, FlashImage, open_update, parse_member
from .core1 import Core1Image
from .elf import write_elf


def load_core1(path) -> Core1Image:
    members = open_update(path)
    c1a = next((b for n, b in members.items() if "C1A" in n), None)
    if c1a is None:
        sys.exit("no GAIA2_C1A_up.bin in the update")
    fl = parse_member("GAIA2_C1A_up.bin", c1a)
    for e in fl.entries:
        if not e.checksum_ok:
            print(f"warning: checksum mismatch in {e.name}", file=sys.stderr)
    return Core1Image(fl.entry("idm1.bin").data, fl.entry("sdram1.bin").data)


def cmd_info(a):
    for name, blob in sorted(open_update(a.update).items()):
        obj = parse_member(name, blob)
        print(f"{name}  ({len(blob):#x} bytes)")
        if isinstance(obj, FlashImage):
            print(f"  {obj.trailer}")
            for e in obj.entries:
                ok = "ok " if e.checksum_ok else "BAD"
                print(f"    {e.name:18s} off={e.offset:#09x} size={e.size:#09x} sum16={e.checksum:#06x} {ok}")
        elif isinstance(obj, AppImage):
            print(f"  {obj.trailer}")
            print(f"    {obj.title} version {obj.version}, load {obj.load_address:#x}, "
                  f"payload {len(obj.payload):#x} bytes (encrypted - not loadable)")
        else:
            print("    raw / undecoded")
    print()
    img = load_core1(a.update)
    print("core1 memory map:")
    for r in img.memory_map():
        print(f"  {r['start']:#010x}-{r['end']:#010x}  {r['flags']:3s} {r['name']:16s} {r['comment']}")


def cmd_unpack(a):
    os.makedirs(a.out, exist_ok=True)
    for name, blob in open_update(a.update).items():
        stem = name.rsplit(".", 1)[0]
        with open(os.path.join(a.out, name), "wb") as f:
            f.write(blob)
        obj = parse_member(name, blob)
        if isinstance(obj, FlashImage):
            d = os.path.join(a.out, stem)
            os.makedirs(d, exist_ok=True)
            for e in obj.entries:
                with open(os.path.join(d, e.name.replace("/", "_")), "wb") as f:
                    f.write(e.data)
            with open(os.path.join(d, "_flash.bin"), "wb") as f:
                f.write(obj.image)
        print(f"{name}: written")
    print(f"done -> {a.out}")


def cmd_elf(a):
    img = load_core1(a.update)
    entry = img.vectors[1]
    n = write_elf(a.out, img.all_segments, img.symbols(), entry)
    print(f"wrote {a.out} ({n} bytes), entry {entry:#x}")
    if a.map:
        with open(a.map, "w") as f:
            json.dump(dict(cpu="ARMv7-M Thumb-2 little-endian (Cortex-M class, FPU)",
                           entry=entry, initial_sp=img.vectors[0],
                           segments=img.memory_map(),
                           scatter=[dict(src=e.src, dst=e.dst, size=e.size, kind=e.kind) for e in img.scatter],
                           symbols=[dict(name=n_, addr=ad, func=f) for n_, ad, f in img.symbols()]),
                      f, indent=1)
        print(f"wrote {a.map}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="gaia2fw", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("info"); s.add_argument("update"); s.set_defaults(fn=cmd_info)
    s = sub.add_parser("unpack"); s.add_argument("update"); s.add_argument("out"); s.set_defaults(fn=cmd_unpack)
    s = sub.add_parser("elf"); s.add_argument("update"); s.add_argument("out")
    s.add_argument("--map", help="also write the memory map / symbols as JSON")
    s.set_defaults(fn=cmd_elf)
    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
