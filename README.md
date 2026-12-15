# gaiaV2 — Roland GAIA-2 synth engine loader

Tools to unpack the Roland GAIA-2 firmware update and load the **core-1 synth
engine** into a disassembler (Ghidra, IDA, Binary Ninja, radare2) or an
emulator (Unicorn).

The loader rebuilds core 1's memory image the way the device does at boot:
it puts both code blobs at their run addresses and replays the ARM Compiler
`__scatterload` table, including the compressed RW data. The output is a
standard ARM ELF, so no custom disassembler plugin is needed.

> **No firmware is included.** Get `GAIA2_UPA_up.bin` from Roland's support
> site. `.gitignore` blocks `*.bin` / `*.elf` so extracted code isn't committed
> by accident.

## Quick start

```sh
pip install -e .[test]

gaia2fw info   GAIA2_UPA_up.bin                 # contents, checksums, core-1 memory map
gaia2fw unpack GAIA2_UPA_up.bin out/            # every image + every QSPI file
gaia2fw elf    GAIA2_UPA_up.bin gaia2_core1.elf --map gaia2_core1_map.json
```

### Ghidra
1. *File → Import* `gaia2_core1.elf`, language **ARM:LE:32:Cortex** (little endian, Thumb).
2. Don't auto-analyze yet. Run `ghidra_scripts/Gaia2Core1Setup.py`. It types the
   vector table, adds the Cortex-M SCS registers (0xE000E000) and creates
   functions for the ELF symbols. You can also give it the `--map` JSON.
3. Run *Auto Analyze*.

### IDA / Binary Ninja / radare2
Open the ELF as ARM little-endian. The processor is ARMv7-M, so every function is Thumb.

### Unicorn
`tests/test_scatterload_emu.py` shows how to map the segments and run firmware
code. It runs the real `__scatterload` (about 266k instructions) and checks the
Python reconstruction byte for byte.

```sh
GAIA2_UPDATE=GAIA2_UPA_up.bin pytest -q tests
```

## Update file format (v1.12, build 0072)

`GAIA2_UPA_up.bin` is a **GNU tar** of `./_tmp/`:

| File | What it is | Status |
|---|---|---|
| `GAIA2_C0A_up.bin` | Core 0 app (`App1_Main`, UI/control, runs at 0x60000000) | **encrypted**; only the header is parsed |
| `GAIA2_C0C_up.bin` | Core 0 QSPI: preset and user tone banks, SH-101 Model Expansion tones | parsed, all checksums OK |
| `GAIA2_C1A_up.bin` | **Core 1 QSPI: synth engine code** (`idm1.bin`, `sdram1.bin`) | parsed and loaded |
| `GAIA2_C1C_up.bin` | Core 1 QSPI: wave info and sample tables (`spf_*`, `wpf_*`, metronome) | parsed |
| `GAIA2_PAD_up.bin` | Motional Pad controller MCU | raw, not decoded |

### Flash-type update files (C0C / C1A / C1C)

```
+0x00  u32  trailer offset (= 0x20 + flash image length)
+0x04  28 bytes of zeros
+0x20  flash image
  +0x00 "QSPI"  u32 entsize(0x20)  u32 first(0x20)  u32 count
  +0x10 entries[count]: char name[16]; u32 off; u32 size; u32 sum16; u32 0
        (off is relative to the flash image)
+N     0x30-byte ASCII trailer: "Roland GAIA2_C1AVER.1.12BLD.0072Commit:9a167c191"
```

`sum16` is the 16-bit sum of the payload's little-endian halfwords. It matches for
every entry in all three images.

## Core 1 memory map

CPU: ARMv7-M Thumb-2 with a single-precision FPU (Cortex-M4F/M7 class). It does
heavy `f32` VFP math and almost no `f64`.

| Range | Init | Contents |
|---|---|---|
| `0x01100000–0x0113E370` | `idm1.bin` | vector table (SP=0x200A8C60, reset 0x01100DF5), IRQ handlers, low-level code, RW init data |
| `0x20080000–0x200A8C60` | scatter: copy 0x8C + LZ-decompress 0x23D0 + zero 0x26804 | fast RAM (data, BSS, stack top) |
| `0x60FEFBBC–0x60FF87FC` | zero | SDRAM BSS |
| `0x60FFFFFC–0x61000000` | copy 4 bytes | |
| `0x61000000–0x612528A4` | `sdram1.bin` | `__main` / `__scatterload`, C library, engine (voice, LFO, ENV, wave, DSP driver) |
| `0x61400000–0x61499038` | copy 0xCC4 + zero 0x98374 | SDRAM data / BSS |
| `0xE0043000–0xE00433F4` | copy 0x38 + zero 0x3BC | vendor-specific RAM in the PPB range |

The load addresses aren't stored in the update. They were recovered from the
vector table and from Thumb function-pointer alignment. The loader re-checks
them every run: it checks the reset prologue and the `__scatterload` signature.

Boot path: `Reset_Handler` clears registers and sets the stack/CONTROL. It calls
`SystemInit` (0x01100E89) and a second init (0x01101DB5), then `bx 0x61000001`
(`__main`). `__main` calls `__scatterload` and then `__rt_entry`.

## What the "engine" is (and isn't)

Core 1 is the ARM controller for Roland's sound chip (strings refer to `BMC`,
`VDSP%d`, `MXM`, `AIOM`, `WAVE BUS`). It handles voice allocation, LFO and ENV
generation, parameter calculation and the wave ROM. It also **loads and checks
microcode for several Roland DSP cores** (`DSP%c VerifyProg()`, `VerifyDrProg()`,
`Fill DSP Core5 area`). The audio-rate oscillator, filter and effect processing
probably runs on those DSPs, whose instruction set is undocumented. Expect two
layers of work:

1. **ARM side (works now):** voice/parameter logic, modulation routing, envelopes,
   and the tables that convert knob values to DSP coefficients.
2. **DSP side (next):** find the microcode blobs that `VerifyProg` uploads (follow
   its xrefs in Ghidra) and work out the instruction set.

## Roadmap / ideas
- [ ] Find `main` and name the engine subsystems from debug strings
- [ ] Locate the DSP microcode images and their upload/verify routine
- [ ] Decode `waveQSPIInfo.bin` and the `spf_*` / `wpf_*` wave tables
- [ ] Decode the tone formats in C0C (`Preset_TONEGAIA2`, `MB_Tone_SH-101_*`) and match them to `.SVZ` exports
- [ ] Identify the PAD MCU architecture
- [ ] Unicorn MMIO stubs to boot core 1 past `SystemInit`

## Legal
This project has no Roland code or data. It is for interoperability and
research on hardware you own. GAIA and Roland are trademarks of Roland Corporation.
