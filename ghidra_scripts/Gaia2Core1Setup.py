# Post-import setup for the GAIA-2 core-1 ELF produced by `python -m gaia2fw elf`.
# Works under Jython (Ghidra <= 11.x default) and PyGhidra. Run from Script Manager
# after importing gaia2_core1.elf with language ARM:LE:32:Cortex.
#
# @category GAIA-2
# @author gaiaV2
#
# What it does:
#   * types the vector table as pointers and creates functions at every handler
#   * adds the Cortex-M System Control Space (0xE000E000) as a volatile block
#   * creates functions for __main / __scatterload / runtime helpers (already
#     symbols in the ELF) and disassembles from them
#   * optionally applies extra labels from a gaia2fw --map JSON file

import json

import java.math

from ghidra.program.model.data import PointerDataType, DWordDataType
from ghidra.program.model.symbol import SourceType

mem = currentProgram.getMemory()
st = currentProgram.getSymbolTable()
listing = currentProgram.getListing()
af = currentProgram.getAddressFactory()


def A(x):
    return af.getDefaultAddressSpace().getAddress(x & 0xFFFFFFFF)


def set_thumb(addr):
    reg = currentProgram.getRegister("TMode")
    if reg is not None:
        try:
            currentProgram.getProgramContext().setValue(reg, addr, addr, java.math.BigInteger.ONE)
        except Exception:
            pass


def make_func(addr, name=None):
    addr = A(addr & ~1)
    set_thumb(addr)
    disassemble(addr)
    f = getFunctionAt(addr)
    if f is None:
        f = createFunction(addr, name)
    elif name:
        try:
            f.setName(name, SourceType.IMPORTED)
        except Exception:
            pass
    return f


# 1. vector table at 0x01100000
VT = 0x01100000
clearListing(A(VT), A(VT + 4 * 256 - 1))
createData(A(VT), DWordDataType())
setEOLComment(A(VT), "initial SP")
n = 1
while n < 256:
    v = getInt(A(VT + 4 * n)) & 0xFFFFFFFF
    if v and not (v & 1):
        break
    if v:
        createData(A(VT + 4 * n), PointerDataType())
        make_func(v)
    n += 1
print("vector table: %d entries" % n)

# 2. Cortex-M System Control Space
if mem.getBlock(A(0xE000E000)) is None:
    blk = mem.createUninitializedBlock("SCS", A(0xE000E000), 0x1000, False)
    blk.setRead(True); blk.setWrite(True); blk.setVolatile(True)
    for off, nm in [(0x010, "SYST_CSR"), (0x014, "SYST_RVR"), (0x018, "SYST_CVR"),
                    (0x100, "NVIC_ISER0"), (0x180, "NVIC_ICER0"), (0x400, "NVIC_IPR0"),
                    (0xD00, "SCB_CPUID"), (0xD04, "SCB_ICSR"), (0xD08, "SCB_VTOR"),
                    (0xD0C, "SCB_AIRCR"), (0xD10, "SCB_SCR"), (0xD14, "SCB_CCR"),
                    (0xD88, "SCB_CPACR"), (0xF34, "FPU_FPCCR")]:
        st.createLabel(A(0xE000E000 + off), nm, SourceType.USER_DEFINED)

# 3. functions for every FUNC symbol from the ELF
for s in list(st.getAllSymbols(True)):
    a = s.getAddress()
    if a.isMemoryAddress() and mem.getBlock(a) is not None and mem.getBlock(a).isExecute():
        if listing.getInstructionAt(a) is None and getFunctionAt(a) is None:
            if not s.getName().startswith("Region$$"):
                make_func(a.getOffset(), s.getName())

# 4. optional extra labels from JSON (list of {name, addr, func})
try:
    f = askFile("Optional: gaia2fw --map JSON (Cancel to skip)", "Apply")
    data = json.load(open(f.getAbsolutePath()))
    for sym in data.get("symbols", []):
        if sym.get("func"):
            make_func(sym["addr"], sym["name"])
        else:
            st.createLabel(A(sym["addr"]), sym["name"], SourceType.IMPORTED)
except Exception as e:  # cancelled or headless
    print("map JSON skipped: %s" % e)

print("GAIA-2 core1 setup done. Next: Analysis > Auto Analyze.")
