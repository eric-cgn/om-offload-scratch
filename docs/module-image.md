# The module image

A module is a file of compiled kernels. It holds one build of its kernels for each architecture it targets. The host sends it to the device in pieces, as [the protocol](protocol.md) describes. `tools/ommod.py` builds it.

## Architectures

| Code | Architecture |
|------|--------------|
| `tv6m` | ARMv6-M Thumb, which every later Cortex-M also runs |
| `tm33` | ARMv8-M Mainline with the DSP and FPU extensions, as on the Cortex-M33 |
| `rv32` | Reserved for RV32IMAC-class RISC-V, such as the RP2350's Hazard3 cores |

A device lists the architectures it runs in order of preference. The Offload Manager loads the first one in that list that the module has. If there is none, loading fails with `omErrWrongArch`. No architecture is required. A device that lists none runs only the kernels in its firmware, which are its built-ins. `tv6m` runs on the widest range of parts. The emulated device lists only `tv6m`.

## The container

All fields are little-endian. The image starts with a 12-byte header.

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | Signature, ASCII `OMMD` |
| 4 | 2 | Format version, 1 |
| 6 | 2 | Kernel ABI version, 5 |
| 8 | 2 | Number of sections, at least 1 |
| 10 | 2 | Reserved, 0 |

A 12-byte entry for each section follows.

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | Architecture code |
| 4 | 4 | Offset of the section from the start of the image |
| 8 | 4 | Length of the section |

Sections don't overlap, and each architecture appears at most once. The layout inside a section belongs to its architecture. [The kernel ABI for tv6m](kernel-abi-tv6m.md) describes the `tv6m` section.
