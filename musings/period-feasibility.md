# Period feasibility

This is background. It doesn't inform the design.

**Question:** Could a device like this have been built with parts from the 1990s?

**Finding:** Probably, from about late 1998, if the kernels are compiled for ARMv4T. Suitable parts and tools existed. This is a paper study. Nothing was built, and the kernels have not been run on an ARM7TDMI.

## The instruction set

The kernels are ARMv6-M Thumb code. The ARM7TDMI implements ARMv4T and dates from [1994](https://en.wikipedia.org/wiki/ARM7). The kernels use instructions that it lacks.

| Instruction | Introduced in | Purpose | call | fault | selftest | threshold |
| --- | --- | --- | --- | --- | --- | --- |
| `BLX Rm` | ARMv5T | Calls through the environment table | 1 | 1 | 27 | 2 |
| `REV`, `REV16` | ARMv6 | Byte order | 2 | 1 | 24 | 5 |
| `UXTB`, `UXTH` | ARMv6 | Zero extension | 0 | 0 | 1 | 2 |

The instruction versions come from ARM's [Thumb quick reference card](https://www.cse.scu.edu/~dlewis/book3/docs/Thumb%2016-bit%20Instruction%20Set.pdf). The counts come from disassembling the linked kernels.

Compiling with `-mcpu=arm7tdmi -mthumb` replaces all of them with ARMv4T sequences. The module format and the ABI stay the same. Byte swapping becomes several instructions, so kernels that convert many numbers would run more slowly.

| Kernel | ARMv6-M code | ARMv4T code |
| --- | --- | --- |
| call | 92 bytes | 136 bytes |
| fault | 120 bytes | 160 bytes |
| selftest | 1300 bytes | 1496 bytes |
| threshold | 324 bytes | 384 bytes |

The StrongARM is a different case. The SA-110 and SA-1100 implement [ARMv4 without Thumb](https://en.wikipedia.org/wiki/StrongARM), so no Thumb kernel runs on them. They would need ARM-state builds.

ARMv6-M remains the baseline, because current parts run it.

## A period bill of materials

The best-documented candidate for the processor is the Atmel AT91M40400. It is an ARM7TDMI with Thumb, runs at up to 33 MHz and comes in a 100-pin TQFP. Its [product announcement](https://www.electronicdesign.com/news/products/article/21779683/32-bit-risc-mcu-has-portables-under-its-thumb) is dated October 1998 and its [datasheet](https://WWW.KEIL.COM/dd/docs/datashts/atmel/at91m40400.pdf) is revision 0768B from August 1998. The NCR 5380 [supports the target role](https://bitsavers.mirrorservice.org/components/ncr_symbios/scsi/5380/SP-1051_NCR_5380-53C80_SCSI_Interface_Chip_Design_Manual_Mar86.pdf) and [shipped in the Macintosh Plus](https://en.wikipedia.org/wiki/NCR_5380).

No period price was found for any of these parts. Every price below is an estimate for a small production run.

| Part | Period part number | Job | Qty | Unit price (estimate) |
| --- | --- | --- | --- | --- |
| CPU | Atmel AT91M40400 | Runs the kernels | 1 | $15 |
| SCSI target controller | NCR 5380 or 53C80 | Answers the Mac on the bus | 1 | $12 |
| SRAM | 128K x 8, 1990s generic | Kernel memory, 16-bit bus | 2 | $8 |
| Flash | AMD Am29F010 | Firmware | 2 | $4 |
| Glue logic | GAL16V8 | Address decode, chip selects | 1 | $3 |
| Bus buffers | 74-series | 5 V to 3.3 V level shifting | 2 | $1 |
| Oscillator | Generic 3.3 V can | CPU clock | 1 | $2 |
| Termination | 220/330 ohm network, with switch | SCSI-1 passive termination | 1 | $3 |
| SCSI connectors | 50-pin Centronics | Bus in and through | 2 | $4 |
| ID selector | Push-wheel | SCSI ID | 1 | $2 |
| Power | Wall adapter and jack | 5 V supply | 1 | $7 |
| Regulator | 3.3 V linear | CPU and SRAM supply | 1 | $2 |
| Reset | Supervisor chip | Clean power-up | 1 | $2 |
| LED and parts | Green LED, resistors, caps | Activity light | 1 | $1 |
| Board | Four-layer or two-layer PCB | Everything above | 1 | $5 |
| Case | Molded plastic | Platinum enclosure | 1 | $8 |

The estimates add up to about $96. With an assumed retail markup of two and a half times, the price would be about $240. For comparison, DEC [announced](https://web.archive.org/web/19961222081026/http://www.digital.com/info/PR00FT/) the 100 MHz StrongARM in February 1996 at under $29 in lots of 10,000.

![An imagined Om box and its board](images/period-sketch.svg)

*Illustration of the concept. No such product existed.*

## Period precedents

Several products put a processor behind a Mac bus.

- **A/ROSE.** Apple's Macintosh Coprocessor Platform was a NuBus card with its own 68000. Messages carried [24 bytes of user data](https://en.wikipedia.org/wiki/A/ROSE) and drivers could upload code to the card. Of these, its model is the closest to Om's.
- **DaynaPORT SCSI/Link.** This SCSI Ethernet adapter had a [users guide dated September 1995](https://git.applefritter.com/Macintosh-HW/RASCSI/wiki/Dayna-Port-SCSI-Link) and needed its own Mac driver. The Snow emulator's copy of its INQUIRY data reports device type 3, which is "processor". SCSIProbe did not understand its INQUIRY response.
- **AT&T DSP3210.** The [Quadra 840AV and 660AV](https://en.wikipedia.org/wiki/Macintosh_Quadra_840AV) shipped with one in 1993. Few programs used it.
- **SuperMac DigitalFilm.** A [1992 NuBus card](https://discmaster.textfiles.com/view/1964/BBS%20in%20a%20Box%20-%20Macintosh%20-%20Volume%20VII%20(BBS%20in%20a%20Box)%20(January%201993).iso/AMUG%20Info/AppleLink/DigitalFilm%20(DV2000)) that compressed JPEG in hardware.

## Expected performance

Only Dhrystone figures were found. A 7.8 MHz Macintosh 68000 scored 694 to 909 Dhrystones per second [in 1985](https://www.tuhs.org/Usenet/comp.sources.unix/1985-November/005108.html). That converts to about 0.4 to 0.5 MIPS. The conversion mixes Dhrystone versions. The AT91M40400 is [rated at 30 MIPS](https://www.electronicdesign.com/news/products/article/21779683/32-bit-risc-mcu-has-portables-under-its-thumb) at 33 MHz. The SA-110 reaches 230 Dhrystone 2.1 MIPS at 200 MHz, [per DEC](https://web.archive.org/web/19961222081026/http://www.digital.com/info/PR00FT/).

| Part | Rating | Roughly times a Mac Plus |
| --- | --- | --- |
| Mac Plus 68000 | 0.4 to 0.5 MIPS | 1 |
| AT91M40400 | 30 MIPS | 60 to 75 |
| SA-110 at 200 MHz | 230 MIPS | 450 to 575 |

These ratios are rough and don't predict the speed of cryptography or image decoding. [Measurements](../docs/measurements.md) has a simulated device at 33 MHz. That simulation uses the timings of a Cortex-M33, which does more work in each cycle than an ARM7TDMI.

## Limitations of the period parts

The ARM7TDMI has [no cache and no MMU](https://en.wikipedia.org/wiki/List_of_ARM_processors). A faulty kernel could overwrite the firmware's memory. The ARM740T added a protection unit in [1997](https://en.wikipedia.org/wiki/ARM7) and the ARM940T followed in [1998](https://en.wikipedia.org/wiki/ARM9).

The tools existed. GCC's Thumb backend carries a [1996 copyright](https://sources.debian.org/src/egcs64/1:19980921-4/gcc/config/arm/thumb.c) from Cygnus and ARM. No price for ARM's toolkit from the period was found. The nearest dated price found is for its successor, which [started at $5,395](https://www.electronicdesign.com/products/arm-software-development-toolkit-gets-face-lift) in December 2000. On the Mac side, [MPW 1.0](https://en.wikipedia.org/wiki/Macintosh_Programmer%27s_Workshop) shipped in 1986 and [THINK C](https://en.wikipedia.org/wiki/THINK_C) appeared that year too, so Mac programmers could write the 68000 half.

## Sources

Sources are linked where they are used. The Snow emulator's INQUIRY data is in its `core/src/mac/scsi/ethernet.rs`. The instruction counts and sizes come from building `kernels/src` with arm-none-eabi-gcc 14.2.1 for both processors.
