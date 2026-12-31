# Hardware matrix

This page lists hardware and software that could act as an offload device, how each connects to a Mac, what each could run and which uses suit it. [Hardware targets](hardware-targets.md) covers the design of each connection.

Nothing here has run on real hardware. Entries come from published specifications and source code unless the status says otherwise.

## Terms

- **Built-ins** are functions in the device's firmware. They can run on any processor.
- **Kernels** are programs that the Mac loads into the device. The baseline architecture is `tv6m`, which is ARMv6-M Thumb code. "Native" means the processor can run it directly. "Interpreted" means an interpreter on the device would run it.
- A built-in is launched like any other kernel, but it is already in the firmware. The matrix assumes that a device can launch its built-ins without loading a kernel, so a program that uses only built-ins runs on any processor. The code in this repository is an earlier version that loads [a small kernel](module-image.md#the-call-kernel) to do this.
- **K** is 1,024 bytes.

## Devices

| Device | Connection | Processor | Memory | Free memory | Built-ins | Kernels | Main limits | Biggest risks | Status |
|---|---|---|---|---|---|---|---|---|---|
| Dedicated RP2350 board | SCSI | RP2350 | 520K | Most of it | Yes | Native | Needs a new board or a spare disk emulator | SCSI timing on real Macs is untested | Simulated |
| BlueSCSI v2 with Pico 2 | SCSI | RP2350 | 520K | Up to 188K, or 145K with networking | Yes | Native | Shares the processor with disk emulation | Slower disk access, and a kernel fault that stops the disk | Not started |
| BlueSCSI Ultra Wide | SCSI | RP2350 | 520K | Up to 78K | Yes | Native, small | Free memory | Slower disk access, and features added later could use the memory | Not started |
| BlueSCSI Ultra | SCSI | RP2350 | 520K | Up to 22K | A few | Native, very small | Free memory | Too little memory unless other features are turned off | Not started |
| ZuluSCSI with Pico 2 | SCSI | RP2350 | 520K | Up to 253K, or 182K with networking | Yes | Native | Shares the processor with disk emulation | Slower disk access, and a kernel fault that stops the disk | Not started |
| ZuluSCSI Blaster | SCSI | RP2350 | 520K | Up to 26K | A few | Native, very small | Free memory | Too little memory unless other features are turned off | Not started |
| ZuluSCSI Wide | SCSI | RP2350 | 520K | Not measured | Not known | Native | Shares the processor with disk emulation | The free memory could be as low as the Blaster's | Not started |
| BlueSCSI v2 with Pico, ZuluSCSI RP2040 | SCSI | RP2040 | 264K | About 25 to 30K, estimated | A few | Native, very small | Free memory | Too little memory for a TLS connection beside disk emulation | Not started |
| ZuluSCSI v1 | SCSI | GD32F205 or GD32F450 | 128K or 256K | Not measured | A few | Native, very small | Free memory | Too little memory for a useful set of built-ins | Not started |
| SCSI2SD V6 | SCSI | STM32F205 | 128K | Not measured | A few | Native, very small | Free memory | The product is discontinued | Not started |
| PiSCSI | SCSI | Raspberry Pi | 256M or more | Most of it | Yes | Interpreted | Linux scheduling | Pauses in Linux could cause SCSI timeouts | Not started |
| Pico 2 with an RS-485 driver | LocalTalk | RP2350 | 520K | Most of it | Yes | Native | Connection speed. Needs a custom board. | LocalTalk's timing has to be met in new firmware | Not started |
| AirTalk | LocalTalk | ESP32 | Not confirmed | Not measured | Yes | Interpreted | Connection speed. The runtime needs an ESP32 port. | Wi-Fi may leave too little memory. The firmware's license isn't confirmed. | Not started |
| Linux computer or Raspberry Pi | LocalTalk through an adapter, or EtherTalk | Any | 256M or more | Most of it | Yes | Interpreted | Connection speed | Other machines on the network can read the data | Tested over LocalTalk with an emulated Plus |
| LC PDS card | PDS | RP2350 | 520K | Most of it | Yes | Native | Fits only some models | The bus timing is an estimate, and a fault could stop the Mac | Design only |
| NuBusFPGA | NuBus | Artix-7 FPGA | 256M | Not measured | Need new logic or a soft processor | Need a soft processor | FPGA development | The FPGA may lack room for a processor beside its other functions | Not started |

The free memory figures with "up to" come from building each project's source code of December 2026 and reading the space the linker left. [BlueSCSI](https://github.com/BlueSCSI/BlueSCSI-v2) was at commit `08d686d` and [ZuluSCSI](https://github.com/ZuluSCSI/ZuluSCSI-firmware) at `91019e3`. The firmware also allocates memory while it runs, so less is free in use. The offload runtime needs part of what remains. The RP2040 figure is based on [a memory report for BlueSCSI](https://github.com/BlueSCSI/BlueSCSI-v2/pull/451).

## Connections

| Connection | Macs | Copy speed (KB/s) | Encrypted | Binding |
|---|---|---|---|---|
| SCSI | Plus and later | 150 to 270 on an emulated Plus, 1,350 to 1,500 on an emulated LC II | No, but the bus is local | [SCSI binding](scsi-binding.md) |
| LocalTalk | All with a LocalTalk port | At most about 28 | No | A draft over ATP, not yet in this repository |
| EtherTalk | Those with Ethernet, or LocalTalk Macs behind a router | Not measured | No | The LocalTalk draft should apply. It is untested. |
| LC PDS | LC and LC II | 2,000 to 4,000, estimated | No, but the slot is internal | None |
| NuBus | Those with NuBus slots | Not estimated | No, but the slot is internal | None |

A network device receives the Mac's data in the clear, including passwords and keys. It suits only a network whose users are trusted.

## Software

| Program | Runs on | Connects through | Role | License |
|---|---|---|---|---|
| Snow with [the offload patch](../emulator) | macOS, Windows, Linux | Emulated SCSI | Simulates an RP2350 at 150 MHz | MIT |
| Test device for AppleTalk | Linux | LocalTalk over UDP, EtherTalk | Runs the same runtime as native code | Not released |
| [TashRouter](https://github.com/lampmerchant/tashrouter) | Any computer with Python 3 | TashTalk, LocalTalk over UDP, EtherTalk | Would route a LocalTalk Mac to a device on another network | GPL-3.0 |
| [TailTalk](https://github.com/FeralFirmware/TailTalk) | macOS, Windows, Linux | TashTalk, EtherTalk | An AppleTalk library that a device program could use | GPL-3.0 |

## Use cases

The ratings are judgments, and the notes give the measurements. "Slow" means the work completes but the connection sets the pace.

| Use | Needs | SCSI | LocalTalk | EtherTalk | Notes |
|---|---|---|---|---|---|
| TLS handshake | Built-ins | Good | Good | Likely good | The cryptography of a post-quantum handshake took 0.48 s over SCSI and 0.69 s over LocalTalk. A Plus alone takes 154 s. |
| TLS data | Built-ins | Good | Slow | Likely good | The data goes to the device and back |
| SSH key exchange | Built-ins | Good | Likely good | Likely good | Demonstrated only [over SCSI](../macshell-demo/README.md) |
| Hashing a file | Built-ins | Good | Slow | Likely good | 64K took 0.45 s over SCSI, 2.1 s over LocalTalk and 6.95 s on a Plus alone |
| Decoding a still image | A kernel | Likely good | Slow | Likely good | Not built |
| MIDI synthesis | A kernel | Likely good | Marginal | Likely good | Not built. The output is 11 to 22 KB/s. |
| H.263 video, 176 × 144 | A kernel | Good on an LC II, too slow on a Plus | No | Not measured | Needs 608 KB/s at 24 fps |

All times are from emulated Macs. The SCSI times use the simulated RP2350 at 150 MHz. The LocalTalk times use a device running at the full speed of a modern computer, and the emulator passed data faster than a real LocalTalk cable can, so real times would be longer.
