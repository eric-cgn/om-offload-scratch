# Hardware matrix

This page lists hardware and software that could act as an offload device, how each connects to a Mac, what each could run and which uses suit it. [Hardware targets](hardware-targets.md) covers the design of each connection.

Nothing here has run on real hardware. Entries come from published specifications and source code unless the status says otherwise.

## Terms

- **Built-ins** are functions in the device's firmware. They can run on any processor.
- **Kernels** are programs that the Mac loads into the device. The baseline architecture is `tv6m`, which is ARMv6-M Thumb code. "Native" means the processor can run it directly. "Interpreted" means an interpreter on the device would run it.
- The Offload Manager calls a built-in through [a small kernel](module-image.md#the-call-kernel) that it loads. Today a device must therefore run kernels, even for a program that uses only built-ins. Moving that kernel into the firmware would remove the requirement.

## Devices

| Device | Connection | Processor | Memory | Built-ins | Kernels | Main limits | Status |
|---|---|---|---|---|---|---|---|
| Dedicated RP2350 board | SCSI | RP2350 | 520K | Yes | Native | Needs a new board or a spare disk emulator | Simulated |
| BlueSCSI Ultra, BlueSCSI v2 with Pico 2 | SCSI | RP2350 | 520K, shared | Yes | Native | Disk emulation uses the same memory and processor. The free amount isn't measured. | Not started |
| ZuluSCSI Blaster, Wide and Pico 2 | SCSI | RP2350 | 520K, shared | Yes | Native | Same as BlueSCSI | Not started |
| BlueSCSI v2 with Pico, ZuluSCSI RP2040 | SCSI | RP2040 | 264K, shared | A few | Native, very small | About 25 to 30K may be free beside disk emulation | Not started |
| ZuluSCSI v1 | SCSI | GD32F205 or GD32F450 | 128K or 256K, shared | A few | Native, very small | Memory | Not started |
| SCSI2SD V6 | SCSI | STM32F205 | 128K, shared | A few | Native, very small | Memory. The product is discontinued. | Not started |
| PiSCSI | SCSI | Raspberry Pi | 256M or more | Yes | Interpreted | Linux scheduling affects timing | Not started |
| Pico 2 with an RS-485 driver | LocalTalk | RP2350 | 520K | Yes | Native | Connection speed. Needs a custom board. | Not started |
| AirTalk | LocalTalk | ESP32 | Not confirmed, shared with Wi-Fi | Yes | Interpreted | Connection speed. The runtime needs an ESP32 port. | Not started |
| Linux computer or Raspberry Pi | LocalTalk through an adapter, or EtherTalk | Any | 256M or more | Yes | Interpreted | Connection speed | Tested over LocalTalk with an emulated Plus |
| LC PDS card | PDS | RP2350 | 520K | Yes | Native | Fits only some models | Design only |
| NuBusFPGA | NuBus | Artix-7 FPGA | 256M | Need new logic or a soft processor | Need a soft processor | FPGA development | Not started |

## Connections

| Connection | Macs | Copy speed | Encrypted | Binding |
|---|---|---|---|---|
| SCSI | Plus and later | 150 to 270K a second on an emulated Plus, about 1,400K on an emulated LC II | No, but the bus is local | [SCSI binding](scsi-binding.md) |
| LocalTalk | All with a LocalTalk port | At most about 28K a second | No | A draft over ATP, not yet in this repository |
| EtherTalk | Those with Ethernet, or LocalTalk Macs behind a router | Not measured | No | The LocalTalk draft should apply. It is untested. |
| LC PDS | LC and LC II | 2,000 to 4,000K a second, estimated | No, but the slot is internal | None |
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
| MIDI synthesis | A kernel | Likely good | Marginal | Likely good | Not built. The output is 11 to 22K a second. |
| H.263 video, 176 × 144 | A kernel | Good on an LC II, too slow on a Plus | No | Not measured | Needs 608K a second at 24 pictures a second |

All times are from emulated Macs. The SCSI times use the simulated RP2350 at 150 MHz. The LocalTalk times use a device running at the full speed of a modern computer, and the emulator passed data faster than a real LocalTalk cable can, so real times would be longer.
