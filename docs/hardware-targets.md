# Hardware targets

The interface and [the device protocol](protocol.md) are the same over every transport. Each transport needs a binding, and only SCSI has one in this repository. None of this hardware is built. [The hardware matrix](hardware-matrix.md) compares existing products and programs. SCSI is the first target, because every Mac from the Plus to the end of the 68000 line has it.

| Target | Transport | Approximate speed (KB/s) | Macs |
|--------|-----------|-------------------|------|
| SCSI device | SCSI commands | 150 to 270 on an emulated Plus | Plus and later |
| LC PDS card | Registers on the processor bus | 2,000 to 4,000, estimated | LC, LC II |
| FPU socket | Coprocessor instructions | Slower than the PDS card | 68020 and 68030 Macs with a 68882 socket |
| NuBus or 68040 slot card | Shared memory | Not estimated | Macs with those slots |
| LocalTalk device | ATP | 20 to 28 | All |

## SCSI

A device is a SCSI processor device that follows [the SCSI binding](scsi-binding.md). It can be a device of its own, or a function of a disk emulator such as a BlueSCSI, a ZuluSCSI or a PiSCSI. The protocol uses only standard SCSI commands, so it doesn't conflict with the vendor-specific commands those products define.

On an RP2350, the free memory depends on the features in the disk emulator's firmware. Builds from December 2026 leave between 22K and 253K, and [the hardware matrix](hardware-matrix.md#devices) lists each one. [A memory report for the project](https://github.com/BlueSCSI/BlueSCSI-v2/pull/451) suggests that an RP2040 has about 25 to 30K free, which is too little for most of the [use cases](use-cases.md#device-memory).

Adding this to an existing disk emulator raises questions that its maintainers would have to answer, such as the effect on disk timing and the maintenance cost. A separate device avoids them.

## LC PDS card

The LC and LC II have a 16-bit processor direct slot on a 96-pin DIN 41612 connector. The bus is asynchronous: the processor waits for the card's /DSACK1. A Raspberry Pi Pico 2 can therefore answer bus cycles through its PIO without dual-port memory or an FPGA. All of the parts can be soldered by hand.

| Part | Package | Function |
|------|---------|----------|
| Raspberry Pi Pico 2 | Module on two 20-pin headers | Runs Om and answers bus cycles |
| Two ATF22V10C, or one ATF1504 | DIP-24, or PLCC-44 in a socket | Address decoding, /DSACK1 and the slot interrupt |
| Two 74LVC245 | SOIC-20 | 5 V to 3.3 V for 16 data lines |
| DIN 41612 96-pin male | Through-hole | Slot connector |
| Schottky diode | Through-hole | Feeds the slot's 5 V to the Pico beside USB power |

- The Pico has 26 pins available and uses 23 or 24. That is too few for a memory window, so the card has a data port, a status register and a doorbell.
- A bus cycle would take an estimated 300 to 500 ns.
- The parts cost an estimated $15 to $20.
- The Slot Manager reads a declaration ROM at startup, which the Pico would serve from its flash.
- If the Pico stops answering, the Mac waits forever. The logic has to end a stalled cycle with /BERR.

The slot's address range, and whether the card works in an LC III or a Color Classic, still need checking.

## FPU socket

A plug that replaces a socketed 68882 would emulate it and also act as an Om device. Candidates are the Mac II, IIcx, IIci, IIvx, IIvi, Color Classic and LC III, and an LC II with the socket fitted. The IIx and IIfx have a different socket. The SE/30's 68882 is soldered, and the original LC has no socket.

- The Mac's logic selects this socket for coprocessor ID 1 only, so Om would share that ID. It would use a cpGEN instruction with command word 4F4Dh, which the 68881, 68882 and 68040 leave unassigned.
- The plug can't become the bus master, so the processor moves every word.
- It has to produce FSAVE frames exactly, because the system saves FPU state when it switches tasks.
- An RP2354B with three 74LVTH16245 buffers would use about 46 of its 48 pins. The estimated parts cost is $8 to $9 in quantities of 100.
- How fast an RP2350 can emulate a 68882 is unknown, and a slow emulation would make floating-point programs worse.

## NuBus and 68040 slots

A card here could have a real memory window. Requests would go in ring buffers, and a card that masters the bus could do its own copies. NuBus has about 50 multiplexed signals, and the 68040 slot has more, so a card would probably need an FPGA beside the microcontroller.

## LocalTalk

LocalTalk carries about 230 kilobits a second, so a device there can't speed up bulk data. Data from the network would cross the wire three times. It shows that the interface works over a very different transport, and it can be a service on a modern computer with no new hardware.

- The Mac finds the device by NBP and exchanges the same requests and replies with it over ATP.
- The computer runs kernels in the same ARMv6-M interpreter that the emulated SCSI device uses.
- A test version works with an emulated Plus. It is not in this repository.

## Network security

Anyone on the same network could read or change what a LocalTalk or Ethernet device is sent. The Offload Manager would never add such a device automatically. The user would add it by hand, after a warning.
