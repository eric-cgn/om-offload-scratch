# Design

## Problem

A 68000 is too slow for some work that current software expects. The cryptography of one TLS 1.3 handshake takes an emulated Macintosh Plus 154 seconds in C, and servers close the connection long before that. Many of these Macs already have a device on the SCSI bus, such as a disk emulator, whose microcontroller is far faster than the Mac's own processor.

Om proposes one interface through which programs can use such a processor.

## Goals

- One host interface for every program and every device, on System 6 and System 7.
- A small device runtime that rarely changes. Functions are added as optional built-ins or as kernels that a program loads.
- Protocols and trust decisions stay in the Mac program. The device computes.
- Work from one program can't read or damage another's work on the device.
- The interface doesn't depend on the bus.

## Non-goals

- Emulating a GPU. There is no thread grid and no SIMT execution.
- An intermediate language. Kernels are native code, compiled ahead of time.
- Moving whole protocols, such as TLS, into firmware.
- A software fallback. A program decides what it does on a Mac that has no device.

## Concepts

| Concept | Definition | In CUDA |
|---------|------------|---------|
| Device | A coprocessor the Offload Manager found | Device |
| Context | A program's memory, streams, events, modules and functions on one device | Context |
| Stream | An ordered queue of steps | Stream |
| Copy | A step that moves bytes between the Mac and device memory | Memory copy |
| Launch | A step that runs one kernel once | Kernel launch, without the grid |
| Kernel | A compiled function, from a module or in the firmware | Kernel |
| Module | A file of kernels | Module |
| Built-in | An optional, versioned kernel in the firmware | None. OpenCL has built-in kernels. |
| Event | A marked point in a stream | Event |

## Trade-offs

**Copies and launches are separate steps.** Data that a launch works on is copied to device memory first. That costs an extra step for small inputs. In return, a launch has one form, a kernel never waits for the bus, and a copy can be any length.

**A kernel doesn't communicate while it runs.** Work that continues over many launches keeps its state in device memory. This rules out a kernel that streams its output, and it removes a class of deadlocks between the host and the device.

**Everything queues.** The Mac waits only when it asks to, so a sequence of dependent steps needs one round trip. The cost is that an error is reported at the next wait and not at the call that caused it.

**Loaded kernels are native code.** An interpreter or a portable bytecode would run on any device, at a cost in speed and firmware size. Native kernels need a build for each architecture. ARMv6-M Thumb covers every Cortex-M, which reduces that cost for the devices considered here.

**A built-in is a kernel in the firmware.** A program finds it by name and launches it like any other kernel, with nothing to load first. A program that uses only built-ins therefore runs on any device that has them, whatever its processor. The device has to convert a built-in's arguments to its own byte order.

**Built-ins are optional and versioned one by one.** A device offers what its firmware has room for, and a program asks for each function by name. There is no overall feature level. A program has to handle a missing function.

**Numbers cross the bus in the Mac's byte order.** A program passes a plain struct. A loaded kernel swaps what it reads, and the device swaps a built-in's arguments. The slower processor does no conversion.

## Software on the Mac

The Offload Manager is a control panel that also loads at startup. It finds the devices, routes the calls and closes the contexts of programs that quit. The control panel lists each device, its memory and its built-ins. A desk accessory, Offload Monitor, shows activity while programs run.

In the calls and the documents the name is Om. In the Finder it is spelled out as Offload Manager.

## Alternatives

| Alternative | Why it isn't proposed here |
|-------------|----------------------------|
| A proxy on another computer | It works today and needs nothing on the Mac. It moves trust to another machine, and it only helps programs that can use a proxy. |
| A complete TLS engine in firmware | It is simpler for the program and has fewer round trips. It serves one purpose, and it puts certificates and policy in the firmware. |
| A fixed command for each function | It needs no loader and no kernels. Every new use needs a firmware release. |
| A faster processor in the Mac | It helps every program. It is specific to a model, and these cards are scarce. |

These are the authors' assessments, and they are open to challenge.
