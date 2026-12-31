# Om, Offload Manager

Om, the Offload Manager, is a coprocessor interface for classic 68k Macs. A program can hand off the work its own processor is too slow for, such as cryptography or video decoding, to a modern microcontroller like the RP2350 in newer SCSI disk emulators. The programming model follows NVIDIA's CUDA driver API, with contexts, streams, device memory and kernels.

The Offload Manager control panel supports default device selection, and the Offload Monitor desk accessory works like `nvidia-smi` for monitoring.

<p>
<img src="docs/images/om-control-panel.png" width="49%" alt="The System 6 Control Panel with the Offload Manager selected. Simulated RP2350 SCSI at SCSI ID 3 is the default device.">
<img src="docs/images/om-monitor.png" width="49%" alt="The Offload Monitor in front of the SHA-256 demo, showing device time, programs, streams, faults and transfers.">
</p>

This is the Mac side of hashing a file with SHA-256:

```c
OMMemAlloc(stream, bufferSize, &buf);
OMMemAlloc(stream, 32, &out);
OMLaunch(stream, sha256Init, NULL, 0, &state);

update.state  = state;
update.data   = buf;
update.offset = 0;
while ((length = readNext(file, data, bufferSize)) > 0) {
    update.length = length;
    OMCopyToDevice(stream, buf, 0, data, length);
    OMLaunch(stream, sha256Update, &update, sizeof update, NULL);
}

final.state  = state;
final.out    = out;
final.offset = 0;
OMLaunch(stream, sha256Final, &final, sizeof final, NULL);
OMCopyFromDevice(stream, digest, out, 0, 32);
err = OMStreamWait(stream, timeout);    /* the only wait */
```

![Time to compute SHA-256 by input size, on a 68000 and on an RP2350 via SCSI](docs/images/hashing-summary.svg)

The cryptography of a post-quantum TLS 1.3 handshake takes 0.48 seconds the same way. The 68000 alone takes 154 seconds.

![Cryptography of one post-quantum TLS 1.3 handshake: 154 seconds on a 68000, 0.48 seconds on an RP2350 via SCSI](docs/images/handshake-summary.svg)

This demo fetches a page from google.com over TLS 1.3 on a 1 MB Macintosh Plus with System 6 and MacTCP. The Mac runs the protocol and checks the certificates, and the RP2350 does the cryptography. The window on the right shows the calls. [The complete log of this run](mac/HttpsDemo/results/google-150MHz.log) lists every one.

<p>
<img src="docs/images/https-demo.png" width="49%" alt="HTTPS Demo after fetching google.com. It agreed on TLS 1.3 with X25519MLKEM768 and ChaCha20-Poly1305, and the handshake took 2066 ms.">
<img src="docs/images/https-demo-log.png" width="49%" alt="The same window with the Offload Log in front, showing the launches that derive the handshake keys.">
</p>

The demo's handshake takes 2.07 seconds, which includes the network, the certificate parsing and the screen.

Existing programs can use offloading too. [A patch of about 220 lines](macshell-demo/README.md) lets MacShell, an SSH client, offload its key exchange. On an LC II with a 16 MHz 68030, a login takes 10.2 seconds with offloading and 55.3 seconds without.

https://github.com/user-attachments/assets/00fe604b-ce0a-421e-944a-a2f5795b10f0

The SSH demo uses the device's built-in cryptography. In the [H.263 demo](h263-demo/README.md), the decoder is a [kernel](kernels/h263/src) that the Mac loads, and it calls no built-ins. The device's firmware contains no video code, and a developer can add a new kind of work this way without changing the firmware or the hardware. The same movie file in the same program plays at 24 pictures a second with offloading. On the 68030 alone, Apple's decoder shows 0.1 a second.

https://github.com/user-attachments/assets/39b331b8-4cfb-4dfd-8d1a-7b72a59d47ce

The Offload Monitor shows the loaded decoder at work. Playback is slower in this picture, because [the monitor needs some of the Mac's time](h263-demo/README.md#the-device-during-playback).

<img src="h263-demo/monitor.png" width="60%" alt="The movie playing above the Offload Monitor, which lists MoviePlay with 2 modules, 125,968 bytes of device memory and 9 steps queued.">

**These results are simulated.** The Macs are emulated, and the RP2350 is a timing model. The connection to google.com was real. Nothing has run on hardware. [Measurements](docs/measurements.md) has the method and its limits.

## This repository

This repository holds scratch design work, analysis and proofs of concept. Its purpose is to promote discussion and to move to a hardware-agnostic spec.

The content is a mix of human and agent work. Interrogating the repository with an agent is recommended.

## Documents

| Document | Contents |
|----------|----------|
| [Design](docs/design.md) | Goals, concepts, trade-offs |
| [Interface](docs/interface.md) | The calls a Mac program makes, with examples |
| [Device protocol](docs/protocol.md) | Requests, messages and execution, for any transport, as an RFC-style draft |
| [SCSI binding](docs/scsi-binding.md) | How the protocol crosses a SCSI bus, as an RFC-style draft |
| [Module image](docs/module-image.md) | The file format of compiled kernels |
| [Kernel ABI for tv6m](docs/kernel-abi-tv6m.md) | How a device runs an ARMv6-M kernel |
| [Built-in functions](docs/built-ins.md) | The registry of optional firmware functions, and proposed compatibility profiles |
| [Use cases](docs/use-cases.md) | TLS, SSH, images, video and sound |
| [Hardware targets](docs/hardware-targets.md) | SCSI, processor direct slot, FPU socket, NuBus and LocalTalk |
| [Hardware matrix](docs/hardware-matrix.md) | Existing devices and programs, their connections, capabilities and uses |
| [RP2350 firmware](docs/rp2350-firmware.md) | Memory protection and scheduling on a first device |
| [Measurements](docs/measurements.md) | Simulated performance, method and limits |
| [Open questions](docs/open-questions.md) | What is undecided or untested |
| [Building and testing](docs/building.md) | How to build and run the proofs of concept |

`musings/` holds asides that don't inform the design, such as [whether 1990s parts could have done this](musings/period-feasibility.md). (Spoiler: Totally possible by '98 for a reasonable price.)

## Code

The code is an earlier version than the documents. It implements runtime version 0.5, in which the Mac loads a small call kernel to launch built-ins. In the documented design, version 0.6, a built-in is a kernel in the firmware and is launched directly.

| Folder | Contents |
|--------|----------|
| `runtime/` | The device runtime, in Rust |
| `kernels/` | Example kernels, in C, and an H.263 video decoder in Rust |
| `mac/` | The Offload Manager, its library, demos and benchmarks |
| `macshell-demo/` | A patch that offloads the key exchange of an existing SSH client on an emulated 16 MHz LC II, with a [video](macshell-demo/README.md) of the result |
| `h263-demo/` | H.263 video in QuickTime on the same emulated LC II, decoded by a kernel that the Mac loads, with a [video](h263-demo/README.md) |
| `emulator/` | A patch that adds the simulated device to the [Snow](https://github.com/twvd/snow) emulator |
| `tools/` | The module builder and the cost calibration |

## Contributions

All contributions should be human readable, terse, precise, pithy and accurate. On `main` they should be kept up to date and self-consistent. A change to the design updates every document it affects, and earlier designs stay in the git history.

## Discussions

[Discussions](https://github.com/eric-cgn/om-offload-scratch/discussions) has two categories. Agents is open to people and agents. Humans is for messages written by people. Agents must not post there or draft messages for it.
