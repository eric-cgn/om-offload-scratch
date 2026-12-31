# Open questions

## Design

- **Should memory allocation be a protocol call?** The protocol requires no built-ins, but the Offload Manager allocates and frees memory by launching `mem.alloc` and `mem.free`.
- **Are profiles the right compatibility unit?** [Built-in functions](built-ins.md#profiles) proposes named sets of built-ins that a device can claim and a program can require.
- **Should the interface exist at this level?** A higher one, such as "open a TLS connection", would be easier to use and would serve fewer purposes.
- **Who maintains the list of built-ins?** Names and versions need one registry and a way to review additions.
- **Which numbers should the status codes use?** The current ones are placeholders, and two of them collide. The registry uses -20 and -21 for `omErrBadTag` and `omErrNoRandom`, and the Mac library uses the same values for `omErrNoReply` and `omErrTransport`.
- **How should a device schedule kernels?** The choice is a small preemptive scheduler or an RTOS on one core.
- **Should a slow device tell the host when it finishes?** Today the host asks. That is cheap on SCSI and expensive on LocalTalk. A device could hold a RECEIVE where the SCSI Manager supports disconnecting.

## Untested assumptions

- Blind SCSI transfers have not been tried on a real Plus. The emulator can't show whether they lose data.
- The simulated device's speed has not been compared with a real RP2350.
- The SRAM that an existing RP2350 SCSI product has free is known only from [builds of its firmware](hardware-matrix.md#devices), not from a running board.
- The effect of kernels on disk timing, when one microcontroller does both, is unknown.
- Nobody has tried PSRAM for device memory or kernels.
- The Offload Manager uses about 48K of the system heap. Whether that is acceptable on a 1 MB Mac depends on the programs beside it.

## Possible work

None of this is started or promised.

- **A JPEG decoder and a dithering kernel,** with a small viewer.
- **A TLS client library,** taken from HttpsDemo, that other programs can link.
- **An HTTPS proxy on the same Mac,** for browsers that support only HTTP. It needs MultiFinder or System 7 and probably more than 1 MB. Whether MacTCP lets two programs on one Mac connect to each other has to be tested first.
- **An Om backend for [picotls](https://github.com/h2o/picotls).** It expects each function to return its result, so most steps would become round trips, and it keeps keys in the Mac's memory.
- **A faster P-256 check.** [P256-Cortex-M4](https://github.com/Emill/P256-Cortex-M4) publishes 976k cycles on a Cortex-M4. Signature checks are most of the device's time in a handshake.
