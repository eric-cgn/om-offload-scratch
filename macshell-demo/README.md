# Offloading MacShell's key exchange

[MacShell](https://github.com/jrobertfisher/MacShell) is an SSH client for classic Macs by Rob Fisher, under a BSD 2-Clause license. This demo sends the P-256 work of its key exchange to an Offload device. It shows what an existing program has to change.

[![Two finished logins side by side. The one with offloading took 10.2 seconds. The 68030 alone took 55.3 seconds.](macshell-login.png)](macshell-login.mp4)

The [video](macshell-login.mp4) shows both logins in real time. The list under each window was added afterward from times that the Mac recorded.

![Where the time goes in one login. The 68030 alone takes 55.3 seconds, of which 29.9 are P-256 work. With offloading the login takes 10.2 seconds, of which 0.2 are P-256 work.](login-time.svg)

| One login each, on an emulated 16 MHz LC II | With RP2350 offload | 68030 alone |
|---|---|---|
| Start of the login to the shell prompt | 10.2 s | 55.3 s |
| SSH handshake, as MacShell reports it | 2.3 s | 46.1 s |

- The device could take over another 0.5 seconds of hashing and encryption.
- Drawing the screen takes most of the time that remains.
- MacShell also redraws while the 68030 computes. That adds about 14 seconds to the login without offloading, so part of the gain is indirect.

**These results are simulated.** The Mac is a Macintosh LC II, emulated by [Snow](https://github.com/twvd/snow) at its stock speed. Its 68030 runs at 15.67 MHz, and Snow also models the wait states of its 16-bit memory. The clock was not changed for this demo. The RP2350's times are estimates for a 150 MHz part. Nothing has run on hardware.

## The change

[macshell-offload.patch](macshell-offload.patch) applies to MacShell 1.0.2. It adds about 220 lines.

| File | Change |
|---|---|
| `offload.c`, `offload.h` | Three functions that call the Offload Manager: make a key pair, compute the shared secret and check a signature |
| `opentransport-libssh2/src/mbedtls.c` | libssh2's mbedTLS layer calls those functions for P-256 |
| `CMakeLists.txt` | An option that turns the change on |

The Mac still runs the SSH protocol, the hashing and the ChaCha20-Poly1305 encryption. If the Mac has no Offload device, the code falls back to mbedTLS. That path has not been tested.

The work uses three [built-in functions](../docs/built-ins.md#registry). The Mac waited 60 ms for `kex.p256.keygen`, 56 ms for `kex.p256.finish` and 109 ms for `sig.ecdsa.p256.verify`.

## Limits of these results

- Each time comes from one login. The network time varies between logins, and the totals could be off by about half a second.
- Both sides time the second connection after a restart. The first one also loads Open Transport, which took about 12 seconds in one test.
- Both programs include timing code that the patch leaves out. It stores its results in memory and prints them after the login.
- The shared secret returns to the Mac, because libssh2 derives the session keys there. It crosses the SCSI bus unencrypted.

`make-chart.py` draws the chart and holds the measured times.

## Building it

Build the Mac programs in this repository first, as [Building and testing](../docs/building.md#the-mac-programs) describes. MacShell needs Retro68 with Apple's Universal Interfaces, which this repository doesn't include. Then, in a copy of MacShell 1.0.2 with its submodules:

```sh
git apply /path/to/om-offload/macshell-demo/macshell-offload.patch
mkdir build && cd build
cmake .. -DOM_DIR=/path/to/om-offload \
  -DCMAKE_TOOLCHAIN_FILE=/path/to/Retro68-build/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake
cmake --build .
```
