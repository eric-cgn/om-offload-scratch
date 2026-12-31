# Measurements

**These are simulated results.** The Mac is an emulated Macintosh Plus unless a section says otherwise, and the device is a timing model of an RP2350. No real hardware has run any of this.

With *polled* transfers, the Mac checks the SCSI bus before each byte. With *blind* transfers, it checks once for each 512 bytes.

## Handshake cryptography

![Time for the cryptography of two TLS handshakes](images/handshakes.svg)

| Configuration | TLS 1.3 | TLS 1.0 |
|---|---|---|
| 68000, C code | 153.6 s | 15.7 s |
| RP2350 at 33 MHz via SCSI, blind transfers | 1.50 s | 0.22 s |
| RP2350 at 150 MHz via SCSI, polled transfers | 0.48 s | 0.15 s |
| RP2350 at 150 MHz via SCSI, blind transfers | 0.45 s | 0.14 s |

- TLS 1.3 uses X25519MLKEM768, ChaCha20-Poly1305 and ECDSA P-256. TLS 1.0 uses RSA-1024, RC4 and MD5.
- The network is not included. Fixed data takes the server's part.
- The 68000 figures are sums. Each operation was timed alone and multiplied by its count in a handshake.
- At 150 MHz with blind transfers, the device computes for 271 ms of the 450 ms in the TLS 1.3 handshake.
- Two ECDSA checks take 116 of the 68000's 154 seconds. ML-KEM-768 takes 6.

## Hashing

![Time to compute SHA-256 by input size](images/hashing.svg)

| Bytes | 68000, C code | RP2350 via SCSI, polled | RP2350 via SCSI, blind |
|---|---|---|---|
| 64 | 15.2 ms | 6.6 ms | 5.9 ms |
| 1K | 117 ms | 13.2 ms | 10.6 ms |
| 4K | 443 ms | 32.4 ms | 21.3 ms |
| 16K | 1.74 s | 109 ms | 69.4 ms |
| 64K | 6.95 s | 443 ms | 275 ms |

The device runs at 150 MHz. For 64K with blind transfers, it computes for 25 ms, and the bus is in use for 252 ms. The bus is the limit.

With the device modeled at 33 MHz and blind transfers, 16K takes 73.3 ms and 64K takes 367 ms. The device then computes for 116 ms of the 64K hash.

## Copies

| 64K copy | Polled | Blind |
|---|---|---|
| Mac to device | 161K a second | 269K a second |
| Device to Mac | 151K a second | 269K a second |

On an emulated LC II with blind transfers, a 64K copy ran at 1,501K a second to the device and 1,356K a second from it.

## Video

These are for one 176 × 144 picture of H.263 in 256 colors, 25,344 bytes, on an emulated LC II with the device at 150 MHz.

| Step | Time |
|---|---|
| Decode and convert to 256 colors, average of 768 pictures | 15.7 ms on the device |
| The same, longest | 28.6 ms on the device |
| Send the compressed data | about 3 ms |
| Copy to the screen as rows | about 24 ms |

The device accepts a RECEIVE of 36,864 bytes, so each picture is one transfer. The Mac reads one picture while the device decodes the next. In a 32-second clip at 24 pictures a second, all 768 reached the screen. The [H.263 demo](../h263-demo/README.md) has the comparison with the 68030 alone.

## A complete connection

`mac/HttpsDemo` fetched a page from google.com in 13.0 seconds with a 150 MHz device and blind transfers. Opening MacTCP for the first time took 8.75 seconds of that. The program spent 0.70 seconds in calls to the Offload Manager, and the device computed for 0.24 seconds. The network connection was real, so these times vary.

## Method

- **Mac:** a Macintosh Plus with a 7.8 MHz 68000, 1 MB and System 6.0.5, in the Snow emulator. Times come from the 60 Hz tick count, and short cases repeat for about two seconds.
- **Device:** each built-in's cost comes from counting instructions of the ARM build in an emulated Cortex-M33 and applying a timing table. `tools/calibrate` does this. A kernel's cost comes from running it. The device model executes its ARMv6-M instructions and applies the same kind of table.
- **68000 code:** BearSSL, mlkem-native and a SHA-256 in C with assembly rotates, compiled for speed. BearSSL's 16-bit multiplies are patched to use the 68000's own instruction.
- **Settings:** the polled device takes 4128 bytes in one SEND. The blind device takes 16384 and has a blind size of 512.

## Limits of these results

- The device model leaves out flash wait states and bus contention, so a real device would be slower by an unknown amount.
- The cost of a copy on the device is an estimate from a similar function.
- The emulator doesn't model bus pauses. Blind transfers might not be reliable on a real Plus.
- The emulator's SCSI timing has not been compared with a real Plus.
- Hand-written 68000 assembly would be faster than the C code. How much faster is not known.
- The cryptography benchmarks ran on one type of Mac. A Mac with a 68020 or later has a faster processor and SCSI bus, and the comparison would differ.
- The Plus benchmarks ran before the manager learned to skip a request after some copies, so its short copies may now be slightly faster than shown.

## Data

The raw results are in `mac/OmTls/results/`, `mac/OmBench/results/`, `mac/TlsBench/results/` and `mac/HttpsDemo/results/`. `docs/images/make-charts.py` draws the charts from them.
