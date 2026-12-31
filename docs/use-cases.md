# Use cases

TLS, hashing, the SSH key exchange and H.263 video run today on the emulated system. The others are designs.

## TLS

The Mac program keeps the handshake, the root certificate, certificate parsing and every trust decision. The device does the arithmetic.

1. The device makes the key share and completes the key exchange. The secrets stay in opaque memory.
2. The program parses each certificate, and a built-in checks its signature.
3. Records are sealed and opened in device memory, and the program copies them in and out.
4. If a signature or a record is bad, the stream stops there and the next wait returns the error.

`mac/HttpsDemo` fetches a page from google.com over TLS 1.3 on an emulated 1 MB Plus with System 6 and MacTCP. The connection queues 140 steps and waits five times. `mac/HttpsDemo/results/` has logs of every call.

## SSH

The client keeps the protocol, the known hosts and the choice of key. It would use built-ins for the key exchange, the host key check and authentication. A small kernel would frame and seal one packet for each launch. Some of this needs [built-ins that don't exist yet](built-ins.md#ideas-for-more).

The [MacShell demo](../macshell-demo/README.md) offloads only the key exchange and the host key check of an existing client.

## Images

Decoding is standard, but the output is specific to the program: its scaling, its dithering and its bitmap layout. The decoder suits a built-in, and the rest suits a kernel.

1. The program copies the compressed file to the device.
2. Each step decodes a strip, scales it and dithers it.
3. The program copies back finished rows.

The full-size pixels never cross the bus. A large image doesn't have to fit in device memory.

## Video

The program copies one compressed picture at a time to the device. A kernel decodes it and converts it to the screen's colors, and `OMCopyFromDevice2D` copies the pixels to the screen. The device decodes the next picture during the copy. The decoder belongs to the program, so a new video format needs no change to the device.

The bus sets the limit. At 176 × 144 and 24 pictures a second, 8-bit pixels need 608K bytes a second. The [H.263 demo](../h263-demo/README.md) does this on an emulated LC II. SCSI on an emulated Mac Plus is too slow for it.

## Sound

**MIDI.** The program reads the file and passes its events to a synthesizer kernel. Each launch mixes one buffer of 8-bit samples. The program copies it back and plays it with double buffering. The voices are the program's choice, so this is a kernel and not a built-in. The output is about 11K a second at 11 kHz and 22K at 22 kHz.

**MP3.** A kernel would decode one frame for each launch. An estimate for a 44.1 kHz stereo stream is a fifth of one RP2350 core. That kernel would need a `tm33` build. The input at 128 kbps is 16K a second.

## Device memory

These are estimates, not measurements.

| Work | Kernel code | Working memory |
|------|-------------|----------------|
| TLS or SSH connection | 1 to 2K | 17K, mostly one record |
| JPEG to a 1-bit bitmap | 3 to 4K | 16K |
| JPEG to 8-bit color | 4K | 29K |
| PNG | 3 to 4K | 42 to 46K, including the 32K window that the format requires |
| GIF | 2K | 18 to 23K |
| Outline font glyphs | 3K | 12K |
