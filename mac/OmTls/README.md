# OmTls

OmTls times the cryptography of two complete TLS handshakes through Om, as the Mac sees it. It is a Retro68 program that uses only the library in `mac/OmLib/OffloadManager.h`. It follows the sequence of steps in `runtime/tests/tls_device.rs`, so each handshake has four waits, and the program waits only where a handshake needs bytes back from the device.

One handshake is TLS 1.3 with X25519 and ML-KEM-768, ChaCha20-Poly1305 and an ECDSA P-256 certificate. The other is TLS 1.0 with RSA key exchange, RC4, MD5 and SHA-1 and an RSA-1024 certificate signed with SHA-1.

## What it times

- Setup is timed on its own. That is opening and closing a context, creating and destroying a stream, and opening a context to look up the 14 built-ins of the TLS 1.3 handshake. Each loop runs for at least two seconds.
- Each handshake runs once to warm up and then repeats until at least two seconds have passed by TickCount. The run includes the memory allocations and frees, the Mac's own work and every wait.
- It records the ticks of each part between waits and of the whole handshake. It also records the device's compute time and the bus time from the manager's statistics, and the number of SCSI commands. These are totals for the repeats, divided by the number of repeats.
- Device compute and bus time can overlap, because the bus time of a command runs from selection to status. The "other" figure is the whole time minus the device and bus times, and it stops at zero.
- The results go to `OmTls.csv` on the disk the program runs from. The window shows a summary.

## The server is played with fixed data

There is no network and no server. `TlsData.c` holds the bytes of the server's side, and `gen-data.py` makes it with OpenSSL.

- Each certificate is self-signed, so it is its own anchor. The device really verifies its signature over the hash of the certificate body, on both handshakes.
- The CertificateVerify signature of TLS 1.3 covers a fixed digest that the program wrote to device memory beforehand. The real handshake signs a hash of the transcript, which depends on the random values of each run, so no fixed signature could match it. The device still computes the transcript hash and the hash of the signed context, and then it verifies the real signature over the fixed digest. The cost is the same.
- The server's key share has a valid X25519 public key and a made-up ML-KEM ciphertext. ML-KEM turns a ciphertext that doesn't match into a different secret instead of failing, so the cost is the same.
- The real handshake opens the server's encrypted flight and response. Those records can't be opened, because the client's keys are random. The program writes the plain flight, copies it aside with one device copy, and seals the record in place with the server's key. Sealing costs the same as opening a record of the same size. The program then reads the sealed bytes back, as the real handshake reads the opened ones. The later steps use the plain copy.
- In TLS 1.0 the server's Finished message is fixed bytes, so the check of it can't match. The device does the same work and the program reads the results back.
- The device checks nothing about the contents the program reads back, because the contents depend on random keys. A wrong status from any step stops the run with an error.
- The program frees everything it allocates at the end of each repeat, which the test does not do, so the device doesn't run out of memory.

## Building

`build.sh` builds `build/OmTls.bin` in the pinned Retro68 container. Put the file on a disk with the Offload Manager, for example with `mac/make-hd.sh`.
