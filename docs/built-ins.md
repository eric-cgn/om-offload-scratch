# Built-in functions

**Status:** Draft for discussion. The functions are implemented. The profiles are a proposal, and no code uses them yet.

A built-in is an optional kernel in the device's firmware. A program can launch one directly, and other kernels can call it as a function.

[The device protocol](protocol.md) and this registry are separate specifications that change independently. The protocol defines how a host discovers built-ins and requires none. This registry defines what each one does, so that different devices are compatible.

## Rules

- A built-in has a name of 1 to 28 printable ASCII characters and a version.
- The behavior of a name and version never changes. A change of behavior or arguments is a new version. A device may offer several versions.
- Every argument is 32 bits: a number (`u32`, `i32`), or a handle to plain memory (`mem`) or opaque memory (`mem<tag>`). Only built-ins that declare a tag can open memory with that tag.
- Bulk data is a handle, an offset and a length. A range that runs past the end of a block fails with `omErrBadMem`.
- A secret has the tag `secret`. Kernels can't map it, copies can't reach it, and it is cleared when it is freed.
- A name outside this registry should start with a prefix that identifies its author, so that it can't conflict with a later entry.

An entry consists of a schema, a description and test vectors. The schemas are in the style of PyTorch's operator schemas. `runtime/tests/` checks the cryptographic functions against published vectors from Wycheproof and NIST.

## Profiles

A profile is a named, versioned set of built-ins. It lets a device claim support for a purpose, and lets a program state what it needs. A profile never changes once it is published. A larger set is a new version.

| Profile | Built-ins, all version 1 |
|---------|--------------------------|
| `core` 1 | `mem.alloc`, `mem.free`, `mem.copy` |
| `tls13-client` 1 | `core` 1, `random.bytes`, `hash.sha256.*`, `hmac.sha256`, `hkdf.sha256.*`, `kex.x25519mlkem768.*`, `sig.ecdsa.p256.verify`, `sig.rsa.sha256.verify`, `aead.chacha20poly1305.*` |
| `tls10-client` 1 | `core` 1, `random.bytes`, `hash.md5.*`, `hash.sha1.*`, `hmac.md5`, `prf.tls10`, `prf.tls10.out`, `kex.rsa.wrap`, `sig.rsa.sha1.verify`, `cipher.rc4.*` |

- Profiles need no support in the protocol. The library can compare a profile with the device's list of built-ins.
- The Offload Manager needs `core` 1, because `OMMemAlloc` and `OMMemFree` launch its functions. A device without it follows the protocol, but it can run only kernels that allocate their own memory.
- `tls13-client` 1 covers one cipher suite and one key exchange. Some servers need others.

Open points: whether these sets are the right size, whether `core` belongs in the protocol, and who approves new entries.

## Registry

### Memory, random numbers, hashing and TLS 1.3

| Schema, version 1 | What it does |
|---|---|
| `mem.alloc(u32 size) -> mem` | Allocates zeroed memory |
| `mem.free(mem<*> m)` | Frees any memory, and clears opaque memory first |
| `mem.copy(mem src, u32 src_offset, mem dst, u32 dst_offset, u32 length)` | Copies within the device |
| `random.bytes(mem out, u32 offset, u32 length)` | Writes random bytes |
| `hash.sha256.init() -> mem<hash.sha256.state>` | Starts a hash |
| `hash.sha256.update(mem<hash.sha256.state> state, mem data, u32 offset, u32 length)` | Adds data |
| `hash.sha256.final(mem<hash.sha256.state> state, mem out, u32 offset)` | Writes the 32-byte digest and frees the state |
| `hash.sha256.copy(mem<hash.sha256.state> state) -> mem<hash.sha256.state>` | Copies a hash that is still running |
| `hmac.sha256(mem<secret> key, mem data, u32 offset, u32 length, mem out, u32 out_offset)` | Authenticates a message |
| `hkdf.sha256.zero() -> mem<secret>` | Makes 32 zero bytes, which TLS 1.3 uses where it has no secret |
| `hkdf.sha256.extract(mem<secret> salt, mem<secret> key) -> mem<secret>` | HKDF extract |
| `hkdf.sha256.expand(mem<secret> key, mem info, u32 offset, u32 length, u32 size) -> mem<secret>` | HKDF expand. `info` is a finished HkdfLabel. |
| `kex.x25519mlkem768.keygen(mem share, u32 offset) -> mem<kex.state>` | Writes the client's 1216-byte key share |
| `kex.x25519mlkem768.finish(mem<kex.state> state, mem share, u32 offset) -> mem<secret>` | Takes the server's 1120-byte share, makes the shared secret and frees the state |
| `kex.p256.keygen(mem share, u32 offset) -> mem<kex.p256.state>` | Makes a P-256 key pair and writes the 65-byte public key as an uncompressed SEC1 point |
| `kex.p256.finish(mem<kex.p256.state> state, mem share, u32 offset, mem out, u32 out_offset)` | Takes the peer's 65-byte public key, writes the 32-byte shared secret to plain memory and frees the state. SSH programs use the secret on the Mac. |
| `sig.ecdsa.p256.verify(mem key, u32 key_offset, u32 key_length, mem sig, u32 sig_offset, u32 sig_length, mem hash, u32 hash_offset)` | Checks a DER signature of a SHA-256 hash. The key is a SEC1 point. |
| `sig.rsa.sha256.verify(...)` | Takes the same arguments. The key is a PKCS#1 `RSAPublicKey` of 2048 to 4096 bits, and the signature is PKCS#1 v1.5. |
| `aead.chacha20poly1305.seal(mem<secret> key, mem<secret> iv, u32 seq_high, u32 seq_low, mem aad, u32 aad_offset, u32 aad_length, mem data, u32 offset, u32 length)` | Encrypts in place and writes a 16-byte tag after the data |
| `aead.chacha20poly1305.open(...)` | Takes the same arguments, with the tag counted in `length`. A bad tag leaves the data as it was. |

### TLS 1.0

These support a TLS 1.0 handshake as used in 1999. They are for benchmarks and old software. The algorithms are broken and provide no security today.

| Schema, version 1 | What it does |
|---|---|
| `hash.md5.*`, `hash.sha1.*` | `init`, `update`, `final` and `copy`, as for SHA-256 |
| `hmac.md5(mem<secret> key, u32 key_offset, u32 key_length, mem data, u32 offset, u32 length, mem out, u32 out_offset)` | Authenticates a message |
| `prf.tls10(mem<secret> key, mem seed, u32 offset, u32 length, u32 size) -> mem<secret>` | TLS 1.0 key derivation |
| `prf.tls10.out(mem<secret> key, mem seed, u32 offset, u32 length, mem out, u32 out_offset, u32 size)` | The same, into plain memory |
| `kex.rsa.wrap(mem key, u32 offset, u32 length, mem out, u32 out_offset) -> mem<secret>` | Makes a premaster secret and encrypts it |
| `sig.rsa.sha1.verify(...)` | As `sig.rsa.sha256.verify`, with a SHA-1 hash and keys from 1024 bits |
| `cipher.rc4.init(mem<secret> key, u32 offset, u32 length) -> mem<cipher.rc4.state>` | Sets up a key |
| `cipher.rc4.apply(mem<cipher.rc4.state> state, mem data, u32 offset, u32 length)` | Encrypts or decrypts in place |

### Status codes

| Value | Name | Meaning |
|-------|------|---------|
| -19 | `omErrBadSignature` | The signature doesn't match |
| -20 | `omErrBadTag` | The authentication tag doesn't match |
| -21 | `omErrNoRandom` | The device has no source of random bytes |

These values are provisional.

## Ideas for more

None of these is implemented or specified.

- **Images:** baseline JPEG to rows of pixels, inflate, PNG filters, GIF's LZW, scaling and dithering.
- **SSH and more TLS servers:** X25519 on its own, Ed25519, SHA-384 and SHA-512, AES-GCM and AES-CTR.
- **Sound:** the inverse MDCT and polyphase filter that audio decoders share, and the OPL3 synthesizer.
