/*
 * OMBuiltins.h has one struct for the arguments of each built-in. It is written by
 * tools/genbuiltins.sh from the schemas in the runtime, so don't change it by hand. A test
 * in the runtime fails when this file and the schemas differ.
 *
 * A program fills in a struct and launches the built-in with OMLaunch. The fields come in the
 * order of the built-in's schema, and they hold ordinary values of the Mac. The driver sends
 * them big-endian, and the call kernel on the device swaps them. A built-in that takes bytes
 * has the length of its bytes as the last field, and the bytes go after the struct in the
 * same launch. A built-in's results come back through the memory it names or through the
 * handle that OMLaunch creates, as its schema says.
 */
#ifndef OM_BUILTINS_H
#define OM_BUILTINS_H

#include "OmTypes.h"

/* hash.sha256.update(mem<hash.sha256.state> state, mem data, u32 offset, u32 length) */
typedef struct {
    OMMem state;
    OMMem data;
    unsigned long offset;
    unsigned long length;
} OMSha256UpdateArgs;

/* hash.sha256.final(mem<hash.sha256.state> state, mem out, u32 offset) */
typedef struct {
    OMMem state;
    OMMem out;
    unsigned long offset;
} OMSha256FinalArgs;

/* mem.alloc(u32 size) -> mem */
typedef struct {
    unsigned long size;
} OMMemAllocArgs;

/* mem.free(mem<*> m) */
typedef struct {
    OMMem m;
} OMMemFreeArgs;

/* mem.copy(mem src, u32 src_offset, mem dst, u32 dst_offset, u32 length) */
typedef struct {
    OMMem src;
    unsigned long srcOffset;
    OMMem dst;
    unsigned long dstOffset;
    unsigned long length;
} OMMemCopyArgs;

/* random.bytes(mem out, u32 offset, u32 length) */
typedef struct {
    OMMem out;
    unsigned long offset;
    unsigned long length;
} OMRandomBytesArgs;

/* kex.x25519mlkem768.keygen(mem share, u32 offset) -> mem<kex.state> */
typedef struct {
    OMMem share;
    unsigned long offset;
} OMKexX25519mlkem768KeygenArgs;

/* kex.x25519mlkem768.finish(mem<kex.state> state, mem share, u32 offset) -> mem<secret> */
typedef struct {
    OMMem state;
    OMMem share;
    unsigned long offset;
} OMKexX25519mlkem768FinishArgs;

/* kex.p256.keygen(mem share, u32 offset) -> mem<kex.p256.state> */
typedef struct {
    OMMem share;
    unsigned long offset;
} OMKexP256KeygenArgs;

/* kex.p256.finish(mem<kex.p256.state> state, mem share, u32 offset, mem out, u32 out_offset) */
typedef struct {
    OMMem state;
    OMMem share;
    unsigned long offset;
    OMMem out;
    unsigned long outOffset;
} OMKexP256FinishArgs;

/* hash.sha256.copy(mem<hash.sha256.state> state) -> mem<hash.sha256.state> */
typedef struct {
    OMMem state;
} OMSha256CopyArgs;

/* hkdf.sha256.extract(mem<secret> salt, mem<secret> key) -> mem<secret> */
typedef struct {
    OMMem salt;
    OMMem key;
} OMHkdfSha256ExtractArgs;

/* hkdf.sha256.expand(mem<secret> key, mem info, u32 offset, u32 length, u32 size) -> mem<secret> */
typedef struct {
    OMMem key;
    OMMem info;
    unsigned long offset;
    unsigned long length;
    unsigned long size;
} OMHkdfSha256ExpandArgs;

/* hmac.sha256(mem<secret> key, mem data, u32 offset, u32 length, mem out, u32 out_offset) */
typedef struct {
    OMMem key;
    OMMem data;
    unsigned long offset;
    unsigned long length;
    OMMem out;
    unsigned long outOffset;
} OMHmacSha256Args;

/* sig.ecdsa.p256.verify(mem key, u32 key_offset, u32 key_length, mem sig, u32 sig_offset, u32 sig_length, mem hash, u32 hash_offset) */
typedef struct {
    OMMem key;
    unsigned long keyOffset;
    unsigned long keyLength;
    OMMem sig;
    unsigned long sigOffset;
    unsigned long sigLength;
    OMMem hash;
    unsigned long hashOffset;
} OMSigEcdsaP256VerifyArgs;

/* aead.chacha20poly1305.seal(mem<secret> key, mem<secret> iv, u32 seq_high, u32 seq_low, mem aad, u32 aad_offset, u32 aad_length, mem data, u32 offset, u32 length) */
typedef struct {
    OMMem key;
    OMMem iv;
    unsigned long seqHigh;
    unsigned long seqLow;
    OMMem aad;
    unsigned long aadOffset;
    unsigned long aadLength;
    OMMem data;
    unsigned long offset;
    unsigned long length;
} OMAeadChacha20poly1305SealArgs;

/* aead.chacha20poly1305.open(mem<secret> key, mem<secret> iv, u32 seq_high, u32 seq_low, mem aad, u32 aad_offset, u32 aad_length, mem data, u32 offset, u32 length) */
typedef struct {
    OMMem key;
    OMMem iv;
    unsigned long seqHigh;
    unsigned long seqLow;
    OMMem aad;
    unsigned long aadOffset;
    unsigned long aadLength;
    OMMem data;
    unsigned long offset;
    unsigned long length;
} OMAeadChacha20poly1305OpenArgs;

/* sig.rsa.sha256.verify(mem key, u32 key_offset, u32 key_length, mem sig, u32 sig_offset, u32 sig_length, mem hash, u32 hash_offset) */
typedef struct {
    OMMem key;
    unsigned long keyOffset;
    unsigned long keyLength;
    OMMem sig;
    unsigned long sigOffset;
    unsigned long sigLength;
    OMMem hash;
    unsigned long hashOffset;
} OMSigRsaSha256VerifyArgs;

/* These built-ins take no arguments, so they have no struct: hash.sha256.init, hkdf.sha256.zero. */

/*
 * The period built-ins. A device has them only when it is built for old protocols, such as
 * TLS 1.0 with RC4, MD5 and SHA-1. These algorithms are broken today, and they protect nothing.
 */

/* hash.md5.update(mem<hash.md5.state> state, mem data, u32 offset, u32 length) */
typedef struct {
    OMMem state;
    OMMem data;
    unsigned long offset;
    unsigned long length;
} OMMd5UpdateArgs;

/* hash.md5.final(mem<hash.md5.state> state, mem out, u32 offset) */
typedef struct {
    OMMem state;
    OMMem out;
    unsigned long offset;
} OMMd5FinalArgs;

/* hash.md5.copy(mem<hash.md5.state> state) -> mem<hash.md5.state> */
typedef struct {
    OMMem state;
} OMMd5CopyArgs;

/* hash.sha1.update(mem<hash.sha1.state> state, mem data, u32 offset, u32 length) */
typedef struct {
    OMMem state;
    OMMem data;
    unsigned long offset;
    unsigned long length;
} OMSha1UpdateArgs;

/* hash.sha1.final(mem<hash.sha1.state> state, mem out, u32 offset) */
typedef struct {
    OMMem state;
    OMMem out;
    unsigned long offset;
} OMSha1FinalArgs;

/* hash.sha1.copy(mem<hash.sha1.state> state) -> mem<hash.sha1.state> */
typedef struct {
    OMMem state;
} OMSha1CopyArgs;

/* kex.rsa.wrap(mem key, u32 offset, u32 length, mem out, u32 out_offset) -> mem<secret> */
typedef struct {
    OMMem key;
    unsigned long offset;
    unsigned long length;
    OMMem out;
    unsigned long outOffset;
} OMKexRsaWrapArgs;

/* sig.rsa.sha1.verify(mem key, u32 key_offset, u32 key_length, mem sig, u32 sig_offset, u32 sig_length, mem hash, u32 hash_offset) */
typedef struct {
    OMMem key;
    unsigned long keyOffset;
    unsigned long keyLength;
    OMMem sig;
    unsigned long sigOffset;
    unsigned long sigLength;
    OMMem hash;
    unsigned long hashOffset;
} OMSigRsaSha1VerifyArgs;

/* prf.tls10(mem<secret> key, mem seed, u32 offset, u32 length, u32 size) -> mem<secret> */
typedef struct {
    OMMem key;
    OMMem seed;
    unsigned long offset;
    unsigned long length;
    unsigned long size;
} OMPrfTls10Args;

/* prf.tls10.out(mem<secret> key, mem seed, u32 offset, u32 length, mem out, u32 out_offset, u32 size) */
typedef struct {
    OMMem key;
    OMMem seed;
    unsigned long offset;
    unsigned long length;
    OMMem out;
    unsigned long outOffset;
    unsigned long size;
} OMPrfTls10OutArgs;

/* hmac.md5(mem<secret> key, u32 key_offset, u32 key_length, mem data, u32 offset, u32 length, mem out, u32 out_offset) */
typedef struct {
    OMMem key;
    unsigned long keyOffset;
    unsigned long keyLength;
    OMMem data;
    unsigned long offset;
    unsigned long length;
    OMMem out;
    unsigned long outOffset;
} OMHmacMd5Args;

/* cipher.rc4.init(mem<secret> key, u32 offset, u32 length) -> mem<cipher.rc4.state> */
typedef struct {
    OMMem key;
    unsigned long offset;
    unsigned long length;
} OMCipherRc4InitArgs;

/* cipher.rc4.apply(mem<cipher.rc4.state> state, mem data, u32 offset, u32 length) */
typedef struct {
    OMMem state;
    OMMem data;
    unsigned long offset;
    unsigned long length;
} OMCipherRc4ApplyArgs;

/* These built-ins take no arguments, so they have no struct: hash.md5.init, hash.sha1.init. */

#endif
