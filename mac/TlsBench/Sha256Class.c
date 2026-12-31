/* Gives BearSSL the same SHA-256 that OmBench times, so that both benchmarks agree. It wraps
 * the block function of Sha256.c, which is a copy of the file of that name in OmBench, in
 * BearSSL's hash class. HMAC and HKDF then run on it. The CMake file builds this file with the
 * flags that OmBench uses for Sha256.c, which are -O3 and SHA_ASM_ROTATE. */

#include <string.h>

#include "bearssl.h"

#include "Sha256.c"
#include "Sha256Class.h"

typedef struct {
	const br_hash_class *vtable;
	unsigned char buf[64];
	uint64_t count;
	unsigned long val[8];
} Ctx;

/* The context has to fit where BearSSL keeps a hash context */
typedef char CtxFits[sizeof(Ctx) <= sizeof(br_hash_compat_context) ? 1 : -1];

static const unsigned long kIV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

static void ctxInit(const br_hash_class **p) {
	Ctx *c = (Ctx *)p;
	c->vtable = &gSha256Class;
	memcpy(c->val, kIV, sizeof c->val);
	c->count = 0;
}

static void ctxUpdate(const br_hash_class **p, const void *data, size_t len) {
	Ctx *c = (Ctx *)p;
	const unsigned char *in = data;
	size_t fill = (size_t)c->count & 63;
	c->count += len;
	if (fill) {
		size_t n = 64 - fill;
		if (n > len) {
			n = len;
		}
		memcpy(c->buf + fill, in, n);
		in += n;
		len -= n;
		if (fill + n < 64) {
			return;
		}
		block(c->val, c->buf);
	}
	while (len >= 64) {
		block(c->val, in);
		in += 64;
		len -= 64;
	}
	memcpy(c->buf, in, len);
}

static void putBe32(unsigned char *out, unsigned long v) {
	out[0] = (unsigned char)(v >> 24);
	out[1] = (unsigned char)(v >> 16);
	out[2] = (unsigned char)(v >> 8);
	out[3] = (unsigned char)v;
}

static void ctxOut(const br_hash_class *const *p, void *dst) {
	const Ctx *c = (const Ctx *)p;
	unsigned char tail[64];
	unsigned long val[8];
	size_t fill = (size_t)c->count & 63;
	unsigned long bitsHigh = (unsigned long)(c->count >> 29), bitsLow = (unsigned long)c->count << 3;
	int i;
	memcpy(val, c->val, sizeof val);
	memcpy(tail, c->buf, fill);
	tail[fill++] = 0x80;
	if (fill > 56) {
		memset(tail + fill, 0, 64 - fill);
		block(val, tail);
		fill = 0;
	}
	memset(tail + fill, 0, 56 - fill);
	putBe32(tail + 56, bitsHigh);
	putBe32(tail + 60, bitsLow);
	block(val, tail);
	for (i = 0; i < 8; i++) {
		putBe32((unsigned char *)dst + 4 * i, val[i]);
	}
}

static uint64_t ctxState(const br_hash_class *const *p, void *dst) {
	const Ctx *c = (const Ctx *)p;
	int i;
	for (i = 0; i < 8; i++) {
		putBe32((unsigned char *)dst + 4 * i, c->val[i]);
	}
	return c->count;
}

static void ctxSetState(const br_hash_class **p, const void *stb, uint64_t count) {
	Ctx *c = (Ctx *)p;
	const unsigned char *in = stb;
	int i;
	for (i = 0; i < 8; i++, in += 4) {
		c->val[i] = ((unsigned long)in[0] << 24) | ((unsigned long)in[1] << 16) |
			((unsigned long)in[2] << 8) | in[3];
	}
	c->count = count;
}

const br_hash_class gSha256Class = {
	sizeof(Ctx),
	BR_HASHDESC_ID(br_sha256_ID) | BR_HASHDESC_OUT(32) | BR_HASHDESC_STATE(32) |
		BR_HASHDESC_LBLEN(6) | BR_HASHDESC_MD_PADDING | BR_HASHDESC_MD_PADDING_BE,
	ctxInit, ctxUpdate, ctxOut, ctxState, ctxSetState
};
