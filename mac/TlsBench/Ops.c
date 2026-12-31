/* The operations TlsBench times. The code that does the work comes from BearSSL, mlkem-native
 * and Mbed TLS. This file only calls it and checks the answers. */

#include <stdint.h>
#include <string.h>

#include "bearssl.h"
#include "mlkem_native.h"
#include "mbedtls/arc4.h"
#include "Ops.h"
#include "Sha256Class.h"

extern const unsigned char kat_x25519_scalar[], kat_x25519_u[], kat_x25519_out[],
	kat_x25519_alice_priv[], kat_x25519_alice_pub[];
extern const unsigned char kat_mlkem_d[], kat_mlkem_z[], kat_mlkem_ek_sha256[], kat_mlkem_dk_sha256[],
	kat_mlkem_dec_dk[], kat_mlkem_dec_c[], kat_mlkem_dec_k[];
extern const unsigned char kat_ecdsa_key[], kat_ecdsa_hash[], kat_ecdsa_sig[];
extern const unsigned long kat_ecdsa_sig_len;
extern const unsigned char kat_rsa_n[], kat_rsa_e[], kat_rsa_sha1[], kat_rsa_sig[], kat_rsa_block[];
extern const unsigned long kat_rsa_n_len, kat_rsa_e_len;
extern const unsigned char kat_chacha_key[], kat_chacha_iv[], kat_chacha_aad[], kat_chacha_msg[],
	kat_chacha_ct[], kat_chacha_tag[];
extern const unsigned long kat_chacha_aad_len, kat_chacha_msg_len;
extern const unsigned char kat_sha256_abc[], kat_sha1_abc[], kat_md5_abc[], kat_hkdf_okm[],
	kat_hmac_md5[], kat_prf_out[], kat_rc4_stream[];

/* Work space, shared by the operations because the Mac Plus has little memory */
static unsigned char gData[16384 + 16];
static unsigned char gOut[2400];
static unsigned char gKey[32];

/* A good short pattern to hash and encrypt */
static void fill(unsigned char *p, long n) {
	long i;
	for (i = 0; i < n; i++) {
		p[i] = (unsigned char)(i * 31 + 7);
	}
}

static int same(const void *a, const void *b, long n) {
	return memcmp(a, b, (size_t)n) == 0;
}

/* ---------------------------------------------------------------- X25519 */

static const br_ec_impl *c25519(int which) {
	return which ? &br_ec_c25519_i15 : &br_ec_c25519_m15;
}

static void x25519_keygen(const br_ec_impl *ec) {
	ec->mulgen(gOut, kat_x25519_alice_priv, 32, BR_EC_curve25519);
}

static void x25519_shared(const br_ec_impl *ec) {
	memcpy(gOut, kat_x25519_u, 32);
	ec->mul(gOut, 32, kat_x25519_scalar, 32, BR_EC_curve25519);
}

static int x25519_check(const br_ec_impl *ec) {
	x25519_keygen(ec);
	if (!same(gOut, kat_x25519_alice_pub, 32)) {
		return 0;
	}
	x25519_shared(ec);
	return same(gOut, kat_x25519_out, 32);
}

static int c_x25519_m15_keygen(void) { return x25519_check(&br_ec_c25519_m15); }
static void r_x25519_m15_keygen(void) { x25519_keygen(&br_ec_c25519_m15); }
static void r_x25519_m15_shared(void) { x25519_shared(&br_ec_c25519_m15); }
static int c_x25519_i15_keygen(void) { return x25519_check(&br_ec_c25519_i15); }
static void r_x25519_i15_keygen(void) { x25519_keygen(&br_ec_c25519_i15); }
static void r_x25519_i15_shared(void) { x25519_shared(&br_ec_c25519_i15); }

/* ---------------------------------------------------------------- ML-KEM-768 */

int randombytes(uint8_t *out, size_t len) {
	/* The randomized API is switched off, so nothing calls this. It is here for the linker. */
	memset(out, 0, len);
	return 0;
}

static unsigned char gPk[MLKEM_PUBLICKEYBYTES(768)];
static unsigned char gSk[MLKEM_SECRETKEYBYTES(768)];
static unsigned char gCt[MLKEM_CIPHERTEXTBYTES(768)];

static void r_mlkem_keygen(void) {
	unsigned char coins[64];
	memcpy(coins, kat_mlkem_d, 32);
	memcpy(coins + 32, kat_mlkem_z, 32);
	PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(gPk, gSk, coins);
}

static int c_mlkem_keygen(void) {
	br_sha256_context c;
	unsigned char h[32];
	r_mlkem_keygen();
	br_sha256_init(&c);
	br_sha256_update(&c, gPk, sizeof gPk);
	br_sha256_out(&c, h);
	if (!same(h, kat_mlkem_ek_sha256, 32)) {
		return 0;
	}
	br_sha256_init(&c);
	br_sha256_update(&c, gSk, sizeof gSk);
	br_sha256_out(&c, h);
	return same(h, kat_mlkem_dk_sha256, 32);
}

static void r_mlkem_decaps(void) {
	PQCP_MLKEM_NATIVE_MLKEM768_dec(gKey, kat_mlkem_dec_c, kat_mlkem_dec_dk);
}

static int c_mlkem_decaps(void) {
	r_mlkem_decaps();
	return same(gKey, kat_mlkem_dec_k, 32);
}

/* ---------------------------------------------------------------- ECDSA P-256 */

static int ecdsa(const br_ec_impl *ec, const unsigned char *hash) {
	br_ec_public_key pk;
	pk.curve = BR_EC_secp256r1;
	pk.q = (unsigned char *)kat_ecdsa_key;
	pk.qlen = 65;
	return (int)br_ecdsa_i15_vrfy_asn1(ec, hash, 32, &pk, kat_ecdsa_sig, (size_t)kat_ecdsa_sig_len);
}

static int c_ecdsa(const br_ec_impl *ec) {
	unsigned char bad[32];
	memcpy(bad, kat_ecdsa_hash, 32);
	bad[0] ^= 1;
	return ecdsa(ec, kat_ecdsa_hash) == 1 && ecdsa(ec, bad) == 0;
}

static int c_ecdsa_m15(void) { return c_ecdsa(&br_ec_p256_m15); }
static void r_ecdsa_m15(void) { ecdsa(&br_ec_p256_m15, kat_ecdsa_hash); }
static int c_ecdsa_i15(void) { return c_ecdsa(&br_ec_prime_i15); }
static void r_ecdsa_i15(void) { ecdsa(&br_ec_prime_i15, kat_ecdsa_hash); }

/* ---------------------------------------------------------------- RSA-1024 */

static void rsa_key(br_rsa_public_key *pk) {
	pk->n = (unsigned char *)kat_rsa_n;
	pk->nlen = (size_t)kat_rsa_n_len;
	pk->e = (unsigned char *)kat_rsa_e;
	pk->elen = (size_t)kat_rsa_e_len;
}

static int rsa_verify(void) {
	br_rsa_public_key pk;
	unsigned char h[20];
	rsa_key(&pk);
	return br_rsa_i15_pkcs1_vrfy(kat_rsa_sig, 128, BR_HASH_OID_SHA1, 20, &pk, h) == 1
		&& same(h, kat_rsa_sha1, 20);
}

/* The client's key exchange: a padded 48-byte premaster secret raised to the public exponent.
 * The padding bytes here are fixed, which doesn't change the cost. */
static void r_rsa_wrap(void) {
	br_rsa_public_key pk;
	int i;
	rsa_key(&pk);
	gData[0] = 0;
	gData[1] = 2;
	for (i = 2; i < 128 - 49; i++) {
		gData[i] = (unsigned char)(i | 1);
	}
	gData[128 - 49] = 0;
	gData[128 - 48] = 3;
	gData[128 - 47] = 1;
	for (i = 128 - 46; i < 128; i++) {
		gData[i] = (unsigned char)(i * 5);
	}
	br_rsa_i15_public(gData, 128, &pk);
}

static int c_rsa_wrap(void) {
	br_rsa_public_key pk;
	rsa_key(&pk);
	memcpy(gData, kat_rsa_sig, 128);
	return br_rsa_i15_public(gData, 128, &pk) == 1 && same(gData, kat_rsa_block, 128);
}

static void r_rsa_verify(void) {
	br_rsa_public_key pk;
	unsigned char h[20];
	rsa_key(&pk);
	br_rsa_i15_pkcs1_vrfy(kat_rsa_sig, 128, BR_HASH_OID_SHA1, 20, &pk, h);
}

/* ---------------------------------------------------------------- hashes */

static void hash_run(const br_hash_class *vt, long n) {
	br_hash_compat_context c;
	unsigned char out[32];
	vt->init(&c.vtable);
	vt->update(&c.vtable, gData, (size_t)n);
	vt->out(&c.vtable, out);
}

static int hash_check(const br_hash_class *vt, const unsigned char *want, long len) {
	br_hash_compat_context c;
	unsigned char out[32];
	vt->init(&c.vtable);
	vt->update(&c.vtable, "abc", 3);
	vt->out(&c.vtable, out);
	return same(out, want, len);
}

static int c_sha256(void) { return hash_check(&gSha256Class, kat_sha256_abc, 32); }
static int c_sha1(void) { return hash_check(&br_sha1_vtable, kat_sha1_abc, 20); }
static int c_md5(void) { return hash_check(&br_md5_vtable, kat_md5_abc, 16); }
static void r_sha256_64(void) { hash_run(&gSha256Class, 64); }
static void r_sha256_1k(void) { hash_run(&gSha256Class, 1024); }
static void r_sha256_16k(void) { hash_run(&gSha256Class, 16384); }
static void r_sha1_1k(void) { hash_run(&br_sha1_vtable, 1024); }
static void r_sha1_16k(void) { hash_run(&br_sha1_vtable, 16384); }
static void r_md5_1k(void) { hash_run(&br_md5_vtable, 1024); }
static void r_md5_16k(void) { hash_run(&br_md5_vtable, 16384); }

/* ---------------------------------------------------------------- HMAC, HKDF and the PRF */

static void hmac_run(const br_hash_class *vt, long n) {
	br_hmac_key_context kc;
	br_hmac_context hc;
	unsigned char out[32];
	br_hmac_key_init(&kc, vt, gKey, 32);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, gData, (size_t)n);
	br_hmac_out(&hc, out);
}

static int c_hmac_md5(void) {
	unsigned char key[16], out[16];
	br_hmac_key_context kc;
	br_hmac_context hc;
	memset(key, 0x0b, 16);
	br_hmac_key_init(&kc, &br_md5_vtable, key, 16);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, "Hi There", 8);
	br_hmac_out(&hc, out);
	return same(out, kat_hmac_md5, 16);
}

static int c_hmac_sha256(void) {
	/* RFC 4231 test case 1 */
	static const unsigned char want[32] = {
		0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
		0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7 };
	unsigned char key[20], out[32];
	br_hmac_key_context kc;
	br_hmac_context hc;
	memset(key, 0x0b, 20);
	br_hmac_key_init(&kc, &gSha256Class, key, 20);
	br_hmac_init(&hc, &kc, 0);
	br_hmac_update(&hc, "Hi There", 8);
	br_hmac_out(&hc, out);
	return same(out, want, 32);
}

static void r_hmac_sha256_64(void) { hmac_run(&gSha256Class, 64); }
static void r_hmac_md5_64(void) { hmac_run(&br_md5_vtable, 64); }

static void hkdf_run(unsigned char *out, size_t out_len, const unsigned char *ikm, size_t ikm_len,
		const unsigned char *salt, size_t salt_len, const unsigned char *info, size_t info_len) {
	br_hkdf_context hc;
	br_hkdf_init(&hc, &gSha256Class, salt, salt_len);
	br_hkdf_inject(&hc, ikm, ikm_len);
	br_hkdf_flip(&hc);
	br_hkdf_produce(&hc, info, info_len, out, out_len);
}

static int c_hkdf(void) {
	unsigned char ikm[22], salt[13], info[10], out[42];
	int i;
	memset(ikm, 0x0b, 22);
	for (i = 0; i < 13; i++) {
		salt[i] = (unsigned char)i;
	}
	for (i = 0; i < 10; i++) {
		info[i] = (unsigned char)(0xf0 + i);
	}
	hkdf_run(out, 42, ikm, 22, salt, 13, info, 10);
	return same(out, kat_hkdf_okm, 42);
}

/* HKDF-Extract and HKDF-Expand take one HMAC each for these sizes, as in the TLS 1.3 key
 * schedule. The extract takes 32 bytes of secret and the expand makes 32 bytes from 54 bytes of
 * label. */
static void r_hkdf_extract(void) {
	br_hkdf_context hc;
	br_hkdf_init(&hc, &gSha256Class, gKey, 32);
	br_hkdf_inject(&hc, gData, 32);
	br_hkdf_flip(&hc);
}

static void r_hkdf_expand(void) {
	hkdf_run(gOut, 32, gData, 32, gKey, 32, gData + 64, 54);
}

static void prf(unsigned char *out, size_t len, size_t secret_len) {
	br_tls_prf_seed_chunk seed[1];
	seed[0].data = gData + 64;
	seed[0].len = 20;
	br_tls10_prf(out, len, gData, secret_len, "test label", 1, seed);
}

static int c_prf(void) {
	unsigned char secret[47], seed[20], out[70];
	br_tls_prf_seed_chunk chunk;
	int i;
	for (i = 0; i < 47; i++) {
		secret[i] = (unsigned char)i;
	}
	for (i = 0; i < 20; i++) {
		seed[i] = (unsigned char)(100 + i);
	}
	chunk.data = seed;
	chunk.len = 20;
	br_tls10_prf(out, 70, secret, 47, "test label", 1, &chunk);
	return same(out, kat_prf_out, 70);
}

static void r_prf_12(void) { prf(gOut, 12, 48); }
static void r_prf_64(void) { prf(gOut, 64, 48); }

/* ---------------------------------------------------------------- RC4 */

static int c_rc4(void) {
	mbedtls_arc4_context c;
	unsigned char key[16], out[16];
	int i;
	for (i = 0; i < 16; i++) {
		key[i] = (unsigned char)(i + 1);
	}
	memset(out, 0, 16);
	mbedtls_arc4_init(&c);
	mbedtls_arc4_setup(&c, key, 16);
	mbedtls_arc4_crypt(&c, 16, out, out);
	return same(out, kat_rc4_stream, 16);
}

static void r_rc4_init(void) {
	mbedtls_arc4_context c;
	mbedtls_arc4_setup(&c, gKey, 16);
}

static void rc4_run(long n) {
	mbedtls_arc4_context c;
	mbedtls_arc4_setup(&c, gKey, 16);
	mbedtls_arc4_crypt(&c, (size_t)n, gData, gData);
}

static void r_rc4_1k(void) { rc4_run(1024); }
static void r_rc4_16k(void) { rc4_run(16384); }

/* ---------------------------------------------------------------- ChaCha20-Poly1305 */

typedef void (*PolyRun)(const void *, const void *, void *, size_t, const void *, size_t, void *,
	br_chacha20_run, int);

static int chacha_check(PolyRun run) {
	unsigned char buf[128], tag[16];
	memcpy(buf, kat_chacha_msg, (size_t)kat_chacha_msg_len);
	run(kat_chacha_key, kat_chacha_iv, buf, (size_t)kat_chacha_msg_len, kat_chacha_aad,
		(size_t)kat_chacha_aad_len, tag, &br_chacha20_ct_run, 1);
	if (!same(buf, kat_chacha_ct, (long)kat_chacha_msg_len) || !same(tag, kat_chacha_tag, 16)) {
		return 0;
	}
	run(kat_chacha_key, kat_chacha_iv, buf, (size_t)kat_chacha_msg_len, kat_chacha_aad,
		(size_t)kat_chacha_aad_len, tag, &br_chacha20_ct_run, 0);
	return same(buf, kat_chacha_msg, (long)kat_chacha_msg_len) && same(tag, kat_chacha_tag, 16);
}

static void chacha_run(PolyRun run, long n) {
	unsigned char tag[16];
	run(kat_chacha_key, kat_chacha_iv, gData, (size_t)n, kat_chacha_aad, (size_t)kat_chacha_aad_len,
		tag, &br_chacha20_ct_run, 1);
}

static int c_chacha_ctmul32(void) { return chacha_check(&br_poly1305_ctmul32_run); }
static void r_chacha_ctmul32_1k(void) { chacha_run(&br_poly1305_ctmul32_run, 1024); }
static void r_chacha_ctmul32_16k(void) { chacha_run(&br_poly1305_ctmul32_run, 16384); }
static int c_chacha_i15(void) { return chacha_check(&br_poly1305_i15_run); }
static void r_chacha_i15_1k(void) { chacha_run(&br_poly1305_i15_run, 1024); }
static void r_chacha_i15_16k(void) { chacha_run(&br_poly1305_i15_run, 16384); }

/* ---------------------------------------------------------------- the table */

static int c_setup(void) {
	fill(gData, sizeof gData);
	fill(gKey, sizeof gKey);
	return 1;
}

#define M "modern"
#define P "period"
#define B "both"

const Op gOps[] = {
	{ "setup", B, "", c_setup, 0 },
	{ "sha256 64 bytes", M, "Sha256.c from OmBench", c_sha256, r_sha256_64 },
	{ "sha256 1K", M, "Sha256.c from OmBench", c_sha256, r_sha256_1k },
	{ "sha256 16K", M, "Sha256.c from OmBench", c_sha256, r_sha256_16k },
	{ "hmac-sha256 64 bytes", M, "BearSSL hmac, Sha256.c", c_hmac_sha256, r_hmac_sha256_64 },
	{ "hkdf-sha256 extract", M, "BearSSL hkdf, Sha256.c", c_hkdf, r_hkdf_extract },
	{ "hkdf-sha256 expand 32", M, "BearSSL hkdf, Sha256.c", c_hkdf, r_hkdf_expand },
	{ "chacha20-poly1305 1K (ctmul32)", M, "BearSSL chacha20_ct, poly1305_ctmul32", c_chacha_ctmul32, r_chacha_ctmul32_1k },
	{ "chacha20-poly1305 16K (ctmul32)", M, "BearSSL chacha20_ct, poly1305_ctmul32", c_chacha_ctmul32, r_chacha_ctmul32_16k },
	{ "chacha20-poly1305 1K (i15)", M, "BearSSL chacha20_ct, poly1305_i15", c_chacha_i15, r_chacha_i15_1k },
	{ "chacha20-poly1305 16K (i15)", M, "BearSSL chacha20_ct, poly1305_i15", c_chacha_i15, r_chacha_i15_16k },
	{ "x25519 key generation (m15)", M, "BearSSL ec_c25519_m15", c_x25519_m15_keygen, r_x25519_m15_keygen },
	{ "x25519 shared secret (m15)", M, "BearSSL ec_c25519_m15", c_x25519_m15_keygen, r_x25519_m15_shared },
	{ "x25519 key generation (i15)", M, "BearSSL ec_c25519_i15", c_x25519_i15_keygen, r_x25519_i15_keygen },
	{ "x25519 shared secret (i15)", M, "BearSSL ec_c25519_i15", c_x25519_i15_keygen, r_x25519_i15_shared },
	{ "ecdsa p256 verify (m15)", M, "BearSSL ec_p256_m15, ecdsa_i15_vrfy_asn1", c_ecdsa_m15, r_ecdsa_m15 },
	{ "ecdsa p256 verify (i15)", M, "BearSSL ec_prime_i15, ecdsa_i15_vrfy_asn1", c_ecdsa_i15, r_ecdsa_i15 },
	{ "ml-kem-768 key generation", M, "mlkem-native v2.1.0, portable C", c_mlkem_keygen, r_mlkem_keygen },
	{ "ml-kem-768 decapsulation", M, "mlkem-native v2.1.0, portable C", c_mlkem_decaps, r_mlkem_decaps },
	{ "md5 1K", P, "BearSSL md5", c_md5, r_md5_1k },
	{ "md5 16K", P, "BearSSL md5", c_md5, r_md5_16k },
	{ "sha1 1K", P, "BearSSL sha1", c_sha1, r_sha1_1k },
	{ "sha1 16K", P, "BearSSL sha1", c_sha1, r_sha1_16k },
	{ "hmac-md5 64 bytes", P, "BearSSL hmac", c_hmac_md5, r_hmac_md5_64 },
	{ "tls 1.0 prf 12 bytes", P, "BearSSL prf_md5sha1", c_prf, r_prf_12 },
	{ "tls 1.0 prf 64 bytes", P, "BearSSL prf_md5sha1", c_prf, r_prf_64 },
	{ "rc4 key setup", P, "Mbed TLS 2.28 arc4", c_rc4, r_rc4_init },
	{ "rc4 1K", P, "Mbed TLS 2.28 arc4", c_rc4, r_rc4_1k },
	{ "rc4 16K", P, "Mbed TLS 2.28 arc4", c_rc4, r_rc4_16k },
	{ "rsa-1024 verify (sha-1)", P, "BearSSL rsa_i15_pkcs1_vrfy", rsa_verify, r_rsa_verify },
	{ "rsa-1024 key exchange", P, "BearSSL rsa_i15_public", c_rsa_wrap, r_rsa_wrap },
};

const int gOpCount = sizeof gOps / sizeof gOps[0];

/* The counts come from the runtime's handshake test, tests/tls_device.rs, which logs how often
 * each built-in ran and the bytes it worked on. The certificate checks are the same ones: two
 * ECDSA verifies for TLS 1.3 and one RSA verify for TLS 1.0. */
const Term gTerms[] = {
	{ "tls13", "x25519 key generation (m15)", 1, 0, "the X25519 half of the key share" },
	{ "tls13", "x25519 shared secret (m15)", 1, 0, "the X25519 half of the shared secret" },
	{ "tls13", "ml-kem-768 key generation", 1, 0, "the ML-KEM half of the key share" },
	{ "tls13", "ml-kem-768 decapsulation", 1, 0, "the ML-KEM half of the shared secret" },
	{ "tls13", "ecdsa p256 verify (m15)", 2, 0, "the certificate signature and CertificateVerify" },
	{ "tls13", "sha256 1K", 0, 3415, "the transcript, the signed content and the certificate body" },
	{ "tls13", "sha256 64 bytes", 6, 0, "six hash results" },
	{ "tls13", "hkdf-sha256 extract", 3, 0, "early, handshake and master secrets" },
	{ "tls13", "hkdf-sha256 expand 32", 16, 0, "derived secrets, traffic secrets, keys and IVs" },
	{ "tls13", "hmac-sha256 64 bytes", 2, 0, "the two Finished messages" },
	{ "tls13", "chacha20-poly1305 1K (ctmul32)", 0, 723, "six records opened and two sealed" },
	{ "tls10", "rsa-1024 verify (sha-1)", 1, 0, "the certificate signature" },
	{ "tls10", "rsa-1024 key exchange", 1, 0, "the premaster secret" },
	{ "tls10", "md5 1K", 0, 713, "the transcript" },
	{ "tls10", "sha1 1K", 0, 992, "the transcript and the certificate body" },
	{ "tls10", "tls 1.0 prf 64 bytes", 2, 0, "the master secret and the key block" },
	{ "tls10", "tls 1.0 prf 12 bytes", 2, 0, "the two Finished values" },
	{ "tls10", "hmac-md5 64 bytes", 4, 0, "the record MACs" },
	{ "tls10", "rc4 key setup", 2, 0, "the two keys" },
	{ "tls10", "rc4 1K", 0, 192, "the records" },
};

const int gTermCount = sizeof gTerms / sizeof gTerms[0];
