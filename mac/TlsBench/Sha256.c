/* SHA-256 as FIPS 180-4 describes it, written for speed on a 68000. It is C, with inline
 * assembly only for the rotates. CMakeLists.txt builds it with -O3 and SHA_ASM_ROTATE. On
 * a 16K input in Snow, that gave 9407 bytes a second, against 7680 for plain -Os. */

#include "Sha256.h"

static const unsigned long K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2};

#ifdef SHA_ASM_ROTATE
/* The 68000 rotates by 1 to 8 bits with one instruction and by 16 with swap, and shifts by
 * a larger count cost more with each bit. These pick the shortest sequence for each count. */
#define ROR_SMALL(x, n) ({ unsigned long v_ = (x); __asm__("rorl %1,%0" : "+d"(v_) : "I"(n)); v_; })
#define ROR_MID(x, n) ({ unsigned long v_ = (x); \
    __asm__("roll %1,%0\n\tswap %0" : "+d"(v_) : "I"(16 - (n))); v_; })
#define ROR_HIGH(x, n) ({ unsigned long v_ = (x); \
    __asm__("swap %0\n\trorl %1,%0" : "+d"(v_) : "I"((n) - 16)); v_; })
#define ROL_SMALL(x, n) ({ unsigned long v_ = (x); __asm__("roll %1,%0" : "+d"(v_) : "I"(32 - (n))); v_; })
#define S1(e) (ROR_SMALL(e, 6) ^ ROR_MID(e, 11) ^ ROL_SMALL(e, 25))
#define S0(a) (ROR_SMALL(a, 2) ^ ROR_MID(a, 13) ^ ROR_HIGH(a, 22))
#define s0(x) (ROR_SMALL(x, 7) ^ ROR_HIGH(x, 18) ^ ((x) >> 3))
#define s1(y) (ROR_HIGH(y, 17) ^ ROR_HIGH(y, 19) ^ ((y) >> 10))
#else
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define S1(e) (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25))
#define S0(a) (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22))
#define s0(x) (ROR(x, 7) ^ ROR(x, 18) ^ ((x) >> 3))
#define s1(y) (ROR(y, 17) ^ ROR(y, 19) ^ ((y) >> 10))
#endif

static void block(unsigned long *h, const unsigned char *p)
{
    unsigned long w[64], a, b, c, d, e, f, g, hh, t1, t2;
    short i;
    for (i = 0; i < 16; i++, p += 4)
        w[i] = ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) |
               ((unsigned long)p[2] << 8) | p[3];
    for (i = 16; i < 64; i++) {
        unsigned long x = w[i - 15], y = w[i - 2];
        w[i] = w[i - 16] + w[i - 7] + s0(x) + s1(y);
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 64; i++) {
        t1 = hh + S1(e) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        t2 = S0(a) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void Sha256(const unsigned char *data, unsigned long length, unsigned char *digest)
{
    unsigned long h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    unsigned char tail[128];
    unsigned long rest = length, bitsHigh = length >> 29, bitsLow = length << 3;
    short i, n;
    while (rest >= 64) {
        block(h, data);
        data += 64;
        rest -= 64;
    }
    for (i = 0; i < (short)rest; i++)
        tail[i] = data[i];
    tail[rest] = 0x80;
    n = rest < 56 ? 64 : 128;
    for (i = rest + 1; i < n - 8; i++)
        tail[i] = 0;
    for (i = 0; i < 4; i++) {
        tail[n - 8 + i] = bitsHigh >> (24 - 8 * i);
        tail[n - 4 + i] = bitsLow >> (24 - 8 * i);
    }
    for (i = 0; i < n; i += 64)
        block(h, tail + i);
    for (i = 0; i < 32; i++)
        digest[i] = h[i >> 2] >> (24 - 8 * (i & 3));
}
