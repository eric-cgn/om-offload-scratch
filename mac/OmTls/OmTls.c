/*
 * OmTls times the cryptography of two complete TLS handshakes through Om. One is TLS 1.3 with
 * X25519 and ML-KEM-768, ChaCha20-Poly1305 and an ECDSA P-256 certificate. The other is TLS 1.0
 * with RSA, RC4, MD5 and SHA-1. It runs the cryptographic steps in the order that the runtime's
 * tls_device test does, and it waits only where a handshake needs bytes back from the device.
 * It uses only the library in OffloadManager.h.
 *
 * There is no network and no server. OmTls plays the server with the fixed bytes in TlsData.c,
 * and README.md says what that changes. Each handshake repeats until at least two seconds have
 * passed by TickCount. The window shows a summary and the results go to OmTls.csv on the disk
 * the program runs from.
 */

#include <Devices.h>
#include <Dialogs.h>
#include <Events.h>
#include <Files.h>
#include <Fonts.h>
#include <Memory.h>
#include <Menus.h>
#include <OSUtils.h>
#include <Quickdraw.h>
#include <Resources.h>
#include <SegLoad.h>
#include <TextEdit.h>
#include <Windows.h>
#include "OffloadManager.h"
#include "OMBuiltins.h"
#include "TlsData.h"
#include "Text.h"

#define STRINGS 128
enum {
    strTitle = 1,
    strDevice,
    strRunning,
    strSetupName,
    strModernName,
    strPeriodName,
    strSetupLine,
    strHeadLine,
    strPartsLine,
    strSplitLine,
    strSaved,
    strNotSaved,
    strNoManager,
    strNoDevice,
    strNoContext,
    strCallFailed
};

enum { menuApple = 128, menuFile };
enum { aboutAlert = 128 };

#define MIN_TICKS 120 /* Each case runs at least two seconds. */
#define WAIT_TICKS 3600
#define CSV_NAME "\pOmTls.csv"

/* The built-ins that the handshakes launch. The memory built-ins have library calls. */
enum {
    fRandom, fKeygen, fFinish, fShaInit, fShaUpdate, fShaFinal, fShaCopy, fHkdfZero, fHkdfExtract,
    fHkdfExpand, fHmacSha, fVerifyEc, fSeal, fMemCopy, fMd5Init, fMd5Update, fMd5Final, fMd5Copy,
    fSha1Init, fSha1Update, fSha1Final, fSha1Copy, fRsaWrap, fRsaVerify, fPrf, fPrfOut, fHmacMd5,
    fRc4Init, fRc4Apply, fCount
};

static const unsigned char *const fnName[fCount] = {
    (const unsigned char *)"\x0c" "random.bytes",
    (const unsigned char *)"\x19" "kex.x25519mlkem768.keygen",
    (const unsigned char *)"\x19" "kex.x25519mlkem768.finish",
    (const unsigned char *)"\x10" "hash.sha256.init",
    (const unsigned char *)"\x12" "hash.sha256.update",
    (const unsigned char *)"\x11" "hash.sha256.final",
    (const unsigned char *)"\x10" "hash.sha256.copy",
    (const unsigned char *)"\x10" "hkdf.sha256.zero",
    (const unsigned char *)"\x13" "hkdf.sha256.extract",
    (const unsigned char *)"\x12" "hkdf.sha256.expand",
    (const unsigned char *)"\x0b" "hmac.sha256",
    (const unsigned char *)"\x15" "sig.ecdsa.p256.verify",
    (const unsigned char *)"\x1a" "aead.chacha20poly1305.seal",
    (const unsigned char *)"\x08" "mem.copy",
    (const unsigned char *)"\x0d" "hash.md5.init",
    (const unsigned char *)"\x0f" "hash.md5.update",
    (const unsigned char *)"\x0e" "hash.md5.final",
    (const unsigned char *)"\x0d" "hash.md5.copy",
    (const unsigned char *)"\x0e" "hash.sha1.init",
    (const unsigned char *)"\x10" "hash.sha1.update",
    (const unsigned char *)"\x0f" "hash.sha1.final",
    (const unsigned char *)"\x0e" "hash.sha1.copy",
    (const unsigned char *)"\x0c" "kex.rsa.wrap",
    (const unsigned char *)"\x13" "sig.rsa.sha1.verify",
    (const unsigned char *)"\x09" "prf.tls10",
    (const unsigned char *)"\x0d" "prf.tls10.out",
    (const unsigned char *)"\x08" "hmac.md5",
    (const unsigned char *)"\x0f" "cipher.rc4.init",
    (const unsigned char *)"\x10" "cipher.rc4.apply"};

static const short modernFns[] = {fRandom, fKeygen, fFinish, fShaInit, fShaUpdate, fShaFinal,
                                  fShaCopy, fHkdfZero, fHkdfExtract, fHkdfExpand, fHmacSha,
                                  fVerifyEc, fSeal, fMemCopy};
static const short periodFns[] = {fRandom, fMd5Init, fMd5Update, fMd5Final, fMd5Copy, fSha1Init,
                                  fSha1Update, fSha1Final, fSha1Copy, fRsaWrap, fRsaVerify, fPrf,
                                  fPrfOut, fHmacMd5, fRc4Init, fRc4Apply};
#define MODERN_FNS (sizeof modernFns / sizeof modernFns[0])
#define PERIOD_FNS (sizeof periodFns / sizeof periodFns[0])

typedef struct {
    short which; /* 0 setup, 1 modern, 2 period */
    unsigned long repeats;
    unsigned long ticks;
    unsigned long part[4]; /* Ticks between waits */
    unsigned long deviceMicros, busMicros, commands; /* Each, for a handshake */
    unsigned long setupMicros[3], setupRepeats[3]; /* For the setup row */
} Row;

#define MAX_ROWS 8
static WindowPtr win;
static OMContextRef ctx;
static OMStreamRef st;
static OMFunctionRef fn[fCount];
static OMStatus snapshot;
static OMDeviceInfo info;
static short device;
static Boolean ready, quit, finished;
static short nextCase;
static Row rows[MAX_ROWS];
static short rowCount;
static Str255 status, deviceLine;
static OSErr err_; /* The first error since the last wait */
static unsigned long segStart;
static unsigned long segTicks[4];

static void say(short index, long n)
{
    Str15 num;
    GetStr(STRINGS, index, status);
    NumStr(n, num);
    Fill(status, num, NULL, NULL, NULL);
}

/* Microseconds as milliseconds with one decimal */
static void MsStr(unsigned long micros, StringPtr out)
{
    Str15 whole, tenth;
    unsigned long t = (micros + 50) / 100;
    NumStr(t / 10, whole);
    NumStr(t % 10, tenth);
    out[0] = 0;
    Append(out, whole);
    AppendChar(out, '.');
    Append(out, tenth);
}

static void rowLines(const Row *r, Str255 a, Str255 b, Str255 c)
{
    Str255 name, n0, n1, n2, n3;
    unsigned long other, whole, i;
    a[0] = b[0] = c[0] = 0;
    if (r->which == 0) {
        GetStr(STRINGS, strSetupLine, a);
        MsStr(r->setupMicros[0], n0);
        MsStr(r->setupMicros[1], n1);
        MsStr(r->setupMicros[2], n2);
        Fill(a, n0, n1, n2, NULL);
        return;
    }
    GetStr(STRINGS, r->which == 1 ? strModernName : strPeriodName, name);
    whole = (unsigned long)((double)r->ticks * 1000000.0 / 60.0 / r->repeats + 0.5);
    NumStr(r->repeats, n1);
    MsStr(whole, n0);
    GetStr(STRINGS, strHeadLine, a);
    Fill(a, name, n0, n1, NULL);
    for (i = 0; i < 4; i++) {
        unsigned long p = (unsigned long)((double)r->part[i] * 1000000.0 / 60.0 / r->repeats + 0.5);
        MsStr(p, i == 0 ? n0 : i == 1 ? n1 : i == 2 ? n2 : n3);
    }
    GetStr(STRINGS, strPartsLine, b);
    Fill(b, n0, n1, n2, n3);
    other = whole > r->deviceMicros + r->busMicros ? whole - r->deviceMicros - r->busMicros : 0;
    MsStr(r->deviceMicros, n0);
    MsStr(r->busMicros, n1);
    MsStr(other, n2);
    NumStr(r->commands, n3);
    GetStr(STRINGS, strSplitLine, c);
    Fill(c, n0, n1, n2, n3);
}

static void drawWindow(void)
{
    GrafPtr port;
    short i, y = 14;
    Str255 a, b, c;
    Rect r;
    GetPort(&port);
    SetPort(win);
    r = win->portRect;
    EraseRect(&r);
    TextFont(3);
    TextSize(9);
    MoveTo(8, y);
    DrawString(deviceLine);
    y += 13;
    MoveTo(8, y);
    DrawString(status);
    y += 17;
    for (i = 0; i < rowCount; i++) {
        rowLines(&rows[i], a, b, c);
        MoveTo(8, y);
        DrawString(a);
        y += 12;
        if (b[0]) {
            MoveTo(8, y);
            DrawString(b);
            y += 12;
            MoveTo(8, y);
            DrawString(c);
            y += 12;
        }
        y += 6;
    }
    TextFont(0);
    TextSize(12);
    SetPort(port);
}

/* ---------------------------------------------------------------- steps */

#define OK(x) do { OSErr e_ = (x); if (!err_) err_ = e_; } while (0)

static OMMem alloc(long n)
{
    OMMem m = 0;
    OK(OMMemAlloc(st, n, &m));
    return m;
}

static void put(OMMem m, long off, const void *p, long n)
{
    OK(OMCopyToDevice(st, m, off, p, n));
}

static void get(void *p, OMMem m, long off, long n)
{
    OK(OMCopyFromDevice(st, p, m, off, n));
}

static void release(OMMem m)
{
    OK(OMMemFree(st, m));
}

/* Queues a launch of built-in f with the arguments in a struct from OMBuiltins.h. It gives the
 * handle of the memory the launch makes, or 0 when it makes none. The struct holds ordinary
 * values of the Mac. The library sends them as they are, because the wire is big-endian, and
 * the device swaps them. */
static OMMem launch(short f, const void *args, long length)
{
    OMMem made = 0;
    OK(OMLaunch(st, fn[f], args, length, &made));
    return made;
}

/* One function for each built-in that the handshakes launch. It fills in the built-in's struct
 * field by field, in the order of the built-in's schema, and launches it. */

static void randomBytes(OMMem out, unsigned long offset, unsigned long length)
{
    OMRandomBytesArgs a;
    a.out = out;
    a.offset = offset;
    a.length = length;
    launch(fRandom, &a, sizeof a);
}

static OMMem keygen(OMMem share, unsigned long offset)
{
    OMKexX25519mlkem768KeygenArgs a;
    a.share = share;
    a.offset = offset;
    return launch(fKeygen, &a, sizeof a);
}

static OMMem finish(OMMem state, OMMem share, unsigned long offset)
{
    OMKexX25519mlkem768FinishArgs a;
    a.state = state;
    a.share = share;
    a.offset = offset;
    return launch(fFinish, &a, sizeof a);
}

static OMMem sha256Init(void)
{
    return launch(fShaInit, NULL, 0);
}

static void sha256Update(OMMem state, OMMem data, unsigned long offset, unsigned long length)
{
    OMSha256UpdateArgs a;
    a.state = state;
    a.data = data;
    a.offset = offset;
    a.length = length;
    launch(fShaUpdate, &a, sizeof a);
}

static void sha256Final(OMMem state, OMMem out, unsigned long offset)
{
    OMSha256FinalArgs a;
    a.state = state;
    a.out = out;
    a.offset = offset;
    launch(fShaFinal, &a, sizeof a);
}

static OMMem sha256Copy(OMMem state)
{
    OMSha256CopyArgs a;
    a.state = state;
    return launch(fShaCopy, &a, sizeof a);
}

static OMMem hkdfZero(void)
{
    return launch(fHkdfZero, NULL, 0);
}

static OMMem hkdfExtract(OMMem salt, OMMem key)
{
    OMHkdfSha256ExtractArgs a;
    a.salt = salt;
    a.key = key;
    return launch(fHkdfExtract, &a, sizeof a);
}

static OMMem hkdfExpand(OMMem key, OMMem info, unsigned long offset, unsigned long length, unsigned
                        long size)
{
    OMHkdfSha256ExpandArgs a;
    a.key = key;
    a.info = info;
    a.offset = offset;
    a.length = length;
    a.size = size;
    return launch(fHkdfExpand, &a, sizeof a);
}

static void hmacSha256(OMMem key, OMMem data, unsigned long offset, unsigned long length, OMMem out,
                       unsigned long outOffset)
{
    OMHmacSha256Args a;
    a.key = key;
    a.data = data;
    a.offset = offset;
    a.length = length;
    a.out = out;
    a.outOffset = outOffset;
    launch(fHmacSha, &a, sizeof a);
}

static void verifyEcdsa(OMMem key, unsigned long keyOffset, unsigned long keyLength, OMMem sig,
                        unsigned long sigOffset, unsigned long sigLength, OMMem hash, unsigned long
                        hashOffset)
{
    OMSigEcdsaP256VerifyArgs a;
    a.key = key;
    a.keyOffset = keyOffset;
    a.keyLength = keyLength;
    a.sig = sig;
    a.sigOffset = sigOffset;
    a.sigLength = sigLength;
    a.hash = hash;
    a.hashOffset = hashOffset;
    launch(fVerifyEc, &a, sizeof a);
}

static void seal(OMMem key, OMMem iv, unsigned long seqHigh, unsigned long seqLow, OMMem aad,
                 unsigned long aadOffset, unsigned long aadLength, OMMem data, unsigned long offset,
                 unsigned long length)
{
    OMAeadChacha20poly1305SealArgs a;
    a.key = key;
    a.iv = iv;
    a.seqHigh = seqHigh;
    a.seqLow = seqLow;
    a.aad = aad;
    a.aadOffset = aadOffset;
    a.aadLength = aadLength;
    a.data = data;
    a.offset = offset;
    a.length = length;
    launch(fSeal, &a, sizeof a);
}

static void memCopy(OMMem src, unsigned long srcOffset, OMMem dst, unsigned long dstOffset, unsigned
                    long length)
{
    OMMemCopyArgs a;
    a.src = src;
    a.srcOffset = srcOffset;
    a.dst = dst;
    a.dstOffset = dstOffset;
    a.length = length;
    launch(fMemCopy, &a, sizeof a);
}

static OMMem md5Init(void)
{
    return launch(fMd5Init, NULL, 0);
}

static void md5Update(OMMem state, OMMem data, unsigned long offset, unsigned long length)
{
    OMMd5UpdateArgs a;
    a.state = state;
    a.data = data;
    a.offset = offset;
    a.length = length;
    launch(fMd5Update, &a, sizeof a);
}

static void md5Final(OMMem state, OMMem out, unsigned long offset)
{
    OMMd5FinalArgs a;
    a.state = state;
    a.out = out;
    a.offset = offset;
    launch(fMd5Final, &a, sizeof a);
}

static OMMem md5Copy(OMMem state)
{
    OMMd5CopyArgs a;
    a.state = state;
    return launch(fMd5Copy, &a, sizeof a);
}

static OMMem sha1Init(void)
{
    return launch(fSha1Init, NULL, 0);
}

static void sha1Update(OMMem state, OMMem data, unsigned long offset, unsigned long length)
{
    OMSha1UpdateArgs a;
    a.state = state;
    a.data = data;
    a.offset = offset;
    a.length = length;
    launch(fSha1Update, &a, sizeof a);
}

static void sha1Final(OMMem state, OMMem out, unsigned long offset)
{
    OMSha1FinalArgs a;
    a.state = state;
    a.out = out;
    a.offset = offset;
    launch(fSha1Final, &a, sizeof a);
}

static OMMem sha1Copy(OMMem state)
{
    OMSha1CopyArgs a;
    a.state = state;
    return launch(fSha1Copy, &a, sizeof a);
}

static OMMem rsaWrap(OMMem key, unsigned long offset, unsigned long length, OMMem out, unsigned long
                     outOffset)
{
    OMKexRsaWrapArgs a;
    a.key = key;
    a.offset = offset;
    a.length = length;
    a.out = out;
    a.outOffset = outOffset;
    return launch(fRsaWrap, &a, sizeof a);
}

static void verifyRsa(OMMem key, unsigned long keyOffset, unsigned long keyLength, OMMem sig,
                      unsigned long sigOffset, unsigned long sigLength, OMMem hash, unsigned long
                      hashOffset)
{
    OMSigRsaSha1VerifyArgs a;
    a.key = key;
    a.keyOffset = keyOffset;
    a.keyLength = keyLength;
    a.sig = sig;
    a.sigOffset = sigOffset;
    a.sigLength = sigLength;
    a.hash = hash;
    a.hashOffset = hashOffset;
    launch(fRsaVerify, &a, sizeof a);
}

static OMMem prf(OMMem key, OMMem seed, unsigned long offset, unsigned long length, unsigned long
                 size)
{
    OMPrfTls10Args a;
    a.key = key;
    a.seed = seed;
    a.offset = offset;
    a.length = length;
    a.size = size;
    return launch(fPrf, &a, sizeof a);
}

static void prfOut(OMMem key, OMMem seed, unsigned long offset, unsigned long length, OMMem out,
                   unsigned long outOffset, unsigned long size)
{
    OMPrfTls10OutArgs a;
    a.key = key;
    a.seed = seed;
    a.offset = offset;
    a.length = length;
    a.out = out;
    a.outOffset = outOffset;
    a.size = size;
    launch(fPrfOut, &a, sizeof a);
}

static void hmacMd5(OMMem key, unsigned long keyOffset, unsigned long keyLength, OMMem data,
                    unsigned long offset, unsigned long length, OMMem out, unsigned long outOffset)
{
    OMHmacMd5Args a;
    a.key = key;
    a.keyOffset = keyOffset;
    a.keyLength = keyLength;
    a.data = data;
    a.offset = offset;
    a.length = length;
    a.out = out;
    a.outOffset = outOffset;
    launch(fHmacMd5, &a, sizeof a);
}

static OMMem rc4Init(OMMem key, unsigned long offset, unsigned long length)
{
    OMCipherRc4InitArgs a;
    a.key = key;
    a.offset = offset;
    a.length = length;
    return launch(fRc4Init, &a, sizeof a);
}

static void rc4Apply(OMMem state, OMMem data, unsigned long offset, unsigned long length)
{
    OMCipherRc4ApplyArgs a;
    a.state = state;
    a.data = data;
    a.offset = offset;
    a.length = length;
    launch(fRc4Apply, &a, sizeof a);
}

/* Waits for the stream, and adds the time since the last wait to the part that ends here. */
static OSErr part(short i)
{
    OSErr e = err_;
    unsigned long now;
    err_ = noErr;
    if (e == noErr)
        e = OMStreamWait(st, WAIT_TICKS);
    now = TickCount();
    segTicks[i] += now - segStart;
    segStart = now;
    return e;
}

/* ---------------------------------------------------------------- TLS 1.3 */

#define IO13 8192
#define CH_AT 0
#define SH_AT 1536
#define FL_AT 3072
#define PL_AT 4096
#define AAD_AT 5120
#define FIN_AT 5376
#define REQ_AT 5504
#define FIXED_AT 200 /* The digest that the CertificateVerify signature covers, in hsh */

static const unsigned char request[] = "GET /hello.txt HTTP/1.0\r\n\r\n";
#define REQUEST_LEN 27

static const unsigned char emptyHash[32] = {
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};

typedef struct {
    short off, len, hole;
} Label;

static unsigned char labels[320];
static short labelLen;
static Label lDerived, lChs, lShs, lCap, lSap, lKey, lIv, lFin;
static unsigned char cvc[130];
#define CV_HOLE 98

static Label makeLabel(const char *name, const unsigned char *context, short ctxLen, short len,
                       Boolean hole)
{
    Label l;
    short n = 0, i;
    while (name[n])
        n++;
    l.off = labelLen;
    labels[labelLen++] = (unsigned char)(len >> 8);
    labels[labelLen++] = (unsigned char)len;
    labels[labelLen++] = (unsigned char)(6 + n);
    for (i = 0; i < 6; i++)
        labels[labelLen++] = "tls13 "[i];
    for (i = 0; i < n; i++)
        labels[labelLen++] = name[i];
    labels[labelLen++] = hole ? 32 : (unsigned char)ctxLen;
    l.hole = labelLen;
    if (hole) {
        for (i = 0; i < 32; i++)
            labels[labelLen++] = 0;
    } else {
        for (i = 0; i < ctxLen; i++)
            labels[labelLen++] = context[i];
    }
    l.len = labelLen - l.off;
    return l;
}

static void makeLabels(void)
{
    short i;
    labelLen = 0;
    lDerived = makeLabel("derived", emptyHash, 32, 32, false);
    lChs = makeLabel("c hs traffic", NULL, 0, 32, true);
    lShs = makeLabel("s hs traffic", NULL, 0, 32, true);
    lCap = makeLabel("c ap traffic", NULL, 0, 32, true);
    lSap = makeLabel("s ap traffic", NULL, 0, 32, true);
    lKey = makeLabel("key", NULL, 0, 32, false);
    lIv = makeLabel("iv", NULL, 0, 12, false);
    lFin = makeLabel("finished", NULL, 0, 32, false);
    for (i = 0; i < 64; i++)
        cvc[i] = 0x20;
    for (i = 0; i < 33; i++)
        cvc[64 + i] = "TLS 1.3, server CertificateVerify"[i];
    cvc[97] = 0;
    for (i = 98; i < 130; i++)
        cvc[i] = 0;
}

static unsigned char rndB[64], shareB[1216], chBuf[1400], flightBuf[16 + 503];
static unsigned char expectedB[32], sealedFin[53], sealedReq[44], respBuf[85];

static void add16(unsigned char **p, unsigned short v)
{
    *(*p)++ = (unsigned char)(v >> 8);
    *(*p)++ = (unsigned char)v;
}

static void addBytes(unsigned char **p, const unsigned char *s, short n)
{
    while (n-- > 0)
        *(*p)++ = *s++;
}

/* The ClientHello for the random bytes and the key share the device made. It gives its length. */
static short buildClientHello(void)
{
    unsigned char *p = chBuf + 4, *start = p;
    static const unsigned char ver[] = {0x00, 0x2b, 0x00, 0x03, 2, 3, 4};
    static const unsigned char grp[] = {0x00, 0x0a, 0x00, 0x04, 0, 2, 0x11, 0xec};
    static const unsigned char sigs[] = {0x00, 0x0d, 0x00, 0x04, 0, 2, 4, 3};
    short n;
    *p++ = 3;
    *p++ = 3;
    addBytes(&p, rndB, 32);
    *p++ = 32;
    addBytes(&p, rndB + 32, 32);
    addBytes(&p, (const unsigned char *)"\0\2\x13\3\1\0", 6);
    add16(&p, 7 + 8 + 8 + 4 + 2 + 4 + 1216);
    addBytes(&p, ver, 7);
    addBytes(&p, grp, 8);
    addBytes(&p, sigs, 8);
    add16(&p, 0x0033);
    add16(&p, 2 + 4 + 1216);
    add16(&p, 4 + 1216);
    add16(&p, 0x11ec);
    add16(&p, 1216);
    addBytes(&p, shareB, 1216);
    n = (short)(p - start);
    chBuf[0] = 1;
    chBuf[1] = 0;
    chBuf[2] = (unsigned char)(n >> 8);
    chBuf[3] = (unsigned char)n;
    return n + 4;
}

static OSErr handshake13(void)
{
    OMMem rnd, share, labm, io, hsh, cvcm, anch, t, ks, t1, z, early, derivedE, e, hs, derivedH,
        master, cHs, sHs, ck, civ, sk, siv, cfk, sfk, tcv, sc, stt, tf, ta, cAp, sAp, cak, caiv,
        sak, saiv;
    unsigned char fin[53], aad[5], req[44], resp[85];
    short chLen, i;
    OSErr e0;

    rnd = alloc(64);
    share = alloc(1216);
    labm = alloc(labelLen);
    io = alloc(IO13);
    hsh = alloc(256);
    cvcm = alloc(130);
    anch = alloc(MODERN_ANCHOR_LEN);
    put(labm, 0, labels, labelLen);
    put(cvcm, 0, cvc, 130);
    put(anch, 0, modern_anchor, MODERN_ANCHOR_LEN);
    put(hsh, FIXED_AT, modern_fixed, MODERN_FIXED_LEN);
    for (i = 0; i < 53; i++)
        fin[i] = 0;
    fin[0] = 0x14;
    fin[3] = 0x20;
    fin[36] = 0x16;
    put(io, FIN_AT, fin, 53);
    t = sha256Init();

    /* Part 1: the random bytes and the key share for the ClientHello */
    randomBytes(rnd, 0, 64);
    ks = keygen(share, 0);
    get(rndB, rnd, 0, 64);
    get(shareB, share, 0, 1216);
    e0 = part(0);
    if (e0)
        return e0;
    chLen = buildClientHello();

    /* Part 2: the transcript, the key exchange and the key schedule, then the server's flight */
    put(io, CH_AT, chBuf, chLen);
    put(io, SH_AT, modern_sh, MODERN_SH_LEN);
    sha256Update(t, io, CH_AT, chLen);
    sha256Update(t, io, SH_AT, MODERN_SH_LEN);
    e = finish(ks, io, SH_AT + MODERN_SHARE_AT);
    z = hkdfZero();
    early = hkdfExtract(z, z);
    derivedE = hkdfExpand(early, labm, lDerived.off, lDerived.len, 32);
    hs = hkdfExtract(derivedE, e);
    t1 = sha256Copy(t);
    sha256Final(t1, labm, lChs.hole);
    memCopy(labm, lChs.hole, labm, lShs.hole, 32);
    cHs = hkdfExpand(hs, labm, lChs.off, lChs.len, 32);
    sHs = hkdfExpand(hs, labm, lShs.off, lShs.len, 32);
    ck = hkdfExpand(cHs, labm, lKey.off, lKey.len, 32);
    civ = hkdfExpand(cHs, labm, lIv.off, lIv.len, 12);
    sk = hkdfExpand(sHs, labm, lKey.off, lKey.len, 32);
    siv = hkdfExpand(sHs, labm, lIv.off, lIv.len, 12);
    cfk = hkdfExpand(cHs, labm, lFin.off, lFin.len, 32);
    sfk = hkdfExpand(sHs, labm, lFin.off, lFin.len, 32);
    derivedH = hkdfExpand(hs, labm, lDerived.off, lDerived.len, 32);
    master = hkdfExtract(derivedH, z);
    release(e);
    release(early);
    release(derivedE);
    release(derivedH);
    release(hs);
    release(cHs);
    release(sHs);
    /* The server's record. It holds the flight, its type byte and room for the tag. The device
     * seals it where the real handshake opens it, and the plain flight is copied aside first. */
    {
        short n = 0;
        for (i = 0; i < MODERN_FLIGHT_LEN; i++)
            flightBuf[n++] = modern_flight[i];
        flightBuf[n++] = 0x16;
        for (i = 0; i < 16; i++)
            flightBuf[n++] = 0;
        aad[0] = 0x17;
        aad[1] = 3;
        aad[2] = 3;
        aad[3] = (unsigned char)(n >> 8);
        aad[4] = (unsigned char)n;
        put(io, FL_AT, flightBuf, n);
        put(io, AAD_AT, aad, 5);
        memCopy(io, FL_AT, io, PL_AT, MODERN_FLIGHT_LEN);
        seal(sk, siv, 0, 0, io, AAD_AT, 5, io, FL_AT, MODERN_FLIGHT_LEN + 1);
        get(flightBuf, io, FL_AT, n);
    }
    e0 = part(1);
    if (e0)
        return e0;

    /* Part 3: check the server, then answer it and send the request */
    sha256Update(t, io, PL_AT, MODERN_EE_LEN);
    sha256Update(t, io, PL_AT + MODERN_CERT_OFF, MODERN_CERT_LEN);
    tcv = sha256Copy(t);
    sha256Final(tcv, cvcm, CV_HOLE);
    sc = sha256Init();
    sha256Update(sc, cvcm, 0, 130);
    sha256Final(sc, hsh, 0);
    verifyEcdsa(io, PL_AT + MODERN_KEY_OFF, 65, io, PL_AT + MODERN_SIG_OFF, MODERN_SIG_LEN, hsh,
      FIXED_AT);
    stt = sha256Init();
    sha256Update(stt, io, PL_AT + MODERN_TBS_OFF, MODERN_TBS_LEN);
    sha256Final(stt, hsh, 32);
    verifyEcdsa(anch, 0, 65, io, PL_AT + MODERN_CSIG_OFF, MODERN_CSIG_LEN, hsh, 32);
    sha256Update(t, io, PL_AT + MODERN_CV_OFF, MODERN_CV_LEN);
    tf = sha256Copy(t);
    sha256Final(tf, hsh, 64);
    hmacSha256(sfk, hsh, 64, 32, hsh, 128);
    get(expectedB, hsh, 128, 32);
    sha256Update(t, io, PL_AT + MODERN_FIN_OFF, MODERN_FIN_LEN);
    ta = sha256Copy(t);
    sha256Final(ta, hsh, 96);
    memCopy(hsh, 96, labm, lCap.hole, 32);
    memCopy(hsh, 96, labm, lSap.hole, 32);
    cAp = hkdfExpand(master, labm, lCap.off, lCap.len, 32);
    sAp = hkdfExpand(master, labm, lSap.off, lSap.len, 32);
    cak = hkdfExpand(cAp, labm, lKey.off, lKey.len, 32);
    caiv = hkdfExpand(cAp, labm, lIv.off, lIv.len, 12);
    sak = hkdfExpand(sAp, labm, lKey.off, lKey.len, 32);
    saiv = hkdfExpand(sAp, labm, lIv.off, lIv.len, 12);
    release(master);
    release(z);
    release(cAp);
    release(sAp);
    /* The client Finished and the request */
    hmacSha256(cfk, hsh, 96, 32, io, FIN_AT + 4);
    aad[0] = 0x17;
    aad[1] = 3;
    aad[2] = 3;
    aad[3] = 0;
    aad[4] = 53;
    put(io, AAD_AT + 64, aad, 5);
    seal(ck, civ, 0, 0, io, AAD_AT + 64, 5, io, FIN_AT, 37);
    get(sealedFin, io, FIN_AT, 53);
    for (i = 0; i < REQUEST_LEN; i++)
        req[i] = request[i];
    req[REQUEST_LEN] = 0x17;
    for (i = 0; i < 16; i++)
        req[REQUEST_LEN + 1 + i] = 0;
    put(io, REQ_AT, req, 44);
    aad[4] = 44;
    put(io, AAD_AT + 80, aad, 5);
    seal(cak, caiv, 0, 0, io, AAD_AT + 80, 5, io, REQ_AT, REQUEST_LEN + 1);
    get(sealedReq, io, REQ_AT, 44);
    e0 = part(2);
    if (e0)
        return e0;

    /* Part 4: the response */
    for (i = 0; i < 85; i++)
        resp[i] = 0;
    for (i = 0; i < MODERN_RESPONSE_LEN; i++)
        resp[i] = modern_response[i];
    resp[MODERN_RESPONSE_LEN] = 0x17;
    aad[0] = 0x17;
    aad[3] = 0;
    aad[4] = 85;
    put(io, FL_AT, resp, 85);
    put(io, AAD_AT + 100, aad, 5);
    seal(sak, saiv, 0, 0, io, AAD_AT + 100, 5, io, FL_AT, MODERN_RESPONSE_LEN + 1);
    release(ck);
    release(civ);
    release(cfk);
    release(sfk);
    release(cak);
    release(caiv);
    release(sk);
    release(siv);
    get(respBuf, io, FL_AT, 85);
    release(sak);
    release(saiv);
    release(rnd);
    release(share);
    release(labm);
    release(io);
    release(hsh);
    release(cvcm);
    release(anch);
    release(t);
    return part(3);
}

/* ---------------------------------------------------------------- TLS 1.0 */

#define IO10 8192
#define P_CH 0
#define P_SRV 512
#define P_CKE 2800
#define P_SEED 3000
#define P_KSEED 3100
#define P_FSEED 3200
#define P_SSEED 3300
#define P_MAC 3400
#define P_SFIN 3500
#define P_APP 3600
#define P_RESP 5000

static unsigned char crB[32], ckeB[134], finB[32], plainB[32], verifyB[12], macB[16], appB[43],
    respB[97], macsB[16];

/* The 13 bytes that go in front of a record when its MAC is computed */
static void macHeader(unsigned char *p, unsigned long seq, unsigned char type, short len)
{
    short i;
    for (i = 0; i < 4; i++)
        p[i] = 0;
    p[4] = (unsigned char)(seq >> 24);
    p[5] = (unsigned char)(seq >> 16);
    p[6] = (unsigned char)(seq >> 8);
    p[7] = (unsigned char)seq;
    p[8] = type;
    p[9] = 3;
    p[10] = 1;
    p[11] = (unsigned char)(len >> 8);
    p[12] = (unsigned char)len;
}

static OSErr handshake10(void)
{
    OMMem rnd, io, hsh, anch, ms, ss, t, pms, master, kb, cs, ss_, m2, s2, m3, s3;
    unsigned char ch[45], seedBuf[77], macin[17], slot[45], app[13 + REQUEST_LEN + 16],
        resp[13 + 84], fseed[15], sseed[15];
    short i, n = REQUEST_LEN;
    OSErr e0;

    rnd = alloc(32);
    io = alloc(IO10);
    hsh = alloc(512);
    anch = alloc(PERIOD_ANCHOR_LEN);
    put(anch, 0, period_anchor, PERIOD_ANCHOR_LEN);
    ms = md5Init();
    ss = sha1Init();

    /* Part 1: the client random */
    randomBytes(rnd, 0, 32);
    get(crB, rnd, 0, 32);
    e0 = part(0);
    if (e0)
        return e0;
    ch[0] = 1;
    ch[1] = 0;
    ch[2] = 0;
    ch[3] = 41;
    ch[4] = 3;
    ch[5] = 1;
    for (i = 0; i < 32; i++)
        ch[6 + i] = crB[i];
    {
        static const unsigned char tail[7] = {0, 0, 2, 0, 4, 1, 0};
        for (i = 0; i < 7; i++)
            ch[38 + i] = tail[i];
    }

    /* Part 2: check the certificate, make the premaster secret, the keys and Finished */
    put(io, P_CH, ch, 45);
    put(io, P_SRV, period_srv, PERIOD_SRV_LEN);
    md5Update(ms, io, P_CH, 45);
    md5Update(ms, io, P_SRV, PERIOD_SRV_LEN);
    sha1Update(ss, io, P_CH, 45);
    sha1Update(ss, io, P_SRV, PERIOD_SRV_LEN);
    t = sha1Init();
    sha1Update(t, io, P_SRV + PERIOD_TBS_OFF, PERIOD_TBS_LEN);
    sha1Final(t, hsh, 0);
    verifyRsa(anch, 0, PERIOD_ANCHOR_LEN, io, P_SRV + PERIOD_SIG_OFF, PERIOD_SIG_LEN, hsh, 0);
    {
        static const unsigned char cke[6] = {0x10, 0, 0, 0x82, 0, 0x80};
        put(io, P_CKE, cke, 6);
    }
    pms = rsaWrap(io, P_SRV + PERIOD_KEY_OFF, PERIOD_KEY_LEN, io, P_CKE + 6);
    md5Update(ms, io, P_CKE, 134);
    sha1Update(ss, io, P_CKE, 134);
    for (i = 0; i < 13; i++)
        seedBuf[i] = "master secret"[i];
    for (i = 0; i < 32; i++) {
        seedBuf[13 + i] = crB[i];
        seedBuf[45 + i] = period_srv[6 + i];
    }
    put(io, P_SEED, seedBuf, 77);
    for (i = 0; i < 13; i++)
        seedBuf[i] = "key expansion"[i];
    for (i = 0; i < 32; i++) {
        seedBuf[13 + i] = period_srv[6 + i];
        seedBuf[45 + i] = crB[i];
    }
    put(io, P_KSEED, seedBuf, 77);
    master = prf(pms, io, P_SEED, 77, 48);
    release(pms);
    kb = prf(master, io, P_KSEED, 77, 64);
    cs = rc4Init(kb, 32, 16);
    ss_ = rc4Init(kb, 48, 16);
    for (i = 0; i < 15; i++)
        fseed[i] = "client finished"[i];
    put(io, P_FSEED, fseed, 15);
    m2 = md5Copy(ms);
    md5Final(m2, io, P_FSEED + 15);
    s2 = sha1Copy(ss);
    sha1Final(s2, io, P_FSEED + 31);
    macHeader(macin, 0, 22, 16);
    macin[13] = 0x14;
    macin[14] = 0;
    macin[15] = 0;
    macin[16] = 12;
    put(io, P_MAC, macin, 17);
    prfOut(master, io, P_FSEED, 51, io, P_MAC + 17, 12);
    md5Update(ms, io, P_MAC + 13, 16);
    sha1Update(ss, io, P_MAC + 13, 16);
    hmacMd5(kb, 0, 16, io, P_MAC, 29, io, P_MAC + 29);
    rc4Apply(cs, io, P_MAC + 13, 32);
    get(ckeB, io, P_CKE, 134);
    get(finB, io, P_MAC + 13, 32);
    e0 = part(1);
    if (e0)
        return e0;

    /* Part 3: check the server's Finished, and seal the request */
    macHeader(slot, 0, 22, 16);
    for (i = 0; i < 32; i++)
        slot[13 + i] = period_sfin[i];
    put(io, P_SFIN, slot, 45);
    rc4Apply(ss_, io, P_SFIN + 13, 32);
    hmacMd5(kb, 16, 16, io, P_SFIN, 29, hsh, 64);
    for (i = 0; i < 15; i++)
        sseed[i] = "server finished"[i];
    put(io, P_SSEED, sseed, 15);
    m3 = md5Copy(ms);
    md5Final(m3, io, P_SSEED + 15);
    s3 = sha1Copy(ss);
    sha1Final(s3, io, P_SSEED + 31);
    prfOut(master, io, P_SSEED, 51, hsh, 32, 12);
    macHeader(app, 1, 23, n);
    for (i = 0; i < n; i++)
        app[13 + i] = request[i];
    for (i = 0; i < 16; i++)
        app[13 + n + i] = 0;
    put(io, P_APP, app, 13 + n + 16);
    hmacMd5(kb, 0, 16, io, P_APP, 13 + n, io, P_APP + 13 + n);
    rc4Apply(cs, io, P_APP + 13, n + 16);
    get(plainB, io, P_SFIN + 13, 32);
    get(verifyB, hsh, 32, 12);
    get(macB, hsh, 64, 16);
    get(appB, io, P_APP + 13, n + 16);
    e0 = part(2);
    if (e0)
        return e0;

    /* Part 4: the response */
    macHeader(resp, 1, 23, 68);
    for (i = 0; i < 84; i++)
        resp[13 + i] = i < PERIOD_RESPONSE_LEN ? period_response[i] : 0;
    put(io, P_RESP, resp, 13 + 84);
    rc4Apply(ss_, io, P_RESP + 13, 84);
    hmacMd5(kb, 16, 16, io, P_RESP, 13 + 84 - 16, hsh, 128);
    release(kb);
    release(master);
    release(cs);
    release(ss_);
    get(respB, io, P_RESP, 13 + 84);
    get(macsB, hsh, 128, 16);
    release(rnd);
    release(io);
    release(hsh);
    release(anch);
    release(ms);
    release(ss);
    return part(3);
}

/* ---------------------------------------------------------------- timing */

static double cycleDiff(unsigned long h1, unsigned long l1, unsigned long h0, unsigned long l0)
{
    return (double)(h1 - h0) * 4294967296.0 + (double)l1 - (double)l0;
}

/* Finds the built-ins a handshake needs */
static OSErr lookUp(const short *list, short count)
{
    short i;
    OSErr e = noErr;
    for (i = 0; i < count && e == noErr; i++)
        e = OMGetBuiltin(ctx, fnName[list[i]], 1, &fn[list[i]]);
    return e;
}

/* Times the setup calls. Each loop runs for at least two seconds. */
static OSErr timeSetup(Row *r)
{
    unsigned long start, reps;
    OMContextRef c;
    OMStreamRef s;
    OSErr e;
    unsigned long micros[3], repeats[3];
    short k;
    for (k = 0; k < 3; k++) {
        reps = 0;
        e = noErr;
        if (k == 1) {
            e = OMOpenContext(device, &c);
            if (e)
                return e;
        }
        start = TickCount();
        do {
            if (k == 0) {
                e = OMOpenContext(device, &c);
                if (!e)
                    e = OMCloseContext(c);
            } else if (k == 1) {
                e = OMCreateStream(c, &s);
                if (!e)
                    e = OMDestroyStream(s);
            } else {
                e = OMOpenContext(device, &c);
                if (!e)
                    e = lookUp(modernFns, MODERN_FNS);
                if (!e)
                    e = OMCloseContext(c);
            }
            reps++;
        } while (!e && TickCount() - start < MIN_TICKS);
        micros[k] = (unsigned long)((double)(TickCount() - start) * 1000000.0 / 60.0 / reps + 0.5);
        repeats[k] = reps;
        if (k == 1)
            OMCloseContext(c);
        if (e)
            return e;
    }
    for (k = 0; k < 3; k++)
        r->setupMicros[k] = micros[k], r->setupRepeats[k] = repeats[k];
    r->which = 0;
    return noErr;
}

static OSErr timeHandshake(short which, Row *r)
{
    OSErr e;
    unsigned long reps = 0, total = 0, h0, l0, h1, l1, cmds0, bus0h, bus0l;
    OMContextStatistics s0, s1;
    short i;
    e = lookUp(which == 1 ? modernFns : periodFns, which == 1 ? MODERN_FNS : PERIOD_FNS);
    if (e)
        return e;
    /* One run first, so the first-use costs aren't in the numbers */
    segStart = TickCount();
    for (i = 0; i < 4; i++)
        segTicks[i] = 0;
    err_ = noErr;
    e = which == 1 ? handshake13() : handshake10();
    if (e)
        return e;
    OMRefreshDevice(device);
    OMGetStatus(&snapshot);
    cmds0 = snapshot.devices[device - 1].commands;
    bus0h = snapshot.devices[device - 1].busHigh;
    bus0l = snapshot.devices[device - 1].busLow;
    e = OMGetStatistics(ctx, &s0);
    if (e)
        return e;
    h0 = s0.cyclesHigh;
    l0 = s0.cyclesLow;
    for (i = 0; i < 4; i++)
        segTicks[i] = 0;
    do {
        segStart = TickCount();
        err_ = noErr;
        e = which == 1 ? handshake13() : handshake10();
        if (e)
            return e;
        reps++;
        total = segTicks[0] + segTicks[1] + segTicks[2] + segTicks[3];
    } while (total < MIN_TICKS);
    OMGetStatus(&snapshot);
    r->commands = (snapshot.devices[device - 1].commands - cmds0 + reps / 2) / reps;
    OMRefreshDevice(device);
    OMGetStatus(&snapshot);
    e = OMGetStatistics(ctx, &s1);
    if (e)
        return e;
    h1 = s1.cyclesHigh;
    l1 = s1.cyclesLow;
    r->deviceMicros = (unsigned long)(cycleDiff(h1, l1, h0, l0) * 1000000.0 / info.clockHz / reps + 0.5);
    r->busMicros = (unsigned long)(cycleDiff(snapshot.devices[device - 1].busHigh,
                                             snapshot.devices[device - 1].busLow, bus0h, bus0l) *
                                       1000000.0 / info.clockHz / reps + 0.5);
    r->which = which;
    r->repeats = reps;
    r->ticks = total;
    for (i = 0; i < 4; i++)
        r->part[i] = segTicks[i];
    return noErr;
}

/* ---------------------------------------------------------------- results file */

static void appendNum(Handle h, unsigned long n)
{
    Str15 s;
    NumStr(n, s);
    PtrAndHand(s + 1, h, s[0]);
}

static void appendText(Handle h, const char *s)
{
    short n = 0;
    while (s[n])
        n++;
    PtrAndHand(s, h, n);
}

/* One line of the file: a name, the repeats, the ticks, the microseconds and the commands */
static void csvLine(Handle h, const char *name, unsigned long reps, unsigned long ticks,
                    unsigned long micros, long commands)
{
    appendText(h, name);
    appendText(h, ",");
    appendNum(h, reps);
    appendText(h, ",");
    appendNum(h, ticks);
    appendText(h, ",");
    appendNum(h, micros);
    appendText(h, ",");
    if (commands >= 0)
        appendNum(h, commands);
    appendText(h, "\r");
}

static unsigned long perRep(unsigned long ticks, unsigned long reps)
{
    return (unsigned long)((double)ticks * 1000000.0 / 60.0 / reps + 0.5);
}

static OSErr saveCsv(void)
{
    static const char *const partNames[2][4] = {
        {"tls13 part 1 random bytes and key share", "tls13 part 2 key exchange and key schedule",
         "tls13 part 3 verify the server and answer", "tls13 part 4 response"},
        {"tls10 part 1 random bytes", "tls10 part 2 certificate and keys and Finished",
         "tls10 part 3 check Finished and seal request", "tls10 part 4 response"}};
    Handle h = NewHandle(0);
    short vref, ref, i, k;
    long count;
    OSErr err;
    if (!h)
        return memFullErr;
    appendText(h, "item,repeats,total ticks (1/60 s),microseconds each,scsi commands each\r");
    for (i = 0; i < rowCount; i++) {
        const Row *r = &rows[i];
        unsigned long whole;
        const char *nm = r->which == 1 ? "tls13" : "tls10";
        if (r->which == 0) {
            static const char *const setupNames[3] = {
                "setup open and close a context", "setup create and destroy a stream",
                "setup open a context and find the 14 functions of the TLS 1.3 handshake and close it"};
            for (k = 0; k < 3; k++) {
                appendText(h, setupNames[k]);
                appendText(h, ",");
                appendNum(h, r->setupRepeats[k]);
                appendText(h, ",,");
                appendNum(h, r->setupMicros[k]);
                appendText(h, ",\r");
            }
            continue;
        }
        for (k = 0; k < 4; k++)
            csvLine(h, partNames[r->which - 1][k], r->repeats, r->part[k], perRep(r->part[k], r->repeats), -1);
        whole = perRep(r->ticks, r->repeats);
        {
            char line[40];
            short n = 0;
            const char *p = nm;
            while (*p)
                line[n++] = *p++;
            p = " whole handshake";
            while (*p)
                line[n++] = *p++;
            line[n] = 0;
            csvLine(h, line, r->repeats, r->ticks, whole, r->commands);
            n = 0;
            p = nm;
            while (*p)
                line[n++] = *p++;
            p = " device compute";
            while (*p)
                line[n++] = *p++;
            line[n] = 0;
            csvLine(h, line, r->repeats, 0, r->deviceMicros, -1);
            n = 0;
            p = nm;
            while (*p)
                line[n++] = *p++;
            p = " bus";
            while (*p)
                line[n++] = *p++;
            line[n] = 0;
            csvLine(h, line, r->repeats, 0, r->busMicros, -1);
            n = 0;
            p = nm;
            while (*p)
                line[n++] = *p++;
            p = " other";
            while (*p)
                line[n++] = *p++;
            line[n] = 0;
            csvLine(h, line, r->repeats, 0,
                    whole > r->deviceMicros + r->busMicros ? whole - r->deviceMicros - r->busMicros : 0, -1);
        }
    }
    err = GetVol(NULL, &vref);
    if (err == noErr) {
        FSDelete(CSV_NAME, vref);
        err = Create(CSV_NAME, vref, 'ttxt', 'TEXT');
    }
    if (err == noErr)
        err = FSOpen(CSV_NAME, vref, &ref);
    if (err == noErr) {
        HLock(h);
        count = GetHandleSize(h);
        err = FSWrite(ref, &count, *h);
        FSClose(ref);
        FlushVol(NULL, vref);
    }
    DisposeHandle(h);
    return err;
}

/* ---------------------------------------------------------------- the program */

static void start(void)
{
    long version;
    Str255 id;
    OSErr err;
    deviceLine[0] = 0;
    makeLabels();
    if (OMGetManagerVersion(&version) != noErr) {
        GetStr(STRINGS, strNoManager, status);
        return;
    }
    if (OMGetPreferredDevice(&device) != noErr || OMGetDeviceInfo(device, &info) != noErr) {
        GetStr(STRINGS, strNoDevice, status);
        return;
    }
    err = OMOpenContext(device, &ctx);
    if (!err)
        err = OMCreateStream(ctx, &st);
    if (err) {
        say(strNoContext, err);
        return;
    }
    GetStr(STRINGS, strDevice, deviceLine);
    NumStr(info.scsiID, id);
    Fill(deviceLine, info.name, id, NULL, NULL);
    ready = true;
}

/* Runs the next case, which takes a few seconds */
static void step(void)
{
    Row row;
    Str255 name;
    OSErr err;
    short c = nextCase++;
    if (c >= 3) {
        finished = true;
        err = saveCsv();
        if (err) {
            say(strNotSaved, err);
        } else {
            Str255 file;
            GetStr(STRINGS, strSaved, status);
            file[0] = 0;
            Append(file, CSV_NAME);
            Fill(status, file, NULL, NULL, NULL);
        }
        drawWindow();
        return;
    }
    GetStr(STRINGS, c == 0 ? strSetupName : c == 1 ? strModernName : strPeriodName, name);
    GetStr(STRINGS, strRunning, status);
    Fill(status, name, NULL, NULL, NULL);
    drawWindow();
    row.repeats = 0;
    err = c == 0 ? timeSetup(&row) : timeHandshake(c, &row);
    if (err) {
        say(strCallFailed, err);
        finished = true;
    } else {
        rows[rowCount++] = row;
    }
    drawWindow();
}

static void menu(long choice)
{
    short id = choice >> 16, item = choice & 0xFFFF;
    Str255 name;
    if (id == menuApple) {
        if (item == 1) {
            Alert(aboutAlert, NULL);
        } else {
            GetMenuItemText(GetMenuHandle(menuApple), item, name);
            OpenDeskAcc(name);
            SetPort(win);
        }
    } else if (id == menuFile && item == 1) {
        quit = true;
    }
    HiliteMenu(0);
}

static void mouse(EventRecord *ev)
{
    WindowPtr w;
    switch (FindWindow(ev->where, &w)) {
    case inMenuBar:
        menu(MenuSelect(ev->where));
        break;
    case inSysWindow:
        SystemClick(ev, w);
        break;
    case inDrag: {
        Rect bounds = qd.screenBits.bounds;
        DragWindow(w, ev->where, &bounds);
        break;
    }
    }
}

int main(void)
{
    EventRecord ev;
    Rect r;
    Str255 s;
    Handle bar;

    InitGraf(&qd.thePort);
    InitFonts();
    InitWindows();
    InitMenus();
    TEInit();
    InitDialogs(NULL);
    InitCursor();
    FlushEvents(everyEvent, 0);
    bar = GetNewMBar(128);
    SetMenuBar(bar);
    AppendResMenu(GetMenuHandle(menuApple), 'DRVR');
    DrawMenuBar();
    SetRect(&r, 16, 40, 496, 330);
    GetStr(STRINGS, strTitle, s);
    win = NewWindow(NULL, &r, s, true, noGrowDocProc, (WindowPtr)-1, false, 0);
    SetPort(win);
    drawWindow();
    start();
    drawWindow();
    finished = !ready;

    while (!quit) {
        if (!GetNextEvent(everyEvent, &ev)) {
            SystemTask();
            if (!finished)
                step();
            continue;
        }
        switch (ev.what) {
        case mouseDown:
            mouse(&ev);
            break;
        case keyDown:
            if (ev.modifiers & cmdKey)
                menu(MenuKey(ev.message & charCodeMask));
            break;
        case updateEvt:
            if ((WindowPtr)ev.message == win) {
                BeginUpdate(win);
                drawWindow();
                EndUpdate(win);
            }
            break;
        }
    }
    return 0;
}
