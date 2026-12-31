/* Wrappers around the Om library for the HTTPS demo. OmSteps.h describes them. */
#include <Events.h>
#include <Memory.h>
#include <OSUtils.h>
#include "OmSteps.h"
#include "Log.h"

OmTotals omTotals;
OSErr osErr;

static OMContextRef ctx;
static OMStreamRef st;
static OMFunctionRef fn[bCount];
static OMDeviceInfo devInfo;

static const unsigned char *const names[bCount] = {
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
    (const unsigned char *)"\x15" "sig.rsa.sha256.verify",
    (const unsigned char *)"\x1a" "aead.chacha20poly1305.seal",
    (const unsigned char *)"\x1a" "aead.chacha20poly1305.open",
    (const unsigned char *)"\x08" "mem.copy"};

/* ------------------------------------------------------------------ time */

unsigned long OsNow(void)
{
    return TickCount() * 16667UL;
}

#define TIMED_BEGIN unsigned long t0_ = OsNow()
#define TIMED_END omTotals.callUs += OsNow() - t0_

/* ------------------------------------------------------------------ names */

#define MAX_NAMES 64
static struct {
    OMMem mem;
    char name[16];
} reg[MAX_NAMES];
static char anon[8][12];
static short anonAt;

static void setName(OMMem m, const char *name)
{
    short i, k = -1;
    for (i = 0; i < MAX_NAMES; i++) {
        if (reg[i].mem == m) {
            k = i;
            break;
        }
        if (k < 0 && reg[i].mem == 0)
            k = i;
    }
    if (k < 0 || !m)
        return;
    reg[k].mem = m;
    for (i = 0; i < 15 && name[i]; i++)
        reg[k].name[i] = name[i];
    reg[k].name[i] = 0;
}

static const char *nameOf(OMMem m)
{
    short i;
    for (i = 0; i < MAX_NAMES; i++)
        if (reg[i].mem == m && m)
            return reg[i].name;
    anonAt = (anonAt + 1) & 7;
    LogFormat(anon[anonAt], sizeof anon[0], "mem%lu", (unsigned long)m);
    return anon[anonAt];
}

static void forget(OMMem m)
{
    short i;
    for (i = 0; i < MAX_NAMES; i++)
        if (reg[i].mem == m)
            reg[i].mem = 0;
}

static void note(OSErr e)
{
    if (e && !osErr)
        osErr = e;
}

/* ------------------------------------------------------------------ setup */

OSErr OsOpen(OMDeviceInfo *info, short *device)
{
    short d, i;
    OSErr e;
    long version;
    unsigned long t0 = OsNow();
    if (OMGetManagerVersion(&version) != noErr)
        return omErrNoManager;
    if (OMGetPreferredDevice(&d) != noErr || OMGetDeviceInfo(d, &devInfo) != noErr)
        return omErrBadDevice;
    *info = devInfo;
    *device = d;
    {
        char name[40];
        short k, n = devInfo.name[0] < 39 ? devInfo.name[0] : 39;
        for (k = 0; k < n; k++)
            name[k] = (char)devInfo.name[k + 1];
        name[n] = 0;
        LogCall("OMGetPreferredDevice: %s, SCSI ID %d, clock %lu MHz", name, devInfo.scsiID,
                devInfo.clockHz / 1000000UL);
    }
    e = OMOpenContext(d, &ctx);
    LogCall("OMOpenContext: a context for this program's device memory%s", e ? " (failed)" : "");
    if (e)
        return e;
    e = OMCreateStream(ctx, &st);
    LogCall("OMCreateStream: one ordered queue for all the steps%s", e ? " (failed)" : "");
    if (e)
        return e;
    for (i = 0; i < bCount && !e; i++)
        e = OMGetBuiltin(ctx, names[i], 1, &fn[i]);
    LogCall("OMGetBuiltin x%d: %s", bCount, "random, kex, sha256, hkdf, hmac, ecdsa, rsa, chacha20poly1305, mem.copy");
    omTotals.callUs += OsNow() - t0;
    return e;
}

void OsClose(void)
{
    if (st)
        OMDestroyStream(st);
    if (ctx)
        OMCloseContext(ctx);
    st = 0;
    ctx = 0;
    LogCall("OMDestroyStream, OMCloseContext: free everything the program had on the device");
}

unsigned long OsClockHz(void)
{
    return devInfo.clockHz;
}

unsigned long OsDeviceMicros(void)
{
    OMContextStatistics s;
    double cycles;
    if (!ctx || !devInfo.clockHz || OMGetStatistics(ctx, &s) != noErr)
        return 0;
    cycles = (double)s.cyclesHigh * 4294967296.0 + (double)s.cyclesLow;
    return (unsigned long)(cycles * 1000000.0 / (double)devInfo.clockHz);
}

/* ------------------------------------------------------------------ memory and copies */

OMMem OsAlloc(const char *name, long size, const char *why)
{
    OMMem m = 0;
    TIMED_BEGIN;
    note(OMMemAlloc(st, size, &m));
    TIMED_END;
    setName(m, name);
    omTotals.steps++;
    LogCall("OMMemAlloc %ld -> %s: %s", size, name, why);
    return m;
}

void OsFree(OMMem m)
{
    TIMED_BEGIN;
    LogCall("OMMemFree %s", nameOf(m));
    note(OMMemFree(st, m));
    TIMED_END;
    omTotals.steps++;
    forget(m);
}

void OsPut(OMMem m, long offset, const void *p, long length, const char *why)
{
    TIMED_BEGIN;
    note(OMCopyToDevice(st, m, offset, p, length));
    TIMED_END;
    omTotals.steps++;
    omTotals.toDevice += length;
    LogCall("OMCopyToDevice %s+%ld, %ld bytes: %s", nameOf(m), offset, length, why);
}

void OsGet(void *p, OMMem m, long offset, long length, const char *why)
{
    TIMED_BEGIN;
    note(OMCopyFromDevice(st, p, m, offset, length));
    TIMED_END;
    omTotals.steps++;
    omTotals.fromDevice += length;
    LogCall("OMCopyFromDevice %s+%ld, %ld bytes: %s", nameOf(m), offset, length, why);
}

OSErr OsMark(OMEvent *ev, const char *label)
{
    OSErr e;
    TIMED_BEGIN;
    e = OMEventRecord(st, ev);
    TIMED_END;
    LogCall("OMEventRecord: %s", label);
    return e;
}

OSErr OsDone(OMEvent ev, const char *label, Boolean *done)
{
    OSErr e;
    TIMED_BEGIN;
    *done = false;
    e = OMEventQuery(ev, done);
    TIMED_END;
    if (e || *done) {
        OMEventFree(ev);
        omTotals.waits++;
        if (e)
            LogCall("OMEventQuery: %s ended with error %d", label, (int)e);
        else
            LogCall("OMEventQuery: %s is done", label);
        if (e)
            return e;
        if (osErr) {
            e = osErr;
            osErr = noErr;
        }
    }
    return e;
}

OSErr OsWait(const char *label)
{
    OSErr e;
    unsigned long t0 = OsNow();
    e = OMStreamWait(st, 600);
    omTotals.deviceUs += OsNow() - t0;
    omTotals.waits++;
    LogCall("OMStreamWait: %s%s", label, e ? " (failed)" : "");
    if (!e && osErr)
        e = osErr;
    osErr = noErr;
    return e;
}

/* ------------------------------------------------------------------ launches */

static OMMem go(short f, const void *args, long length)
{
    OMMem made = 0;
    TIMED_BEGIN;
    note(OMLaunch(st, fn[f], args, length, &made));
    TIMED_END;
    omTotals.steps++;
    return made;
}

OMMem OsRandom(OMMem out, unsigned long offset, unsigned long length, const char *why)
{
    OMRandomBytesArgs a;
    a.out = out;
    a.offset = offset;
    a.length = length;
    LogCall("OMLaunch random.bytes (%s+%lu, %lu): %s", nameOf(out), offset, length, why);
    return go(bRandom, &a, sizeof a);
}

OMMem OsKeygen(const char *name, OMMem share, unsigned long offset, const char *why)
{
    OMKexX25519mlkem768KeygenArgs a;
    OMMem m;
    a.share = share;
    a.offset = offset;
    m = go(bKeygen, &a, sizeof a);
    setName(m, name);
    LogCall("OMLaunch kex.x25519mlkem768.keygen (%s+%lu) -> %s: %s", nameOf(share), offset, name, why);
    return m;
}

OMMem OsFinish(const char *name, OMMem state, OMMem share, unsigned long offset, const char *why)
{
    OMKexX25519mlkem768FinishArgs a;
    OMMem m;
    a.state = state;
    a.share = share;
    a.offset = offset;
    m = go(bFinish, &a, sizeof a);
    setName(m, name);
    LogCall("OMLaunch kex.x25519mlkem768.finish (%s, %s+%lu) -> %s: %s", nameOf(state), nameOf(share),
            offset, name, why);
    return m;
}

OMMem OsShaInit(const char *name, const char *why)
{
    OMMem m = go(bShaInit, NULL, 0);
    setName(m, name);
    LogCall("OMLaunch hash.sha256.init () -> %s: %s", name, why);
    return m;
}

void OsShaUpdate(OMMem state, OMMem data, unsigned long offset, unsigned long length, const char *why)
{
    OMSha256UpdateArgs a;
    a.state = state;
    a.data = data;
    a.offset = offset;
    a.length = length;
    go(bShaUpdate, &a, sizeof a);
    LogCall("OMLaunch hash.sha256.update (%s, %s+%lu, %lu): %s", nameOf(state), nameOf(data), offset,
            length, why);
}

void OsShaFinal(OMMem state, OMMem out, unsigned long offset, const char *why)
{
    OMSha256FinalArgs a;
    a.state = state;
    a.out = out;
    a.offset = offset;
    go(bShaFinal, &a, sizeof a);
    LogCall("OMLaunch hash.sha256.final (%s, %s+%lu): %s", nameOf(state), nameOf(out), offset, why);
}

OMMem OsShaCopy(const char *name, OMMem state, const char *why)
{
    OMSha256CopyArgs a;
    OMMem m;
    a.state = state;
    m = go(bShaCopy, &a, sizeof a);
    setName(m, name);
    LogCall("OMLaunch hash.sha256.copy (%s) -> %s: %s", nameOf(state), name, why);
    return m;
}

OMMem OsHkdfZero(const char *name, const char *why)
{
    OMMem m = go(bHkdfZero, NULL, 0);
    setName(m, name);
    LogCall("OMLaunch hkdf.sha256.zero () -> %s: %s", name, why);
    return m;
}

OMMem OsHkdfExtract(const char *name, OMMem salt, OMMem key, const char *why)
{
    OMHkdfSha256ExtractArgs a;
    OMMem m;
    a.salt = salt;
    a.key = key;
    m = go(bHkdfExtract, &a, sizeof a);
    setName(m, name);
    LogCall("OMLaunch hkdf.sha256.extract (%s, %s) -> %s: %s", nameOf(salt), nameOf(key), name, why);
    return m;
}

OMMem OsHkdfExpand(const char *name, OMMem key, OMMem info, unsigned long offset,
                   unsigned long length, unsigned long size, const char *why)
{
    OMHkdfSha256ExpandArgs a;
    OMMem m;
    a.key = key;
    a.info = info;
    a.offset = offset;
    a.length = length;
    a.size = size;
    m = go(bHkdfExpand, &a, sizeof a);
    setName(m, name);
    LogCall("OMLaunch hkdf.sha256.expand (%s, %s, %lu) -> %s: %s", nameOf(key), nameOf(info), size, name,
            why);
    return m;
}

void OsHmac(OMMem key, OMMem data, unsigned long offset, unsigned long length, OMMem out,
            unsigned long outOffset, const char *why)
{
    OMHmacSha256Args a;
    a.key = key;
    a.data = data;
    a.offset = offset;
    a.length = length;
    a.out = out;
    a.outOffset = outOffset;
    go(bHmac, &a, sizeof a);
    LogCall("OMLaunch hmac.sha256 (%s, %s+%lu, %lu, %s+%lu): %s", nameOf(key), nameOf(data), offset,
            length, nameOf(out), outOffset, why);
}

static void verifyLog(const char *fn_, OMMem key, unsigned long keyOffset, unsigned long keyLength,
                      OMMem sig, unsigned long sigOffset, unsigned long sigLength, OMMem hash,
                      unsigned long hashOffset, const char *why)
{
    LogCall("OMLaunch %s (%s+%lu %lu bytes, %s+%lu %lu bytes, %s+%lu): %s", fn_, nameOf(key), keyOffset,
            keyLength, nameOf(sig), sigOffset, sigLength, nameOf(hash), hashOffset, why);
}

void OsVerifyEc(OMMem key, unsigned long keyOffset, unsigned long keyLength, OMMem sig,
                unsigned long sigOffset, unsigned long sigLength, OMMem hash,
                unsigned long hashOffset, const char *why)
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
    go(bVerifyEc, &a, sizeof a);
    verifyLog("sig.ecdsa.p256.verify", key, keyOffset, keyLength, sig, sigOffset, sigLength, hash,
              hashOffset, why);
}

void OsVerifyRsa(OMMem key, unsigned long keyOffset, unsigned long keyLength, OMMem sig,
                 unsigned long sigOffset, unsigned long sigLength, OMMem hash,
                 unsigned long hashOffset, const char *why)
{
    OMSigRsaSha256VerifyArgs a;
    a.key = key;
    a.keyOffset = keyOffset;
    a.keyLength = keyLength;
    a.sig = sig;
    a.sigOffset = sigOffset;
    a.sigLength = sigLength;
    a.hash = hash;
    a.hashOffset = hashOffset;
    go(bVerifyRsa, &a, sizeof a);
    verifyLog("sig.rsa.sha256.verify", key, keyOffset, keyLength, sig, sigOffset, sigLength, hash,
              hashOffset, why);
}

void OsSeal(OMMem key, OMMem iv, unsigned long seqHigh, unsigned long seqLow, OMMem aad,
            unsigned long aadOffset, unsigned long aadLength, OMMem data, unsigned long offset,
            unsigned long length, const char *why)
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
    go(bSeal, &a, sizeof a);
    LogCall("OMLaunch aead.chacha20poly1305.seal (%s, %s, seq %lu, %s+%lu, %s+%lu, %lu bytes): %s",
            nameOf(key), nameOf(iv), seqLow, nameOf(aad), aadOffset, nameOf(data), offset, length, why);
}

void OsOpenRecord(OMMem key, OMMem iv, unsigned long seqHigh, unsigned long seqLow, OMMem aad,
                  unsigned long aadOffset, unsigned long aadLength, OMMem data,
                  unsigned long offset, unsigned long length, const char *why)
{
    OMAeadChacha20poly1305OpenArgs a;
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
    go(bOpen, &a, sizeof a);
    LogCall("OMLaunch aead.chacha20poly1305.open (%s, %s, seq %lu, %s+%lu, %s+%lu, %lu bytes): %s",
            nameOf(key), nameOf(iv), seqLow, nameOf(aad), aadOffset, nameOf(data), offset, length, why);
}

void OsCopy(OMMem src, unsigned long srcOffset, OMMem dst, unsigned long dstOffset,
            unsigned long length, const char *why)
{
    OMMemCopyArgs a;
    a.src = src;
    a.srcOffset = srcOffset;
    a.dst = dst;
    a.dstOffset = dstOffset;
    a.length = length;
    go(bMemCopy, &a, sizeof a);
    LogCall("OMLaunch mem.copy (%s+%lu, %s+%lu, %lu): %s", nameOf(src), srcOffset, nameOf(dst), dstOffset,
            length, why);
}
