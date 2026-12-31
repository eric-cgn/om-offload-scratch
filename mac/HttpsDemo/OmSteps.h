/*
 * Thin wrappers around the Om library for the HTTPS demo. Each wrapper makes one call, adds it
 * to the totals and writes one line of the connection log, so the TLS code stays readable.
 * They change nothing in the library. Memory is named in the log by the name the program gave
 * it, and the log never shows a secret, only the handle's name and its purpose.
 */
#ifndef OMSTEPS_H
#define OMSTEPS_H

#include "OMBuiltins.h"
#include "OffloadManager.h"

/* What the summary at the end of the log counts */
typedef struct {
    unsigned long steps;     /* Steps queued: allocations, copies and launches */
    unsigned long waits;     /* Times the program waited for the device */
    unsigned long toDevice;  /* Bytes copied to the device */
    unsigned long fromDevice;
    unsigned long callUs;    /* Time inside Om calls */
    unsigned long deviceUs;  /* Time waiting for the device, with nothing else to do */
    unsigned long networkUs; /* Time waiting for the network, with nothing else to do */
    unsigned long bothUs;    /* Time waiting for both at once */
} OmTotals;

extern OmTotals omTotals;
extern OSErr osErr; /* The first error from a queued step since the last wait */

/* The built-ins the handshake launches */
enum {
    bRandom, bKeygen, bFinish, bShaInit, bShaUpdate, bShaFinal, bShaCopy, bHkdfZero, bHkdfExtract,
    bHkdfExpand, bHmac, bVerifyEc, bVerifyRsa, bSeal, bOpen, bMemCopy, bCount
};

/* Microseconds from a clock that never goes back, or ticks scaled to microseconds */
unsigned long OsNow(void);

/* Opens the context and stream and looks up the built-ins. It logs each call. */
OSErr OsOpen(OMDeviceInfo *info, short *device);
void OsClose(void);
/* The device's computing time so far, in microseconds, from the statistics call. 0 when the
 * device has no timing model. */
unsigned long OsDeviceMicros(void);
unsigned long OsClockHz(void);

OMMem OsAlloc(const char *name, long size, const char *why);
void OsFree(OMMem m);
void OsPut(OMMem m, long offset, const void *p, long length, const char *why);
void OsGet(void *p, OMMem m, long offset, long length, const char *why);
/* Marks a point on the stream and says what it is for. OsDone says whether it has happened,
 * without waiting. It frees the event when it has. A failed step comes back as the error. */
OSErr OsMark(OMEvent *ev, const char *label);
OSErr OsDone(OMEvent ev, const char *label, Boolean *done);
/* Waits for the stream, for the setup calls */
OSErr OsWait(const char *label);

OMMem OsRandom(OMMem out, unsigned long offset, unsigned long length, const char *why);
OMMem OsKeygen(const char *name, OMMem share, unsigned long offset, const char *why);
OMMem OsFinish(const char *name, OMMem state, OMMem share, unsigned long offset, const char *why);
OMMem OsShaInit(const char *name, const char *why);
void OsShaUpdate(OMMem state, OMMem data, unsigned long offset, unsigned long length, const char *why);
void OsShaFinal(OMMem state, OMMem out, unsigned long offset, const char *why);
OMMem OsShaCopy(const char *name, OMMem state, const char *why);
OMMem OsHkdfZero(const char *name, const char *why);
OMMem OsHkdfExtract(const char *name, OMMem salt, OMMem key, const char *why);
OMMem OsHkdfExpand(const char *name, OMMem key, OMMem info, unsigned long offset,
                   unsigned long length, unsigned long size, const char *why);
void OsHmac(OMMem key, OMMem data, unsigned long offset, unsigned long length, OMMem out,
            unsigned long outOffset, const char *why);
void OsVerifyEc(OMMem key, unsigned long keyOffset, unsigned long keyLength, OMMem sig,
                unsigned long sigOffset, unsigned long sigLength, OMMem hash,
                unsigned long hashOffset, const char *why);
void OsVerifyRsa(OMMem key, unsigned long keyOffset, unsigned long keyLength, OMMem sig,
                 unsigned long sigOffset, unsigned long sigLength, OMMem hash,
                 unsigned long hashOffset, const char *why);
void OsSeal(OMMem key, OMMem iv, unsigned long seqHigh, unsigned long seqLow, OMMem aad,
            unsigned long aadOffset, unsigned long aadLength, OMMem data, unsigned long offset,
            unsigned long length, const char *why);
void OsOpenRecord(OMMem key, OMMem iv, unsigned long seqHigh, unsigned long seqLow, OMMem aad,
                  unsigned long aadOffset, unsigned long aadLength, OMMem data,
                  unsigned long offset, unsigned long length, const char *why);
void OsCopy(OMMem src, unsigned long srcOffset, OMMem dst, unsigned long dstOffset,
            unsigned long length, const char *why);

#endif
