/*
 * Devices, programs and contexts, and the entries of the dispatch table.
 *
 * Each program that opens a context is a client. The manager tells programs apart this way.
 * With the Process Manager (System 7), a program is its process serial number. Under
 * MultiFinder on System 6, each program runs in its own application heap, and a program is the
 * address of that heap. Without MultiFinder, only one program runs at a time, and a program is
 * a count that goes up each time a program starts or quits. The ExitToShell patch closes a
 * program's contexts when it quits, and when it crashes back to the Finder, since the system
 * error handler's Resume also ends in ExitToShell. Without MultiFinder, a program can also
 * hand over to another with Launch, so the Launch patch does the same there. With the Process
 * Manager, OMGetStatus also closes the contexts of any process that no longer exists.
 */

#include <Events.h>
#include <Gestalt.h>
#include <Memory.h>
#include <OSUtils.h>
#include <Processes.h>
#include <Traps.h>
#include "Manager.h"

Globals g;

#define LMCurApName ((StringPtr)0x910)

static unsigned char inq[44];

/* The manager's buffers for a device, sized to what the device takes and what the Mac has.
 * A SEND is at least one full launch. More room lets more steps share a SEND, and a Mac with
 * more memory can afford more. */
static OSErr makeBuffers(Device *dev)
{
    long memTop = *(long *)0x108; /* MemTop */
    long out = memTop / 128, in = memTop / 256;
    unsigned char *newOut, *newIn;
    if (out < MIN_SEND)
        out = MIN_SEND;
    if (out > (long)dev->maxSend)
        out = dev->maxSend;
    if (in < MIN_RECEIVE)
        in = MIN_RECEIVE;
    if (in > (long)dev->maxReceive)
        in = dev->maxReceive;
    if (dev->out && out == dev->outSize && in == dev->inSize)
        return noErr;
    newOut = (unsigned char *)NewPtrSys(out);
    newIn = (unsigned char *)NewPtrSys(in);
    if (!newOut || !newIn) {
        if (newOut)
            DisposePtr((Ptr)newOut);
        if (newIn)
            DisposePtr((Ptr)newIn);
        return dev->out ? noErr : memFullErr; /* The buffers it has do for now. */
    }
    if (dev->out) {
        DisposePtr((Ptr)dev->out);
        DisposePtr((Ptr)dev->in);
        g.systemHeapBytes -= dev->outSize + dev->inSize;
    }
    dev->out = newOut;
    dev->in = newIn;
    dev->outSize = out;
    dev->inSize = in;
    g.systemHeapBytes += out + in;
    return noErr;
}

/* Asks the device for its info and its built-ins */
OSErr ProbeDevice(Device *dev)
{
    OMDeviceInfo *info = &dev->s.info;
    unsigned char first[4];
    const unsigned char *p = g.reply;
    long at, i, n;
    OSErr err;
    /* The queue isn't ready until the device has said what it takes. */
    if (!dev->out) {
        dev->maxSend = MIN_SEND;
        dev->maxReceive = MIN_RECEIVE;
        err = makeBuffers(dev);
        if (err)
            return err;
    }
    err = WireRequest(dev, wireDeviceInfo, 0, 0, NULL, 0, NULL, 0);
    if (err == noErr)
        err = g.replyStatus;
    if (err)
        return err;
    if (g.replyLength < 6)
        return omErrBadParam;
    info->runtimeVersion = Get32(p);
    if (info->runtimeVersion != 5)
        return omErrBadModule;
    n = (p[4] << 8) | p[5];
    at = 6 + 4 * n;
    if (at > g.replyLength)
        return omErrBadParam;
    info->archCount = n > OM_MAX_ARCHS ? OM_MAX_ARCHS : n;
    for (i = 0; i < info->archCount; i++)
        info->arch[i] = Get32(p + 6 + 4 * i);
    if (g.replyLength < at + 17 || at + 17 + p[at + 16] > g.replyLength)
        return omErrBadParam;
    info->memoryTotal = Get32(p + at);
    info->memoryFree = Get32(p + at + 4);
    n = Get32(p + at + 8);
    if (n < MIN_SEND || (long)Get32(p + at + 12) < MIN_RECEIVE)
        return omErrBadParam;
    dev->maxSend = n;
    dev->maxReceive = Get32(p + at + 12);
    makeBuffers(dev);
    n = p[at + 16] > 31 ? 31 : p[at + 16];
    Copy(info->name + 1, p + at + 17, n);
    info->name[0] = n;
    at += 17 + p[at + 16];
    info->clockHz = at + 4 <= g.replyLength ? Get32(p + at) : 0;

    /* The built-ins, 16 at most in each reply */
    info->builtinCount = 0;
    for (;;) {
        unsigned long total, listed;
        Put32(first, info->builtinCount);
        err = WireRequest(dev, wireListBuiltins, 0, 0, first, 4, NULL, 0);
        if (err == noErr)
            err = g.replyStatus;
        if (err || g.replyLength < 12)
            return err ? err : omErrBadParam;
        total = Get32(p);
        listed = Get32(p + 8);
        for (at = 12, i = 0; i < (long)listed; i++) {
            const unsigned char *text;
            long len, next;
            if (at + 5 > g.replyLength || at + 5 + p[at + 4] + 2 > g.replyLength)
                return omErrBadParam;
            /* Each built-in has its schema after its name. The manager keeps the schema. */
            next = at + 5 + p[at + 4];
            len = (p[next] << 8) | p[next + 1];
            text = p + next + 2;
            next += 2 + len;
            if (next > g.replyLength)
                return omErrBadParam;
            if (len > 255)
                len = 255;
            if (info->builtinCount < OM_MAX_BUILTINS && g.schemasUsed + 1 + len <= SCHEMA_POOL) {
                dev->builtinVersion[info->builtinCount] = Get32(p + at);
                dev->builtinSchema[info->builtinCount] = g.schemasUsed;
                g.schemas[g.schemasUsed] = len;
                Copy(g.schemas + g.schemasUsed + 1, text, len);
                g.schemasUsed += 1 + len;
                info->builtinCount++;
            }
            at = next;
        }
        if (listed == 0 || info->builtinCount >= (short)total ||
            info->builtinCount >= OM_MAX_BUILTINS)
            break;
    }
    return noErr;
}

static Device *scsiDevice(short id)
{
    short i;
    for (i = 0; i < g.scsiCount; i++)
        if (g.devices[i].s.info.scsiID == id)
            return &g.devices[i];
    return NULL;
}

static void applySettings(void)
{
    short i;
    for (i = 0; i < g.deviceCount; i++) {
        OMDeviceInfo *info = &g.devices[i].s.info;
        info->flags &= ~(omDeviceOn | omDevicePreferred);
        if (info->kind == omKindSCSI) {
            if (!(g.settings.scsiOff & (1 << info->scsiID)))
                info->flags |= omDeviceOn;
            if (g.settings.preferredKind == omKindSCSI && g.settings.preferred == info->scsiID)
                info->flags |= omDevicePreferred;
        } else {
            short n = i - g.scsiCount;
            if (g.settings.net[n].on)
                info->flags |= omDeviceOn;
            if (g.settings.preferredKind != 0 && g.settings.preferredKind != omKindSCSI &&
                g.settings.preferred == n)
                info->flags |= omDevicePreferred;
        }
    }
}

/* The network devices that someone added in the control panel follow the SCSI devices. No
 * network transport exists yet, so they are never present. */
void BuildNetDevices(void)
{
    short i;
    g.deviceCount = g.scsiCount;
    for (i = 0; i < g.settings.netCount && i < OM_MAX_NET; i++) {
        Device *dev = &g.devices[g.deviceCount++];
        OMNetDevice *n = &g.settings.net[i];
        short k;
        for (k = 0; k < (short)sizeof *dev; k++)
            ((char *)dev)[k] = 0;
        dev->s.info.kind = n->kind;
        dev->s.info.flags = omDeviceAdded | omDeviceInsecure;
        dev->s.info.scsiID = -1;
        Copy(dev->s.info.address, n->address, 1 + (n->address[0] > 32 ? 32 : n->address[0]));
        Copy(dev->s.info.zone, n->zone, 1 + (n->zone[0] > 32 ? 32 : n->zone[0]));
    }
    applySettings();
}

/* Looks for Offload devices at SCSI IDs 0 to 6. A device found before stays in its place in
 * the table, so that its contexts stay good, and is marked missing if it no longer answers. */
void ScanScsi(Boolean rescan)
{
    short id, got, i;
    g.scanGeneration++;
    g.schemasUsed = 0; /* Every device found gives its schemas again. */
    for (id = 0; id <= 6; id++) {
        Device *dev = scsiDevice(id);
        got = ScsiInquiry(id, inq, sizeof inq);
        if (got < 0 || !ScsiIsOffload(inq, got)) {
            if (dev)
                dev->s.info.flags &= ~omDevicePresent;
            continue;
        }
        if (!dev) {
            if (g.scsiCount >= OM_MAX_DEVICES - OM_MAX_NET)
                continue;
            dev = &g.devices[g.scsiCount++];
            for (i = 0; i < (short)sizeof *dev; i++)
                ((char *)dev)[i] = 0;
            dev->s.info.kind = omKindSCSI;
            dev->s.info.scsiID = id;
            dev->nextRequest = 1;
        }
        /* The blind size is a 2-byte number at the end of the INQUIRY data. */
        dev->blind = got >= 44 ? (inq[42] << 8) | inq[43] : 0;
        if (ProbeDevice(dev) == noErr)
            dev->s.info.flags |= omDevicePresent;
        else
            dev->s.info.flags &= ~omDevicePresent;
    }
    (void)rescan;
    BuildNetDevices();
}

/* How the manager tells programs apart, decided at each call. MultiFinder and the Process
 * Manager start after the extensions load, so the answer can change once during startup. */

static short mode(void)
{
    /* The system version doesn't change while the Mac runs, and Gestalt is slow on System 6.
     * Programs call only after MultiFinder has started or has been left out, so once a program
     * has asked, the answer stays. */
    static long sysv = 0;
    if (g.answerMode >= 0)
        return g.answerMode;
    if (sysv == 0 && Gestalt(gestaltSystemVersion, &sysv) != noErr)
        sysv = 0;
    if (sysv >= 0x0700)
        g.answerMode = modeProcessManager;
    else if (GetToolTrapAddress(_OSDispatch) != GetToolTrapAddress(_Unimplemented))
        g.answerMode = modeMultiFinder;
    else
        g.answerMode = modeSingle;
    return g.answerMode;
}

static Boolean currentKey(long key[2])
{
    switch (mode()) {
    case modeProcessManager: {
        ProcessSerialNumber psn;
        if (GetCurrentProcess(&psn) != noErr)
            return false;
        key[0] = psn.highLongOfPSN;
        key[1] = psn.lowLongOfPSN;
        return true;
    }
    case modeMultiFinder:
        key[0] = 1;
        key[1] = (long)LMGetApplZone();
        return true;
    default:
        key[0] = 2;
        key[1] = g.launchGeneration;
        return true;
    }
}

static short findProgram(const long key[2])
{
    short i;
    for (i = 0; i < OM_MAX_PROGRAMS; i++)
        if (g.programs[i].inUse && g.programs[i].key[0] == key[0] &&
            g.programs[i].key[1] == key[1])
            return i;
    return -1;
}

static short currentProgram(Boolean create)
{
    long key[2];
    short i;
    if (!currentKey(key))
        return -1;
    i = findProgram(key);
    if (i >= 0 || !create)
        return i;
    for (i = 0; i < OM_MAX_PROGRAMS; i++)
        if (!g.programs[i].inUse) {
            Program *p = &g.programs[i];
            p->inUse = true;
            p->key[0] = key[0];
            p->key[1] = key[1];
            Copy(p->name, LMCurApName, 1 + (LMCurApName[0] > 31 ? 31 : LMCurApName[0]));
            return i;
        }
    return -1;
}

short ContextIndex(Context *c)
{
    return c->index;
}

OMStreamStatus *FindStream(Context *c, unsigned long id)
{
    short i;
    for (i = 0; i < c->streamCount; i++)
        if (c->streams[i].id == id)
            return &c->streams[i];
    return NULL;
}

static void forgetStream(void);

static OMStreamStatus *addStream(Context *c, unsigned long id)
{
    OMStreamStatus *s = FindStream(c, id);
    if (s)
        return s;
    if (c->streamCount >= OM_MAX_STREAMS)
        return NULL;
    c->lastCopyOut[c->streamCount] = 0;
    s = &c->streams[c->streamCount++];
    s->id = id;
    s->running = false;
    s->waiting = 0;
    return s;
}

static void removeStream(Context *c, unsigned long id)
{
    forgetStream();
    short i;
    for (i = 0; i < c->streamCount; i++)
        if (c->streams[i].id == id) {
            for (; i < c->streamCount - 1; i++) {
                c->streams[i] = c->streams[i + 1];
                c->lastCopyOut[i] = c->lastCopyOut[i + 1];
            }
            c->streamCount--;
            return;
        }
}

/* A stream handle names the device and the device's number for the stream, so that the calls
 * on a stream need nothing else */
OMStreamRef StreamHandle(Context *c, unsigned long number)
{
    return ((unsigned long)(c->device + 1) << 24) | (number & 0xFFFFFF);
}

unsigned long StreamNumber(OMStreamRef stream)
{
    return stream & 0xFFFFFF;
}

static void forgetStream(void)
{
    g.lastStream = 0;
}

/* Finds the calling program's context and stream that a handle names */
Context *StreamFor(OMStreamRef stream, OMStreamStatus **s, OSErr *err)
{
    short d = (short)(stream >> 24) - 1, p, i;
    long key[2];
    if (stream == g.lastStream && g.lastContext->inUse && g.lastContext->generation == g.lastGeneration) {
        /* The same program as last time, checked without a call for the usual cases */
        Boolean same = g.answerMode == modeSingle
                           ? (g.lastKey[0] == 2 && g.lastKey[1] == (long)g.launchGeneration)
                       : g.answerMode == modeMultiFinder
                           ? (g.lastKey[0] == 1 && g.lastKey[1] == (long)LMGetApplZone())
                           : (currentKey(key) && key[0] == g.lastKey[0] && key[1] == g.lastKey[1]);
        if (same) {
            *s = g.lastStatus;
            *err = noErr;
            return g.lastContext;
        }
    }
    p = currentProgram(false);
    *err = omErrBadStream;
    if (p < 0 || StreamNumber(stream) == 0)
        return NULL;
    for (i = 0; i < OM_MAX_CONTEXTS; i++) {
        Context *c = &g.contexts[i];
        if (c->inUse && c->program == p && c->device == d &&
            (*s = FindStream(c, StreamNumber(stream))) != NULL) {
            *err = noErr;
            if (currentKey(key)) {
                g.lastStream = stream;
                g.lastContext = c;
                g.lastStatus = *s;
                g.lastGeneration = c->generation;
                g.lastKey[0] = key[0];
                g.lastKey[1] = key[1];
            }
            return c;
        }
    }
    return NULL;
}

static OMContextRef handleOf(Context *c)
{
    return ((unsigned long)c->generation << 16) | (ContextIndex(c) + 1);
}

/* The context at an index of the context table, if the calling program owns it. An event
 * handle carries the index. */
Context *ContextAtIndex(short i, OSErr *err)
{
    *err = omErrBadEvent;
    if (i < 0 || i >= OM_MAX_CONTEXTS || !g.contexts[i].inUse)
        return NULL;
    return ContextFor(handleOf(&g.contexts[i]), err);
}

/* Finds the context a handle names, if the calling program owns it */
Context *ContextFor(OMContextRef ctx, OSErr *err)
{
    short i = (short)(ctx & 0xFFFF) - 1;
    short p = currentProgram(false);
    Context *c;
    *err = omErrBadContext;
    if (i < 0 || i >= OM_MAX_CONTEXTS)
        return NULL;
    c = &g.contexts[i];
    if (!c->inUse || c->generation != (ctx >> 16) || p < 0 || c->program != p)
        return NULL;
    *err = noErr;
    return c;
}

/* Adds the compute cycles of a context to the device's total before the context goes. A
 * device's total of closed contexts is what lets the monitor count work that has finished. */
static void absorbCycles(Context *c)
{
    Device *dev = c->dev;
    unsigned char head[4];
    unsigned long low;
    const unsigned char *p = g.reply;
    Put32(head, c->id);
    if (ContextRequest(c, wireStatistics, 0, head, 4, NULL, 0) != noErr ||
        g.replyLength < 10 + 28 || ((p[8] << 8) | p[9]) < 1)
        return;
    low = Get32(p + 10 + 22);
    dev->closedLow += low;
    if (dev->closedLow < low)
        dev->closedHigh++;
    dev->closedHigh += Get32(p + 10 + 18);
}

static void closeContext(Context *c)
{
    forgetStream();
    Device *dev = c->dev;
    if (dev->s.info.flags & omDevicePresent) {
        DropContextRequests(dev, c->id, ContextIndex(c));
        if (dev->s.info.clockHz)
            absorbCycles(c);
        WireRequest(dev, wireCloseContext, c->id, 0, NULL, 0, NULL, 0);
    }
    c->inUse = false;
    if (dev->contexts > 0)
        dev->contexts--;
}

static void freeProgram(short p)
{
    short i;
    if (p < 0)
        return;
    for (i = 0; i < OM_MAX_CONTEXTS; i++)
        if (g.contexts[i].inUse && g.contexts[i].program == p)
            closeContext(&g.contexts[i]);
    g.programs[p].inUse = false;
}

/* The program that is running is quitting or handing over to another. Called by the patches. */
void ProgramGone(void)
{
    if (!g.busy) {
        g.busy = true;
        freeProgram(currentProgram(false));
        g.busy = false;
    }
    if (mode() == modeSingle)
        g.launchGeneration++;
}

/* A program is about to launch another. Without MultiFinder, the new program replaces it. */
void LaunchHappening(void)
{
    if (mode() == modeSingle)
        ProgramGone();
}

/* Closes the contexts of processes that no longer exist */
static void sweepPrograms(void)
{
    short i;
    if (mode() != modeProcessManager)
        return;
    for (i = 0; i < OM_MAX_PROGRAMS; i++) {
        ProcessSerialNumber psn;
        ProcessInfoRec info;
        if (!g.programs[i].inUse)
            continue;
        psn.highLongOfPSN = g.programs[i].key[0];
        psn.lowLongOfPSN = g.programs[i].key[1];
        info.processInfoLength = sizeof info;
        info.processName = NULL;
        info.processAppSpec = NULL;
        if (GetProcessInformation(&psn, &info) != noErr)
            freeProgram(i);
    }
}

/* The dispatch entries */

static Device *deviceFor(short device, OSErr *err)
{
    if (device < 1 || device > g.deviceCount) {
        *err = omErrBadDevice;
        return NULL;
    }
    *err = noErr;
    return &g.devices[device - 1];
}

static pascal OSErr MCountDevices(short *count)
{
    *count = g.deviceCount;
    return noErr;
}

static pascal OSErr MGetDeviceInfo(short device, OMDeviceInfo *info)
{
    OSErr err;
    Device *dev = deviceFor(device, &err);
    if (dev)
        *info = dev->s.info;
    return err;
}

static pascal OSErr MListBuiltin(short device, short index, StringPtr name,
                                 unsigned long *version, StringPtr schema)
{
    OSErr err;
    Device *dev = deviceFor(device, &err);
    const unsigned char *t;
    short n = 0;
    if (!dev)
        return err;
    if (index < 1 || index > dev->s.info.builtinCount)
        return omErrNotFound;
    t = g.schemas + dev->builtinSchema[index - 1];
    /* The name is the schema up to its parenthesis. */
    while (n < t[0] && t[1 + n] != '(')
        n++;
    name[0] = n;
    Copy(name + 1, t + 1, n);
    Copy(schema, t, 1 + t[0]);
    *version = dev->builtinVersion[index - 1];
    return noErr;
}

static pascal OSErr MGetPreferredDevice(short *device)
{
    short i;
    const short ready = omDeviceOn | omDevicePresent;
    for (i = 0; i < g.deviceCount; i++)
        if ((g.devices[i].s.info.flags & (ready | omDevicePreferred)) ==
            (ready | omDevicePreferred)) {
            *device = i + 1;
            return noErr;
        }
    for (i = 0; i < g.deviceCount; i++)
        if ((g.devices[i].s.info.flags & ready) == ready) {
            *device = i + 1;
            return noErr;
        }
    *device = 0;
    return omErrBadDevice;
}

static pascal OSErr MOpenContext(short device, OMContextRef *ctx)
{
    OSErr err;
    Device *dev = deviceFor(device, &err);
    short p, i;
    Context *c;
    if (!dev)
        return err;
    if (!(dev->s.info.flags & omDeviceOn))
        return omErrDeviceOff;
    if (!(dev->s.info.flags & omDevicePresent))
        return omErrNotReachable;
    ENTER();
    p = currentProgram(true);
    if (p < 0)
        LEAVE(omErrTooMany);
    for (i = 0; i < OM_MAX_CONTEXTS; i++) {
        c = &g.contexts[i];
        if (c->inUse && c->program == p && c->device == device - 1) {
            c->refs++;
            *ctx = handleOf(c);
            LEAVE(noErr);
        }
    }
    for (i = 0; i < OM_MAX_CONTEXTS && g.contexts[i].inUse; i++)
        ;
    if (i == OM_MAX_CONTEXTS)
        LEAVE(omErrTooMany);
    err = WireRequest(dev, wireOpenContext, 0, 0, NULL, 0, NULL, 0);
    if (err == noErr)
        err = g.replyStatus;
    if (err == noErr && g.replyLength != 4)
        err = omErrBadParam;
    if (err) {
        /* A program with no context left stops being a client. */
        short k;
        for (k = 0; k < OM_MAX_CONTEXTS; k++)
            if (g.contexts[k].inUse && g.contexts[k].program == p)
                break;
        if (k == OM_MAX_CONTEXTS)
            g.programs[p].inUse = false;
        LEAVE(err);
    }
    c = &g.contexts[i];
    {
        unsigned short gen = c->generation + 1;
        short k;
        for (k = 0; k < (short)sizeof *c; k++)
            ((char *)c)[k] = 0;
        c->generation = gen ? gen : 1;
    }
    c->inUse = true;
    c->index = i;
    c->dev = dev;
    c->program = p;
    c->device = device - 1;
    c->id = Get32(g.reply);
    c->refs = 1;
    c->nextMem = 1;
    c->nextEvent = 1;
    dev->contexts++;
    *ctx = handleOf(c);
    LEAVE(noErr);
}

static pascal OSErr MCloseContext(OMContextRef ctx)
{
    OSErr err;
    Context *c;
    short p, k;
    ENTER();
    c = ContextFor(ctx, &err);
    if (!c)
        LEAVE(err);
    if (--c->refs <= 0) {
        p = c->program;
        closeContext(c);
        for (k = 0; k < OM_MAX_CONTEXTS; k++)
            if (g.contexts[k].inUse && g.contexts[k].program == p)
                break;
        if (k == OM_MAX_CONTEXTS)
            g.programs[p].inUse = false;
    }
    LEAVE(noErr);
}

/* Sends a request on a context and gives the device's status */
OSErr ContextRequest(Context *c, unsigned short call, unsigned long stream,
                     const unsigned char *head, long headLen, const void *body, long bodyLen)
{
    OSErr err = WireRequest(c->dev, call, c->id, stream, head, headLen, body,
                            bodyLen);
    return err ? err : g.replyStatus;
}

static pascal OSErr MCreateStream(OMContextRef ctx, OMStreamRef *stream)
{
    OSErr err;
    Context *c;
    ENTER();
    *stream = 0;
    c = ContextFor(ctx, &err);
    if (!c)
        LEAVE(err);
    if (c->streamCount >= OM_MAX_STREAMS)
        LEAVE(omErrTooMany);
    err = SetUpContext(c);
    if (err)
        LEAVE(err);
    err = ContextRequest(c, wireCreateStream, 0, NULL, 0, NULL, 0);
    if (err == noErr && g.replyLength != 4)
        err = omErrBadParam;
    if (err)
        LEAVE(err);
    if (Get32(g.reply) > 0xFFFFFF)
        LEAVE(omErrTooMany);
    if (!addStream(c, Get32(g.reply)))
        LEAVE(omErrTooMany);
    *stream = StreamHandle(c, Get32(g.reply));
    LEAVE(noErr);
}

static pascal OSErr MDestroyStream(OMStreamRef stream)
{
    OMStreamStatus *s;
    unsigned long number;
    OSErr err;
    Context *c;
    ENTER();
    c = StreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    number = s->id;
    DropReads(c->device, number);
    err = ContextRequest(c, wireDestroyStream, number, NULL, 0, NULL, 0);
    if (err == noErr)
        removeStream(c, number);
    LEAVE(err);
}

/* Loads a module in pieces, each in the largest request the manager's buffer takes. Every
 * piece gets a reply, and the last one carries the module's handle. When the module imports a
 * built-in the device doesn't have, the reply holds the built-in's version and then its name,
 * and missing gets the name. */
OSErr LoadModule(Context *c, const void *image, long length, OMModuleRef *module,
                 StringPtr missing)
{
    long at = 0, piece = c->dev->outSize - HEADER_LEN - 8;
    OSErr err = noErr;
    unsigned char head[8];
    if (missing)
        missing[0] = 0;
    if (length <= 0)
        return omErrBadParam;
    while (at < length && err == noErr) {
        long n = length - at < piece ? length - at : piece;
        Put32(head, length);
        Put32(head + 4, at);
        err = ContextRequest(c, wireLoadModule, 0, head, 8, (const char *)image + at, n);
        at += n;
    }
    if (err) {
        if (missing && err == omErrMissingImport && g.replyLength >= 5 &&
            5 + g.reply[4] <= g.replyLength)
            Copy(missing, g.reply + 4, 1 + g.reply[4]);
        return err;
    }
    if (g.replyLength != 4 || Get32(g.reply) == 0)
        return omErrBadParam;
    *module = Get32(g.reply);
    c->modules++;
    c->moduleBytes += length;
    return noErr;
}

static pascal OSErr MLoadModule(OMContextRef ctx, const void *image, long length,
                                OMModuleRef *module, StringPtr missing)
{
    OSErr err;
    Context *c;
    ENTER();
    *module = 0;
    c = ContextFor(ctx, &err);
    if (!c)
        LEAVE(err);
    LEAVE(LoadModule(c, image, length, module, missing));
}

OSErr FindFunction(Context *c, OMModuleRef module, ConstStringPtr name, OMFunctionRef *function)
{
    unsigned char head[4];
    OSErr err;
    Put32(head, module);
    err = ContextRequest(c, wireFindFunction, 0, head, 4, name, 1 + name[0]);
    if (err)
        return err;
    if (g.replyLength != 4)
        return omErrBadParam;
    *function = Get32(g.reply);
    return noErr;
}

static pascal OSErr MGetFunction(OMContextRef ctx, OMModuleRef module, ConstStringPtr name,
                                 OMFunctionRef *function)
{
    OSErr err;
    Context *c;
    ENTER();
    *function = 0;
    c = ContextFor(ctx, &err);
    if (!c)
        LEAVE(err);
    LEAVE(FindFunction(c, module, name, function));
}

/* Adds 64-bit cycle counts */
static void addCycles(unsigned long *high, unsigned long *low, unsigned long h, unsigned long l)
{
    *low += l;
    if (*low < l)
        (*high)++;
    *high += h;
}

/* Reads one context's entry of a statistics reply and keeps what it says. It gives the offset
 * of the next entry, or -1 when the entry doesn't fit. liveHigh and liveLow add up the cycles
 * of every context the reply holds. */
static long readContextStats(short device, const unsigned char *p, long at, long len,
                             OMContextStatistics *out, unsigned long *liveHigh,
                             unsigned long *liveLow)
{
    unsigned long id, plain, opaque, moduleBytes;
    short modules, streams, i, k;
    Context *c = NULL;
    unsigned long cyclesHigh, cyclesLow;
    if (at + 28 > len)
        return -1;
    id = Get32(p + at);
    plain = Get32(p + at + 4);
    opaque = Get32(p + at + 8);
    modules = (p[at + 12] << 8) | p[at + 13];
    moduleBytes = Get32(p + at + 14);
    cyclesHigh = Get32(p + at + 18);
    cyclesLow = Get32(p + at + 22);
    streams = (p[at + 26] << 8) | p[at + 27];
    at += 28;
    if (at + 23L * streams > len)
        return -1;
    for (i = 0; i < OM_MAX_CONTEXTS; i++)
        if (g.contexts[i].inUse && g.contexts[i].device == device && g.contexts[i].id == id)
            c = &g.contexts[i];
    if (c) {
        c->plainBytes = plain;
        c->opaqueBytes = opaque;
        c->modules = modules;
        c->moduleBytes = moduleBytes;
        for (k = 0; k < streams; k++) {
            const unsigned char *e = p + at + 23L * k;
            OMStreamStatus *s = FindStream(c, Get32(e));
            if (s) {
                s->waiting = (e[4] << 8) | e[5];
                s->running = e[6] != 0;
            }
        }
    }
    if (out) {
        out->plainBytes = plain;
        out->opaqueBytes = opaque;
        out->modules = modules;
        out->moduleBytes = moduleBytes;
        out->streams = streams;
        out->cyclesHigh = cyclesHigh;
        out->cyclesLow = cyclesLow;
    }
    if (liveHigh)
        addCycles(liveHigh, liveLow, cyclesHigh, cyclesLow);
    return at + 23L * streams;
}

static pascal OSErr MGetStatistics(OMContextRef ctx, OMContextStatistics *stats)
{
    unsigned char head[4];
    OSErr err;
    Context *c;
    ENTER();
    c = ContextFor(ctx, &err);
    if (!c)
        LEAVE(err);
    Put32(head, c->id);
    err = ContextRequest(c, wireStatistics, 0, head, 4, NULL, 0);
    if (err)
        LEAVE(err);
    if (g.replyLength < 10 || ((g.reply[8] << 8) | g.reply[9]) < 1 ||
        readContextStats(c->device, g.reply, 10, g.replyLength, stats, NULL, NULL) < 0)
        LEAVE(omErrBadParam);
    LEAVE(noErr);
}

static pascal OSErr MGetStatus(OMStatus *st)
{
    short i;
    if (!g.busy) {
        g.busy = true;
        sweepPrograms();
        g.busy = false;
    }
    st->ticks = TickCount();
    st->deviceCount = g.deviceCount;
    for (i = 0; i < g.deviceCount; i++)
        st->devices[i] = g.devices[i].s;
    for (i = 0; i < OM_MAX_PROGRAMS; i++) {
        st->programs[i].inUse = g.programs[i].inUse;
        Copy(st->programs[i].name, g.programs[i].name, 32);
    }
    for (i = 0; i < OM_MAX_CONTEXTS; i++) {
        Context *c = &g.contexts[i];
        OMContextStatus *s = &st->contexts[i];
        s->program = c->inUse ? c->program : -1;
        s->device = c->device + 1;
        s->id = c->id;
        s->modules = c->modules;
        s->moduleBytes = c->moduleBytes;
        s->plainBytes = c->plainBytes;
        s->opaqueBytes = c->opaqueBytes;
        s->streamCount = c->streamCount;
        Copy(s->streams, c->streams, sizeof s->streams);
    }
    st->faultCount = g.faultCount;
    Copy(st->faults, g.faults, sizeof st->faults);
    st->systemHeapBytes = g.systemHeapBytes;
    return noErr;
}

/* Asks a device about its memory, its contexts and its time again */
static pascal OSErr MRefreshDevice(short device)
{
    OSErr err;
    Device *dev = deviceFor(device, &err);
    if (!dev)
        return err;
    if (dev->s.info.kind != omKindSCSI || !(dev->s.info.flags & omDevicePresent))
        return omErrNotReachable;
    ENTER();
    /* The statistics of every context on the device. The manager is the management software
     * that may ask about all of them. */
    err = WireRequest(dev, wireStatistics, 0, 0, NULL, 0, NULL, 0);
    if (err == noErr && g.replyStatus == noErr && g.replyLength >= 10) {
        long at = 10;
        short n = (g.reply[8] << 8) | g.reply[9], i, faults;
        unsigned long high = dev->closedHigh, low = dev->closedLow;
        dev->s.info.memoryFree = Get32(g.reply + 4);
        for (i = 0; i < n && at >= 0; i++)
            at = readContextStats(DeviceIndex(dev), g.reply, at, g.replyLength, NULL, &high,
                                  &low);
        /* The faults, then the firmware's cycles and the bus cycles */
        if (at >= 0 && at + 2 <= g.replyLength) {
            faults = (g.reply[at] << 8) | g.reply[at + 1];
            at += 2 + 16L * faults;
            if (at + 16 <= g.replyLength) {
                dev->s.computeHigh = high;
                dev->s.computeLow = low;
                dev->s.firmwareHigh = Get32(g.reply + at);
                dev->s.firmwareLow = Get32(g.reply + at + 4);
                dev->s.busHigh = Get32(g.reply + at + 8);
                dev->s.busLow = Get32(g.reply + at + 12);
            }
        }
    } else if (err == omErrTransport || err == omErrNoReply) {
        dev->s.info.flags &= ~omDevicePresent;
    }
    LEAVE(err ? err : g.replyStatus);
}

static pascal OSErr MRescan(void)
{
    ENTER();
    ScanScsi(true);
    LEAVE(noErr);
}

static pascal OSErr MGetSettings(OMSettings *settings)
{
    *settings = g.settings;
    return noErr;
}

static pascal OSErr MSetSettings(const OMSettings *settings)
{
    if (settings->version != 1 || settings->netCount > OM_MAX_NET)
        return omErrBadParam;
    g.settings = *settings;
    BuildNetDevices();
    return noErr;
}

OMDispatchTable omTable = {
    OM_DISPATCH_VERSION, OM_DISPATCH_COUNT, MCountDevices, MGetDeviceInfo, MListBuiltin,
    MGetPreferredDevice, MOpenContext,      MCloseContext, MCreateStream,  MDestroyStream,
    MLoadModule,         MGetFunction,      MGetBuiltin,   MMemAlloc,      MMemFree,
    MCopyToDevice,       MCopyFromDevice,   MLaunch,       MEventRecord,   MStreamWaitEvent,
    MEventQuery,         MEventWait,        MEventFree,    MStreamWait,   MGetStatistics, MGetStatus,
    MRefreshDevice,      MRescan,           MGetSettings,  MSetSettings,
    MCopyFromDevice2D};
