/*
 * Steps and waits. A step is an allocation, a copy, a launch, a record of an event or a wait for
 * an event. Each goes into the device's queue and returns at once. Built-ins run through the
 * call kernel, an ordinary module that ships in the Offload Manager file. The manager loads it
 * into each context before the context's first stream, and it finds the ids of mem.alloc and
 * mem.free there, so that allocations are launches of the call kernel too. A copy between the
 * Mac and the device is a step of its own, which the device's firmware does.
 *
 * A function handle that names a built-in has the high bit set, and the built-in's id is in
 * the low bits. The manager launches the call kernel with the id in front of the program's
 * arguments, as kernels/src/call.c reads them. Every argument of a built-in is a 32-bit number.
 * The kernel swaps them to its own byte order, so a program passes its arguments as the Mac
 * holds them.
 */

#include <Events.h>
#include "Manager.h"

/* How long a wait for a copy's bytes goes without any before it asks the device, in ticks */
#define QUIET_TICKS 6

#define BUILTIN_FLAG 0x80000000UL
#define BUILTIN_ID_MASK 0x00FFFFFFUL

static const unsigned char callName[] = "\x04" "call";
static const unsigned char *const memNames[biCount] = {
    (const unsigned char *)"\x09" "mem.alloc", (const unsigned char *)"\x08" "mem.free"};

static CallKernel *kernelFor(Device *dev)
{
    short i, k;
    for (i = 0; i < dev->s.info.archCount; i++)
        for (k = 0; k < g.callKernelCount; k++)
            if (g.callKernels[k].arch == dev->s.info.arch[i])
                return &g.callKernels[k];
    return NULL;
}

/* Every step but a record of an event says here whether it is a copy out, and which one. */
static void lastStep(Context *c, const OMStreamStatus *s, unsigned long copyOut)
{
    c->lastCopyOut[s - c->streams] = copyOut;
}

static CopyEvent *copyEventFor(OMEvent event)
{
    short i;
    for (i = 0; i < MAX_COPY_EVENTS; i++)
        if (g.copyEvents[i].request != 0 && g.copyEvents[i].event == (event & 0xFFFFFF) &&
            g.copyEvents[i].context == (short)(event >> 28) - 1)
            return &g.copyEvents[i];
    return NULL;
}

static OSErr findBuiltin(Context *c, ConstStringPtr name, unsigned long version,
                         unsigned long *id)
{
    unsigned char head[4] __attribute__((aligned(2)));
    OSErr err;
    Put32(head, version);
    err = ContextRequest(c, wireFindBuiltin, 0, head, 4, name, 1 + name[0]);
    if (err)
        return err;
    if (g.replyLength < 6)
        return omErrBadParam;
    *id = Get32(g.reply);
    return noErr;
}

/* Loads the call kernel into the context and finds the mem built-ins, once */
OSErr SetUpContext(Context *c)
{
    CallKernel *k;
    OSErr err;
    short i;
    if (c->ready)
        return noErr;
    k = kernelFor(c->dev);
    if (!k)
        return omErrNoCallKernel;
    if (c->callModule == 0) {
        err = LoadModule(c, k->image, k->length, &c->callModule, NULL);
        if (err)
            return err;
    }
    err = FindFunction(c, c->callModule, callName, &c->callFunction);
    if (err)
        return err;
    for (i = 0; i < biCount; i++) {
        err = findBuiltin(c, memNames[i], 1, &c->builtinId[i]);
        if (err)
            return err;
    }
    c->ready = true;
    return noErr;
}

pascal OSErr MGetBuiltin(OMContextRef ctx, ConstStringPtr name, unsigned long version,
                         OMFunctionRef *function)
{
    OSErr err;
    Context *c;
    unsigned long id;
    ENTER();
    *function = 0;
    c = ContextFor(ctx, &err);
    if (!c)
        LEAVE(err);
    err = SetUpContext(c);
    if (err == noErr)
        err = findBuiltin(c, name, version, &id);
    if (err == noErr && (id & ~BUILTIN_ID_MASK) != 0)
        err = omErrBadParam;
    if (err == noErr)
        *function = BUILTIN_FLAG | id;
    LEAVE(err);
}

/* Queues a launch of the call kernel for one of the mem built-ins. The arguments follow the
 * built-in's id, and each is a 4-byte number. */
static OSErr queueCall(Context *c, OMStreamStatus *s, short which, const unsigned long *args,
                       short argCount, unsigned long created, unsigned long *request)
{
    OSErr err;
    short i;
    unsigned char *p;
    lastStep(c, s, 0);
    p = QueueStart(c->dev, wireLaunch, 0, c->id, s->id,
                                  LAUNCH_HEAD + CALL_HEAD_LEN + 4 * argCount, NULL, 0, request,
                                  &err);
    if (!p)
        return err;
    Put32(p, c->callFunction);
    Put32(p + 4, created);
    Put32(p + LAUNCH_HEAD, c->builtinId[which]);
    for (i = 0; i < argCount; i++)
        Put32(p + LAUNCH_HEAD + CALL_HEAD_LEN + 4 * i, args[i]);
    return noErr;
}

pascal OSErr MMemAlloc(OMStreamRef stream, long size, OMMem *mem)
{
    OMStreamStatus *s;
    OSErr err;
    Context *c;
    unsigned long args[1], request, handle;
    ENTER();
    *mem = 0;
    c = FastStreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    if (size <= 0)
        LEAVE(omErrBadParam);
    handle = c->nextMem;
    args[0] = size;
    err = queueCall(c, s, biAlloc, args, 1, handle, &request);
    if (err == noErr) {
        c->nextMem++;
        *mem = handle;
    }
    LEAVE(err);
}

pascal OSErr MMemFree(OMStreamRef stream, OMMem mem)
{
    OMStreamStatus *s;
    OSErr err;
    Context *c;
    unsigned long args[1], request;
    ENTER();
    c = FastStreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    args[0] = mem;
    LEAVE(queueCall(c, s, biFree, args, 1, 0, &request));
}

/* A copy in is a step. The transport sends the whole copy before this returns, so the program
 * may reuse its buffer. */
pascal OSErr MCopyToDevice(OMStreamRef stream, OMMem dst, long offset, const void *src,
                           long length)
{
    OMStreamStatus *s;
    OSErr err;
    Context *c;
    ENTER();
    c = FastStreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    if (length < 0 || offset < 0 || (length > 0 && !src))
        LEAVE(omErrBadParam);
    lastStep(c, s, 0);
    LEAVE(TransportCopyIn(c->dev, c->id, s->id, dst, offset, src, length));
}

/* A copy out is one request and one note of where its bytes go. The device sends the bytes in
 * as many messages as it takes, and each goes to the program's buffer where the last one
 * ended. The buffer must stay in place until a wait says the copy is done. The copy is height
 * rows of width bytes. */
pascal OSErr MCopyFromDevice2D(OMStreamRef stream, void *dst, long dstRowBytes, OMMem src,
                               long offset, long srcRowBytes, long width, long height)
{
    OMStreamStatus *s;
    OSErr err;
    Context *c;
    unsigned char head[20] __attribute__((aligned(2)));
    unsigned long request;
    long length;
    short headLen = 12;
    ENTER();
    c = FastStreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    if (width < 0 || height < 0 || offset < 0 ||
        (height > 1 && (dstRowBytes < width || srcRowBytes < width)))
        LEAVE(omErrBadParam);
    length = width * height;
    if (length > 0 && !dst)
        LEAVE(omErrBadParam);
    if (length == 0)
        LEAVE(noErr);
    /* With every note in use, the call holds. It sends what is queued and collects data until a
     * copy finishes and frees its note. */
    if (ReadsFull()) {
        unsigned long start = TickCount();
        Device *dev = c->dev;
        while (ReadsFull()) {
            err = WireFlush(dev);
            if (err == noErr)
                err = WirePump(c->device);
            if (err)
                LEAVE(err);
            if ((long)(TickCount() - start) > HOLD_TICKS)
                LEAVE(omErrNoReply);
        }
    }
    Put32(head, src);
    Put32(head + 4, offset);
    if (height == 1 || srcRowBytes == width) {
        Put32(head + 8, length);
    } else {
        Put32(head + 8, width);
        Put32(head + 12, srcRowBytes);
        Put32(head + 16, height);
        headLen = 20;
    }
    err = QueueRequest(c->dev, wireCopyOut, 0, c->id, s->id, head, headLen, NULL, 0, NULL, 0,
                       &request);
    lastStep(c, s, request);
    if (err == noErr)
        err = AddRead(c->device, c->index, s->id, request, dst, length, width,
                      height == 1 ? 0 : dstRowBytes - width);
    LEAVE(err);
}

pascal OSErr MCopyFromDevice(OMStreamRef stream, void *dst, OMMem src, long offset, long length)
{
    return MCopyFromDevice2D(stream, dst, length, src, offset, length, length, 1);
}

pascal OSErr MLaunch(OMStreamRef stream, OMFunctionRef function, const void *args,
                     long argLength, OMMem *created)
{
    OMStreamStatus *s;
    OSErr err;
    Context *c;
    unsigned char head[LAUNCH_HEAD + CALL_HEAD_LEN] __attribute__((aligned(2)));
    unsigned long request, handle = 0;
    long headLen = LAUNCH_HEAD, limit = MAX_ARGS;
    ENTER();
    c = FastStreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    if (argLength < 0 || (argLength > 0 && !args))
        LEAVE(omErrBadParam);
    if (function & BUILTIN_FLAG) {
        if (!c->ready)
            LEAVE(omErrBadFunction);
        Put32(head, c->callFunction);
        if (argLength & 3)
            LEAVE(omErrBadParam);
        Put32(head + LAUNCH_HEAD, function & BUILTIN_ID_MASK);
        headLen += CALL_HEAD_LEN;
    } else {
        Put32(head, function);
    }
    if (argLength > limit)
        LEAVE(omErrTooBig);
    lastStep(c, s, 0);
    if (created)
        handle = c->nextMem;
    Put32(head + 4, handle);
    err = QueueRequest(c->dev, wireLaunch, 0, c->id, s->id, head, headLen, args,
                       argLength, NULL, 0, &request);
    if (err == noErr && created) {
        c->nextMem++;
        *created = handle;
    }
    LEAVE(err);
}

/* An event handle holds the context's index, the stream's place in the context and the number
 * the manager gave the event. */
static OMEvent eventHandle(Context *c, OMStreamStatus *s, unsigned long number)
{
    return ((unsigned long)(c->index + 1) << 28) |
           ((unsigned long)((s - c->streams) + 1) << 24) | number;
}

pascal OSErr MEventRecord(OMStreamRef stream, OMEvent *event)
{
    OMStreamStatus *s;
    OSErr err;
    Context *c;
    unsigned char head[4] __attribute__((aligned(2)));
    unsigned long request;
    ENTER();
    *event = 0;
    c = FastStreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    if (c->nextEvent > 0xFFFFFF)
        LEAVE(omErrTooMany);
    Put32(head, c->nextEvent);
    err = QueueRequest(c->dev, wireRecordEvent, 0, c->id, s->id, head, 4, NULL, 0,
                       NULL, 0, &request);
    if (err == noErr) {
        unsigned long copyOut = c->lastCopyOut[s - c->streams];
        if (copyOut != 0) {
            CopyEvent *e = &g.copyEvents[g.nextCopyEvent];
            short i;
            g.nextCopyEvent = (g.nextCopyEvent + 1) % MAX_COPY_EVENTS;
            e->device = c->device;
            e->context = c->index;
            e->event = c->nextEvent;
            e->request = copyOut;
            e->done = true;
            for (i = 0; i < MAX_READS; i++)
                if (g.reads[i].inUse && g.reads[i].device == c->device &&
                    g.reads[i].request == copyOut)
                    e->done = false;
        }
        *event = eventHandle(c, s, c->nextEvent++);
    }
    LEAVE(err);
}

pascal OSErr MStreamWaitEvent(OMStreamRef stream, OMEvent event)
{
    OMStreamStatus *s;
    OSErr err;
    Context *c;
    unsigned char head[4] __attribute__((aligned(2)));
    unsigned long request;
    ENTER();
    c = FastStreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    if ((short)(event >> 28) - 1 != c->index)
        LEAVE(omErrBadEvent);
    lastStep(c, s, 0);
    Put32(head, event & 0xFFFFFF);
    LEAVE(QueueRequest(c->dev, wireWaitEvent, 0, c->id, s->id, head, 4, NULL, 0,
                       NULL, 0, &request));
}

/* The device says a step of the stream failed. It keeps the error until it is asked. */
static OSErr failed(Context *c, unsigned long stream, short status)
{
    AddFault(c->device, c->index, stream, status);
    DropReads(c->device, stream);
    return status;
}

/* One read of an event. It gives whether the event happened, and the error of its stream. */
static OSErr readEvent(OMEvent event, Boolean *happened)
{
    Context *c;
    OSErr err;
    unsigned char head[4] __attribute__((aligned(2)));
    short slot = (short)((event >> 24) & 15) - 1;
    unsigned long stream;
    c = ContextAtIndex((short)(event >> 28) - 1, &err);
    if (!c)
        return err;
    if ((event & 0xFFFFFF) == 0 || (event & 0xFFFFFF) >= c->nextEvent || slot < 0 ||
        slot >= c->streamCount)
        return omErrBadEvent;
    stream = c->streams[slot].id;
    Put32(head, event & 0xFFFFFF);
    err = ContextRequest(c, wireReadEvent, 0, head, 4, NULL, 0);
    if (err)
        return err;
    if (g.replyLength < 15)
        return omErrBadParam;
    *happened = g.reply[0] != 0;
    if ((short)((g.reply[9] << 8) | g.reply[10]) != 0)
        return failed(c, stream, (short)((g.reply[9] << 8) | g.reply[10]));
    return noErr;
}

pascal OSErr MEventQuery(OMEvent event, Boolean *happened)
{
    OSErr err;
    CopyEvent *copied;
    ENTER();
    copied = copyEventFor(event);
    *happened = copied && copied->done;
    if (*happened)
        LEAVE(noErr);
    err = readEvent(event, happened);
    LEAVE(err);
}

pascal OSErr MEventWait(OMEvent event, long timeout)
{
    unsigned long deadline = TickCount() + timeout;
    Boolean happened = false;
    Backoff pause;
    CopyEvent *copied;
    OSErr err;
    ENTER();
    copied = copyEventFor(event);
    if (copied) {
        /* The copy's bytes say more than an answer would. When none come for a while, the
         * stream may have failed, so the device is asked below. */
        unsigned long progress = TickCount(), arrived = ReadBytesArrived;
        err = WireFlush(&g.devices[copied->device]);
        while (err == noErr && !copied->done && TickCount() - progress < QUIET_TICKS &&
               (long)(TickCount() - deadline) < 0) {
            err = WirePump(copied->device);
            if (ReadBytesArrived != arrived) {
                arrived = ReadBytesArrived;
                progress = TickCount();
            }
        }
        if (err || copied->done)
            LEAVE(err);
    }
    BackoffStart(&pause);
    for (;;) {
        err = readEvent(event, &happened);
        if (err || happened)
            break;
        if ((long)(TickCount() - deadline) >= 0) {
            err = omErrNoReply;
            break;
        }
        BackoffWait(&pause, deadline);
    }
    LEAVE(err);
}

/* Queues the free with the other requests. The device's reply comes later and is dropped. */
pascal OSErr MEventFree(OMEvent event)
{
    Context *c;
    OSErr err;
    unsigned char head[4] __attribute__((aligned(2)));
    unsigned long request;
    ENTER();
    c = ContextAtIndex((short)(event >> 28) - 1, &err);
    if (!c)
        LEAVE(err);
    if ((event & 0xFFFFFF) == 0 || (event & 0xFFFFFF) >= c->nextEvent)
        LEAVE(omErrBadEvent);
    Put32(head, event & 0xFFFFFF);
    LEAVE(QueueRequest(c->dev, wireFreeEvent, 0, c->id, 0, head, 4, NULL, 0, NULL,
                       0, &request));
}

pascal OSErr MStreamWait(OMStreamRef stream, long timeout)
{
    unsigned long deadline = TickCount() + timeout;
    unsigned long arrived;
    OMStreamStatus *s;
    OSErr err;
    Context *c;
    Backoff pause;
    ENTER();
    c = FastStreamFor(stream, &s, &err);
    if (!c)
        LEAVE(err);
    BackoffStart(&pause);
    arrived = ReadBytesArrived;
    for (;;) {
        err = ContextRequest(c, wireQueryStream, s->id, NULL, 0, NULL, 0);
        if (err)
            break;
        if (g.replyLength < 7) {
            err = omErrBadParam;
            break;
        }
        if ((short)((g.reply[1] << 8) | g.reply[2]) != 0) {
            err = failed(c, s->id, (short)((g.reply[1] << 8) | g.reply[2]));
            break;
        }
        if (g.reply[0]) {
            /* Every step has ended, so the bytes of the copies are ready. Some may still be on
             * the device, behind the reply. */
            while (ReadsPending(c->device, s->id) > 0) {
                err = WirePump(c->device);
                if (err)
                    break;
                if ((long)(TickCount() - deadline) >= 0) {
                    err = omErrNoReply;
                    break;
                }
            }
            break;
        }
        if ((long)(TickCount() - deadline) >= 0) {
            err = omErrNoReply;
            break;
        }
        /* The stream isn't done. Bytes that came back mean the device is sending, so the next
         * question goes out at once. When nothing came, the device is computing, and the call
         * pauses before it asks again. */
        if (ReadBytesArrived != arrived) {
            arrived = ReadBytesArrived;
            BackoffProgress(&pause);
        } else {
            BackoffWait(&pause, deadline);
        }
    }
    LEAVE(err);
}
