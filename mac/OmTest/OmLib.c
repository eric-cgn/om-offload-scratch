/*
 * The driver for the protocol in docs/protocol.md.
 *
 * Steps are packed into one buffer that is sent in a single SEND when it is full or when the
 * program waits. A step that succeeds gets no reply, and a failed step shows up when the
 * program waits for its stream. The replies of the other calls and the data of a read come back
 * through RECEIVE. When the device had no room for every step in a SEND, the driver sends the
 * rest again.
 */

#include <Events.h>
#include <Memory.h>
#include "Om.h"
#include "CallKernel.h"

#define HEADER_LEN 20
#define MESSAGE_HEADER_LEN 12
#define MIN_SEND 4128
#define MIN_RECEIVE 4112
/* How long a request waits for its reply, and how long a SEND waits for room, in ticks */
#define REPLY_TICKS 600
#define ROOM_TICKS 1800
#define NAME_LEN 28
#define REPLY_MAX 4096

unsigned long OMLastRequest;
long OMLoadPiece = 4000;

/* The status of the reply that a waiting call got */
static short replyStatus;
/* The call kernel's parameter block: the built-in's id and the built-in's arguments, as
 * kernels/src/call.c reads them. All the numbers are big-endian. */
static unsigned char callBuf[OM_MAX_ARGS + 4];
/* The device takes the program's arguments and the 4 bytes in front of them */
#define MAX_PARAMS (OM_MAX_ARGS + 4)

void OMBigEndian32(unsigned char *p, unsigned long v)
{
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}

unsigned long OMGet32(const unsigned char *p)
{
    return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) |
           ((unsigned long)p[2] << 8) | p[3];
}

static void copy(unsigned char *to, const void *from, long len)
{
    if (len > 0)
        BlockMove(from, to, len);
}

static Boolean same_name(const char *a, const char *b)
{
    short i;
    for (i = 0; i <= NAME_LEN; i++) {
        if (a[i] != b[i])
            return false;
        if (!a[i])
            return true;
    }
    return true;
}

/* Reads what the device has queued. A reply that a call waits for goes to replyBuf, and read
 * data goes to the buffer that its read asked for. */
static OSErr pump(OMDevice *dev)
{
    long count = OMScsiReceive(dev->scsiID, dev->recvBuf, dev->maxReceive);
    long at = 4;
    short i;

    if (count < 0)
        return omErrTransport;
    while (at + MESSAGE_HEADER_LEN <= count + 4) {
        const unsigned char *m = dev->recvBuf + at;
        unsigned short kind = (m[0] << 8) | m[1];
        unsigned long request = OMGet32(m + 4);
        long len = OMGet32(m + 8);
        if (at + MESSAGE_HEADER_LEN + len > count + 4)
            return omErrTransport;
        if (kind == omKindReadData) {
            for (i = 0; i < dev->readCount; i++)
                if (dev->reads[i].request == request && !dev->reads[i].done) {
                    OMRead *r = &dev->reads[i];
                    long room = r->len - r->arrived;
                    copy(r->dst + r->arrived, m + MESSAGE_HEADER_LEN, len < room ? len : room);
                    r->arrived += len;
                    r->done = r->arrived >= r->len;
                    break;
                }
        } else if (kind == omKindReply && request == dev->wantReply && !dev->gotReply) {
            replyStatus = (short)((m[2] << 8) | m[3]);
            dev->replyLen = len < REPLY_MAX ? len : REPLY_MAX;
            copy(dev->replyBuf, m + MESSAGE_HEADER_LEN, dev->replyLen);
            dev->gotReply = true;
        }
        at += MESSAGE_HEADER_LEN + len;
    }
    return noErr;
}

/* Drops the first `n` requests of the packed SEND, which the device took. */
static void drop_taken(OMDevice *dev, unsigned long n)
{
    long at = 0;
    unsigned long i;
    for (i = 0; i < n; i++)
        at += HEADER_LEN + OMGet32(dev->sendBuf + at + 16);
    copy(dev->sendBuf, dev->sendBuf + at, dev->sendLen - at);
    dev->sendLen -= at;
    dev->sendCount -= n;
}

/* Sends the packed requests. When the device has no room for all of them, it says how many it
 * took, and the rest go again after the device has had time to work. */
OSErr OMFlush(OMDevice *dev)
{
    unsigned long taken;
    unsigned long deadline = TickCount() + ROOM_TICKS;
    OSErr err;

    while (dev->sendCount > 0) {
        err = OMScsiSend(dev->scsiID, dev->sendBuf, dev->sendLen, &taken);
        if (err == noErr) {
            dev->sendLen = 0;
            dev->sendCount = 0;
            return noErr;
        }
        if (err != omErrNoMemory)
            return err;
        if (taken > 0) {
            drop_taken(dev, taken);
            deadline = TickCount() + ROOM_TICKS;
        } else if (TickCount() > deadline)
            return omErrNoMemory;
        err = pump(dev);
        if (err)
            return err;
    }
    return noErr;
}

/* Packs one request, its payload being `head` followed by `body`. */
static OSErr queue(OMDevice *dev, unsigned short call, unsigned short flags,
                   unsigned long context, unsigned long stream, const unsigned char *head,
                   long headLen, const void *body, long bodyLen, unsigned long *request)
{
    long total = HEADER_LEN + headLen + bodyLen;
    unsigned char *p;
    OSErr err;

    if (total > (long)dev->maxSend)
        return omErrTooBig;
    if (dev->sendLen + total > (long)dev->maxSend) {
        err = OMFlush(dev);
        if (err)
            return err;
    }
    p = dev->sendBuf + dev->sendLen;
    *request = dev->nextRequest++;
    OMLastRequest = *request;
    p[0] = call >> 8;
    p[1] = call;
    p[2] = flags >> 8;
    p[3] = flags;
    OMBigEndian32(p + 4, context);
    OMBigEndian32(p + 8, *request);
    OMBigEndian32(p + 12, stream);
    OMBigEndian32(p + 16, headLen + bodyLen);
    copy(p + HEADER_LEN, head, headLen);
    copy(p + HEADER_LEN + headLen, body, bodyLen);
    dev->sendLen += total;
    dev->sendCount++;
    return noErr;
}

/* Sends a request that gets a reply and waits for it. The payload stays in dev->replyBuf, and
 * the reply's status is the result. */
static OSErr request(OMDevice *dev, unsigned short call, unsigned long context,
                     unsigned long stream, const unsigned char *head, long headLen,
                     const void *body, long bodyLen, OMMessage *msg)
{
    unsigned long req;
    unsigned long deadline;
    OSErr err = queue(dev, call, 0, context, stream, head, headLen, body, bodyLen, &req);
    if (err)
        return err;
    dev->wantReply = req;
    dev->gotReply = false;
    err = OMFlush(dev);
    if (err)
        return err;
    deadline = TickCount() + REPLY_TICKS;
    while (!dev->gotReply) {
        if (TickCount() > deadline)
            return omErrNoReply;
        err = pump(dev);
        if (err)
            return err;
    }
    dev->wantReply = 0;
    if (msg) {
        msg->kind = omKindReply;
        msg->status = replyStatus;
        msg->request = req;
        msg->length = dev->replyLen;
        msg->payload = dev->replyBuf;
    }
    return replyStatus;
}

static OSErr get_u32(OMMessage *msg, unsigned long *v)
{
    if (msg->length != 4)
        return omErrBadParam;
    *v = OMGet32(msg->payload);
    return noErr;
}

static Ptr alloc(long size)
{
    return NewPtr(size);
}

OSErr OMOpenDevice(OMDevice *dev, short scsiID, unsigned short blindSize)
{
    OMDeviceInfo info;
    OSErr err;
    short i;

    dev->scsiID = scsiID;
    dev->nextRequest = 1;
    dev->blindSize = blindSize;
    dev->maxSend = MIN_SEND;
    dev->maxReceive = MIN_RECEIVE;
    dev->sendLen = 0;
    dev->sendCount = 0;
    dev->wantReply = 0;
    dev->readCount = 0;
    for (i = 0; i < OM_MAX_READS; i++)
        dev->reads[i].done = true;
    dev->sendBuf = (unsigned char *)alloc(MIN_SEND);
    dev->recvBuf = (unsigned char *)alloc(MIN_RECEIVE);
    dev->replyBuf = (unsigned char *)alloc(REPLY_MAX);
    if (!dev->sendBuf || !dev->recvBuf || !dev->replyBuf)
        return memFullErr;
    OMBlockSize = 0;
    err = OMGetDeviceInfo(dev, &info);
    if (err)
        return err;
    /* Now the buffers can have the sizes the device takes. */
    DisposePtr((Ptr)dev->sendBuf);
    DisposePtr((Ptr)dev->recvBuf);
    dev->maxSend = info.maxSend;
    dev->maxReceive = info.maxReceive;
    dev->sendBuf = (unsigned char *)alloc(dev->maxSend);
    dev->recvBuf = (unsigned char *)alloc(dev->maxReceive);
    if (!dev->sendBuf || !dev->recvBuf)
        return memFullErr;
    OMBlockSize = blindSize;
    return noErr;
}

void OMCloseDevice(OMDevice *dev)
{
    DisposePtr((Ptr)dev->sendBuf);
    DisposePtr((Ptr)dev->recvBuf);
    DisposePtr((Ptr)dev->replyBuf);
    OMBlockSize = 0;
}

OSErr OMGetDeviceInfo(OMDevice *dev, OMDeviceInfo *info)
{
    OMMessage msg;
    const unsigned char *p;
    unsigned short i, n;
    long at;
    OSErr err = request(dev, omCallDeviceInfo, 0, 0, NULL, 0, NULL, 0, &msg);
    if (err)
        return err;
    p = msg.payload;
    if (msg.length < 6)
        return omErrBadParam;
    info->runtimeVersion = OMGet32(p);
    n = (p[4] << 8) | p[5];
    at = 6 + 4L * n;
    if (msg.length < at + 17 || at + 17 + p[at + 16] > (long)msg.length)
        return omErrBadParam;
    info->archCount = n;
    for (i = 0; i < n && i < OM_MAX_ARCHES; i++)
        copy(info->arches[i], p + 6 + 4 * i, 4);
    info->memoryTotal = OMGet32(p + at);
    info->memoryFree = OMGet32(p + at + 4);
    info->maxSend = OMGet32(p + at + 8);
    info->maxReceive = OMGet32(p + at + 12);
    copy(info->name, p + at + 16, 1 + p[at + 16]);
    return noErr;
}

/* Gives the built-in at `index` and the number of built-ins the device has. */
OSErr OMGetBuiltin(OMDevice *dev, unsigned long index, unsigned long *count, StringPtr name,
                   unsigned long *version, StringPtr schema)
{
    long at, len;
    OMMessage msg;
    unsigned char first[4];
    const unsigned char *p;
    OSErr err;
    OMBigEndian32(first, index);
    err = request(dev, omCallListBuiltins, 0, 0, first, 4, NULL, 0, &msg);
    if (err)
        return err;
    p = msg.payload;
    if (msg.length < 12)
        return omErrBadParam;
    *count = OMGet32(p);
    if (OMGet32(p + 8) == 0)
        return omErrNotFound;
    if (msg.length < 17 || 17 + p[16] + 2 > msg.length)
        return omErrBadParam;
    *version = OMGet32(p + 12);
    copy(name, p + 16, 1 + p[16]);
    at = 17 + p[16];
    len = (p[at] << 8) | p[at + 1];
    if (at + 2 + len > (long)msg.length)
        return omErrBadParam;
    if (len > 255)
        len = 255;
    schema[0] = len;
    copy(schema + 1, p + at + 2, len);
    return noErr;
}

OSErr OMOpenContext(OMDevice *dev, OMContext *ctx)
{
    OMMessage msg;
    OSErr err = request(dev, omCallOpenContext, 0, 0, NULL, 0, NULL, 0, &msg);
    if (err)
        return err;
    ctx->device = dev;
    ctx->callFunction = 0;
    ctx->nextMem = 1;
    ctx->nextEvent = 1;
    ctx->idCount = 0;
    return get_u32(&msg, &ctx->id);
}

OSErr OMCloseContext(OMContext *ctx)
{
    OSErr err = request(ctx->device, omCallCloseContext, ctx->id, 0, NULL, 0, NULL, 0, NULL);
    ctx->id = 0;
    ctx->callFunction = 0;
    ctx->idCount = 0;
    return err;
}

/* Sends the image in pieces, each the total length, the piece's offset and its bytes. The
 * reply to the last one has the module's handle. */
OSErr OMLoadModule(OMContext *ctx, const void *image, long len, unsigned long *module)
{
    OMMessage msg;
    unsigned char head[8];
    const unsigned char *p = image;
    long at = 0, n, most = (long)ctx->device->maxSend - HEADER_LEN - 8;
    OSErr err = noErr;
    if (most > OMLoadPiece)
        most = OMLoadPiece;
    while (at < len && !err) {
        n = len - at > most ? most : len - at;
        OMBigEndian32(head, len);
        OMBigEndian32(head + 4, at);
        err = request(ctx->device, omCallLoadModule, ctx->id, 0, head, 8, p + at, n, &msg);
        at += n;
    }
    return err ? err : get_u32(&msg, module);
}

OSErr OMGetFunction(OMContext *ctx, unsigned long module, ConstStringPtr name,
                    unsigned long *function)
{
    OMMessage msg;
    unsigned char head[4 + 256];
    OSErr err;
    OMBigEndian32(head, module);
    copy(head + 4, name, 1 + name[0]);
    err = request(ctx->device, omCallFindFunction, ctx->id, 0, head, 5 + name[0], NULL, 0, &msg);
    return err ? err : get_u32(&msg, function);
}

OSErr OMCreateStream(OMContext *ctx, unsigned long *stream)
{
    OMMessage msg;
    OSErr err = request(ctx->device, omCallCreateStream, ctx->id, 0, NULL, 0, NULL, 0, &msg);
    return err ? err : get_u32(&msg, stream);
}

OSErr OMDestroyStream(OMContext *ctx, unsigned long stream)
{
    return request(ctx->device, omCallDestroyStream, ctx->id, stream, NULL, 0, NULL, 0, NULL);
}

/* Gives the context's id for a built-in, asking the device the first time. */
static OSErr find_builtin(OMContext *ctx, const char *name, unsigned long version,
                          unsigned long *id)
{
    unsigned char head[4 + 1 + NAME_LEN];
    OMMessage msg;
    OMBuiltinID *b;
    short i, n;
    OSErr err;

    for (i = 0; i < ctx->idCount; i++)
        if (ctx->ids[i].version == version && same_name(ctx->ids[i].name, name)) {
            *id = ctx->ids[i].id;
            return noErr;
        }
    for (n = 0; n < NAME_LEN && name[n]; n++)
        head[5 + n] = name[n];
    OMBigEndian32(head, version);
    head[4] = n;
    err = request(ctx->device, omCallFindBuiltin, ctx->id, 0, head, 5 + n, NULL, 0, &msg);
    if (err)
        return err;
    if (msg.length < 6)
        return omErrBadParam;
    *id = OMGet32(msg.payload);
    if (ctx->idCount < OM_MAX_IDS) {
        b = &ctx->ids[ctx->idCount++];
        for (i = 0; i < n; i++)
            b->name[i] = name[i];
        b->name[n] = 0;
        b->version = version;
        b->id = *id;
    }
    return noErr;
}

/* Loads the call kernel into the context the first time a built-in is launched. */
static OSErr need_call_kernel(OMContext *ctx)
{
    unsigned long module;
    OSErr err;
    if (ctx->callFunction)
        return noErr;
    err = OMLoadModule(ctx, callKernel, sizeof callKernel, &module);
    if (err)
        return err;
    return OMGetFunction(ctx, module, (ConstStringPtr) "\pcall", &ctx->callFunction);
}

OSErr OMLaunch(OMContext *ctx, unsigned long stream, unsigned long function, const void *args,
               long argLength, OMMem *created)
{
    unsigned char head[8];
    unsigned long req;
    unsigned short flags = 0;
    OMMem handle = 0;
    if (argLength > MAX_PARAMS)
        return omErrTooBig;
    if (created)
        handle = *created = ctx->nextMem++;
    OMBigEndian32(head, function);
    OMBigEndian32(head + 4, handle);
    return queue(ctx->device, omCallLaunch, flags, ctx->id, stream, head, 8, args, argLength, &req);
}

/* Launches a built-in through the call kernel. */
static OSErr launch_builtin(OMContext *ctx, unsigned long stream, const char *name,
                            const void *args, long argLength, OMMem handle)
{
    unsigned char head[8];
    unsigned long id, req;
    OSErr err = need_call_kernel(ctx);
    if (!err)
        err = find_builtin(ctx, name, 1, &id);
    if (err)
        return err;
    if (argLength > OM_MAX_ARGS)
        return omErrTooBig;
    OMBigEndian32(callBuf, id);
    copy(callBuf + 4, args, argLength);
    OMBigEndian32(head, ctx->callFunction);
    OMBigEndian32(head + 4, handle);
    return queue(ctx->device, omCallLaunch, 0, ctx->id, stream, head, 8, callBuf,
                 4 + argLength, &req);
}

OSErr OMLaunchBuiltin(OMContext *ctx, unsigned long stream, const char *name, const void *args,
                      long argLength, OMMem *created)
{
    OMMem handle = 0;
    if (created)
        handle = *created = ctx->nextMem++;
    return launch_builtin(ctx, stream, name, args, argLength, handle);
}

OSErr OMMemAlloc(OMContext *ctx, unsigned long stream, long size, OMMem *mem)
{
    unsigned char a[4];
    OMBigEndian32(a, size);
    return OMLaunchBuiltin(ctx, stream, "mem.alloc", a, 4, mem);
}

OSErr OMMemFree(OMContext *ctx, unsigned long stream, OMMem mem)
{
    unsigned char a[4];
    OMBigEndian32(a, mem);
    return OMLaunchBuiltin(ctx, stream, "mem.free", a, 4, NULL);
}

/* A copy in is a step. One request holds as many bytes as a SEND has room for after its header
 * and the copy's handle and offset, so a longer copy goes in several requests. */
OSErr OMCopyToDevice(OMContext *ctx, unsigned long stream, OMMem dst, long offset,
                     const void *src, long length)
{
    unsigned char head[8];
    const unsigned char *s = src;
    long limit = (long)ctx->device->maxSend - HEADER_LEN - 8, n;
    unsigned long req;
    OSErr err;
    while (length > 0) {
        n = length > limit ? limit : length;
        OMBigEndian32(head, dst);
        OMBigEndian32(head + 4, offset);
        err = queue(ctx->device, omCallCopyIn, 0, ctx->id, stream, head, 8, s, n, &req);
        if (err)
            return err;
        s += n;
        offset += n;
        length -= n;
    }
    return noErr;
}

/* A copy out is one step, whatever its length. Its bytes come back in as many messages as the
 * device needs. */
OSErr OMCopyFromDevice(OMContext *ctx, unsigned long stream, void *dst, OMMem src, long offset,
                       long length)
{
    unsigned char a[12];
    OMDevice *dev = ctx->device;
    unsigned long req;
    OSErr err;
    if (length <= 0)
        return noErr;
    /* With every note in use, hold until the device has sent what is queued. */
    if (dev->readCount >= OM_MAX_READS) {
        unsigned long deadline = TickCount() + ROOM_TICKS;
        short i, open;
        err = OMFlush(dev);
        for (;;) {
            if (err)
                return err;
            for (i = 0, open = 0; i < dev->readCount; i++)
                open += !dev->reads[i].done;
            if (open < OM_MAX_READS) {
                /* Compact the finished notes away. */
                short k = 0;
                for (i = 0; i < dev->readCount; i++)
                    if (!dev->reads[i].done)
                        dev->reads[k++] = dev->reads[i];
                dev->readCount = k;
                break;
            }
            if (TickCount() > deadline)
                return omErrNoReply;
            err = pump(dev);
        }
    }
    OMBigEndian32(a, src);
    OMBigEndian32(a + 4, offset);
    OMBigEndian32(a + 8, length);
    err = queue(dev, omCallCopyOut, 0, ctx->id, stream, a, 12, NULL, 0, &req);
    if (err)
        return err;
    dev->reads[dev->readCount].request = req;
    dev->reads[dev->readCount].dst = dst;
    dev->reads[dev->readCount].len = length;
    dev->reads[dev->readCount].arrived = 0;
    dev->reads[dev->readCount].done = false;
    dev->readCount++;
    return noErr;
}

OSErr OMEventRecord(OMContext *ctx, unsigned long stream, unsigned long *event)
{
    unsigned char p[4];
    unsigned long req;
    *event = ctx->nextEvent++;
    OMBigEndian32(p, *event);
    return queue(ctx->device, omCallRecordEvent, 0, ctx->id, stream, p, 4, NULL, 0, &req);
}

OSErr OMStreamWaitEvent(OMContext *ctx, unsigned long stream, unsigned long event)
{
    unsigned char p[4];
    unsigned long req;
    OMBigEndian32(p, event);
    return queue(ctx->device, omCallWaitEvent, 0, ctx->id, stream, p, 4, NULL, 0, &req);
}

OSErr OMEventFree(OMContext *ctx, unsigned long event)
{
    unsigned char p[4];
    OMBigEndian32(p, event);
    return request(ctx->device, omCallFreeEvent, ctx->id, 0, p, 4, NULL, 0, NULL);
}

OSErr OMEventQuery(OMContext *ctx, unsigned long event, Boolean *happened, unsigned long *timeHigh,
                   unsigned long *timeLow)
{
    unsigned char p[4];
    OMMessage msg;
    OSErr err;
    OMBigEndian32(p, event);
    err = request(ctx->device, omCallReadEvent, ctx->id, 0, p, 4, NULL, 0, &msg);
    if (err)
        return err;
    if (msg.length < 15)
        return omErrBadParam;
    *happened = msg.payload[0] == 1;
    *timeHigh = OMGet32(msg.payload + 1);
    *timeLow = OMGet32(msg.payload + 5);
    return noErr;
}

OSErr OMStreamWait(OMContext *ctx, unsigned long stream, long ticks, OSErr *stepError,
                   unsigned long *step)
{
    OMDevice *dev = ctx->device;
    unsigned long deadline = TickCount() + ticks;
    OMMessage msg;
    OSErr err;
    short i;

    *stepError = 0;
    *step = 0;
    for (;;) {
        err = request(dev, omCallStreamQuery, ctx->id, stream, NULL, 0, NULL, 0, &msg);
        if (err)
            return err;
        if (msg.length < 7)
            return omErrBadParam;
        *stepError = (short)((msg.payload[1] << 8) | msg.payload[2]);
        *step = OMGet32(msg.payload + 3);
        if (*stepError || msg.payload[0] == 1)
            break;
        if (TickCount() > deadline)
            return omErrNoReply;
    }
    /* A read's data can come after the reply that says the stream is idle. */
    deadline = TickCount() + REPLY_TICKS;
    for (i = 0; i < dev->readCount && *stepError == 0; i++)
        while (!dev->reads[i].done) {
            if (TickCount() > deadline)
                return omErrNoReply;
            err = pump(dev);
            if (err)
                return err;
        }
    dev->readCount = 0;
    return noErr;
}

/* Asks the device how much plain and opaque device memory the context holds. */
OSErr OMGetMemoryUse(OMContext *ctx, unsigned long *plain, unsigned long *opaque)
{
    OMMessage msg;
    unsigned char p[4];
    OSErr err;
    OMBigEndian32(p, ctx->id);
    err = request(ctx->device, omCallStatistics, 0, 0, p, 4, NULL, 0, &msg);
    if (err)
        return err;
    /* Total and free memory, the number of contexts, then this context's entry */
    if (msg.length < 22 || msg.payload[8] != 0 || msg.payload[9] != 1 ||
        OMGet32(msg.payload + 10) != ctx->id)
        return omErrBadParam;
    *plain = OMGet32(msg.payload + 14);
    *opaque = OMGet32(msg.payload + 18);
    return noErr;
}
