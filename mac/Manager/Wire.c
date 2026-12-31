/*
 * Requests and messages. A request goes into the device's queue, and the queue goes out in as
 * few SENDs as it can. Messages come back with RECEIVE, and the manager routes each one. The
 * reply the manager waits for goes to g.reply. The bytes of a read go to the buffer of the
 * program that asked for them.
 */

#include <Events.h>
#include <OSUtils.h>
#include "Manager.h"

/* ---------------------------------------------------------------- pauses */

/* The longest pause is six ticks, a tenth of a second. */
#define MAX_PAUSE_TICKS 6
/* A pause lasts an eighth of the time spent waiting, so it begins after eight ticks. A call
 * finds out that the device is done at most an eighth late, and a job that takes less than
 * eight ticks isn't held up at all. */
#define PAUSE_SHARE 8

void BackoffStart(Backoff *b)
{
    b->start = TickCount();
}

void BackoffProgress(Backoff *b)
{
    b->start = TickCount();
}

void BackoffWait(Backoff *b, unsigned long deadline)
{
    unsigned long now = TickCount();
    long left = (long)(deadline - now);
    unsigned long ticks = (now - b->start) / PAUSE_SHARE;
    if (ticks > MAX_PAUSE_TICKS)
        ticks = MAX_PAUSE_TICKS;
    if (left <= 0 || ticks == 0)
        return;
    if ((long)ticks > left)
        ticks = left;
    while (TickCount() - now < ticks)
        ;
}

/* The bytes of copies out that have arrived, so that a wait can tell whether data moved */
unsigned long ReadBytesArrived;

/* ---------------------------------------------------------------- requests */

short DeviceIndex(const Device *dev)
{
    return dev - g.devices;
}

INLINE long queued(const Device *dev)
{
    return dev->outUsed + dev->directBytes;
}

static void clearQueue(Device *dev)
{
    dev->outUsed = 0;
    dev->requests = 0;
    dev->directCount = 0;
    dev->directBytes = 0;
}

/* Takes the first count requests off the queue, which the device has taken */
static void dropFirst(Device *dev, short count)
{
    long offset = dev->requestEnd[count - 1], gone = 0, used, before = 0;
    short dropped = 0, i;
    /* A piece of direct data ends where its request ends, so it is before offset or after. */
    for (i = 0; i < dev->directCount; i++) {
        long start = dev->direct[i].pos + before;
        if (start + dev->direct[i].n <= offset) {
            gone += dev->direct[i].n;
            before += dev->direct[i].n;
            dropped++;
        } else {
            break;
        }
    }
    used = offset - gone;
    if (dev->outUsed > used)
        BlockMove(dev->out + used, dev->out, dev->outUsed - used);
    dev->outUsed -= used;
    for (i = dropped; i < dev->directCount; i++) {
        dev->direct[i - dropped] = dev->direct[i];
        dev->direct[i - dropped].pos -= used;
    }
    dev->directCount -= dropped;
    dev->directBytes -= gone;
    for (i = count; i < dev->requests; i++)
        dev->requestEnd[i - count] = dev->requestEnd[i] - offset;
    dev->requests -= count;
}

/* Sends the whole queue. When the device has no room for all of it, the rest goes again
 * after the device has had time to work, and the call holds until the device takes it. */
OSErr WireFlush(Device *dev)
{
    unsigned long progress = TickCount();
    OSErr err;
    while (dev->requests > 0) {
        Seg segs[2 * MAX_DIRECT + 1];
        short n = 0, i;
        long at = 0, accepted;
        for (i = 0; i < dev->directCount; i++) {
            if (dev->direct[i].pos > at) {
                segs[n].p = dev->out + at;
                segs[n++].n = dev->direct[i].pos - at;
            }
            segs[n].p = dev->direct[i].p;
            segs[n++].n = dev->direct[i].n;
            at = dev->direct[i].pos;
        }
        if (dev->outUsed > at) {
            segs[n].p = dev->out + at;
            segs[n++].n = dev->outUsed - at;
        }
        err = ScsiSend(dev, segs, n, queued(dev), &accepted);
        if (err == noErr) {
            clearQueue(dev);
            return noErr;
        }
        if (err != errNoRoom) {
            clearQueue(dev);
            return err;
        }
        if (accepted > 0 && accepted < dev->requests) {
            dropFirst(dev, accepted);
            progress = TickCount();
        } else if (accepted >= dev->requests) {
            clearQueue(dev);
            return noErr;
        }
        if ((long)(TickCount() - progress) > HOLD_TICKS) {
            clearQueue(dev);
            return omErrNoMemory;
        }
        err = WirePump(DeviceIndex(dev));
        if (err) {
            clearQueue(dev);
            return err;
        }
    }
    return noErr;
}

/* Makes room for a request in the queue, writes its header and gives where its payload goes. The
 * payload is inBuffer bytes that the caller writes, and then directLen bytes that stay in the
 * program's memory at direct until the queue goes out, so the caller must flush before it lets
 * go of them. The queue goes out first when the request doesn't fit. On failure it gives NULL
 * and the error. */
unsigned char *QueueStart(Device *dev, unsigned short call, unsigned short flags,
                          unsigned long context, unsigned long stream, long inBuffer,
                          const void *direct, long directLen, unsigned long *request,
                          OSErr *err)
{
    long need = HEADER_LEN + inBuffer;
    unsigned char *h;
    /* The usual request fits and nothing waits to go straight from a program. */
    if (directLen != 0 || dev->directCount != 0 || dev->outUsed + need > dev->outSize ||
        dev->requests >= MAX_REQUESTS) {
        if (need > dev->outSize || need + directLen > (long)dev->maxSend) {
            *err = omErrTooBig;
            return NULL;
        }
        if (dev->outUsed + need > dev->outSize ||
            queued(dev) + need + directLen > (long)dev->maxSend || dev->requests >= MAX_REQUESTS ||
            (directLen > 0 && dev->directCount >= MAX_DIRECT)) {
            *err = WireFlush(dev);
            if (*err)
                return NULL;
        }
    }
    *request = dev->nextRequest++;
    if (dev->nextRequest == 0)
        dev->nextRequest = 1;
    h = dev->out + dev->outUsed;
    Put16(h, call);
    Put16(h + 2, flags);
    Put32(h + 4, context);
    Put32(h + 8, *request);
    Put32(h + 12, stream);
    Put32(h + 16, inBuffer + directLen);
    dev->outUsed += need;
    if (directLen > 0) {
        Direct *d = &dev->direct[dev->directCount++];
        d->pos = dev->outUsed;
        d->p = direct;
        d->n = directLen;
        dev->directBytes += directLen;
    }
    dev->requestEnd[dev->requests++] = dev->outUsed + dev->directBytes;
    *err = noErr;
    return h + HEADER_LEN;
}

/* Adds a request to the queue. Its payload is head, then body, then direct. */
OSErr QueueRequest(Device *dev, unsigned short call, unsigned short flags, unsigned long context,
                   unsigned long stream, const unsigned char *head, long headLen,
                   const void *body, long bodyLen, const void *direct, long directLen,
                   unsigned long *request)
{
    OSErr err;
    unsigned char *p = QueueStart(dev, call, flags, context, stream, headLen + bodyLen, direct,
                                  directLen, request, &err);
    if (!p)
        return err;
    Copy(p, head, headLen);
    Copy(p + headLen, body, bodyLen);
    return noErr;
}

/* Sends a request and waits for its reply. The reply's status is in g.replyStatus and its
 * payload in g.reply. */
OSErr WireRequest(Device *dev, unsigned short call, unsigned long context, unsigned long stream,
                  const unsigned char *head, long headLen, const void *body, long bodyLen)
{
    unsigned long deadline, request;
    short d = DeviceIndex(dev);
    OSErr err;
    g.gotReply = false;
    err = QueueRequest(dev, call, 0, context, stream, head, headLen, body, bodyLen, NULL, 0,
                       &request);
    if (err)
        return err;
    g.waitingFor = request;
    g.waitingDevice = d;
    err = WireFlush(dev);
    deadline = TickCount() + REPLY_TICKS;
    while (err == noErr && !g.gotReply && TickCount() < deadline)
        err = WirePump(d);
    g.waitingDevice = -1;
    if (err)
        return err;
    return g.gotReply ? noErr : omErrNoReply;
}

/* Removes the queued requests of a context that is closing, and the reads it waits for */
void DropContextRequests(Device *dev, unsigned long contextId, short context)
{
    long at = 0, out = 0;
    short i, kept = 0;
    if (dev->directCount == 0) {
        for (i = 0; i < dev->requests; i++) {
            const unsigned char *h = dev->out + at;
            long len = HEADER_LEN + Get32(h + 16);
            if (Get32(h + 4) != contextId) {
                if (out != at)
                    BlockMove(dev->out + at, dev->out + out, len);
                out += len;
                dev->requestEnd[kept++] = out;
            }
            at += len;
        }
        dev->outUsed = out;
        dev->requests = kept;
    }
    for (i = 0; i < MAX_COPY_EVENTS; i++)
        if (g.copyEvents[i].context == context)
            g.copyEvents[i].request = 0;
    for (i = 0; i < MAX_READS; i++)
        if (g.reads[i].inUse && g.reads[i].context == context)
            g.reads[i].inUse = false;
}

Boolean ReadsFull(void)
{
    short i;
    for (i = 0; i < MAX_READS; i++)
        if (!g.reads[i].inUse)
            return false;
    return true;
}

OSErr AddRead(short device, short context, unsigned long stream, unsigned long request,
              void *dst, long length, long row, long gap)
{
    short i;
    for (i = 0; i < MAX_READS; i++)
        if (!g.reads[i].inUse) {
            Read *r = &g.reads[i];
            r->inUse = true;
            r->device = device;
            r->context = context;
            r->stream = stream;
            r->request = request;
            r->dst = dst;
            r->length = length;
            r->arrived = 0;
            r->row = row;
            r->gap = gap;
            r->column = 0;
            return noErr;
        }
    return omErrTooMany;
}

short ReadsPending(short device, unsigned long stream)
{
    short i, n = 0;
    for (i = 0; i < MAX_READS; i++)
        if (g.reads[i].inUse && g.reads[i].device == device && g.reads[i].stream == stream)
            n++;
    return n;
}

/* A stream that failed won't send the data of the copies out queued behind the failure. */
void DropReads(short device, unsigned long stream)
{
    short i;
    for (i = 0; i < MAX_READS; i++)
        if (g.reads[i].inUse && g.reads[i].device == device && g.reads[i].stream == stream)
            g.reads[i].inUse = false;
}

void AddFault(short device, short context, unsigned long stream, short status)
{
    OMFault *f;
    short i;
    for (i = OM_MAX_FAULTS - 1; i > 0; i--)
        g.faults[i] = g.faults[i - 1];
    f = &g.faults[0];
    f->ticks = TickCount();
    f->device = device + 1;
    f->stream = stream;
    f->status = status;
    f->program[0] = 0;
    if (context >= 0 && g.contexts[context].program >= 0)
        Copy(f->program, g.programs[g.contexts[context].program].name,
             1 + g.programs[g.contexts[context].program].name[0]);
    g.faultCount++;
}

/* Notes that bytes of a copy out arrived. The note goes when the last byte has come. */
static void arrive(Read *r, long bytes)
{
    if (r->gap == 0) {
        r->dst += bytes;
    } else {
        long at = r->column + bytes, rows = at / r->row;
        r->dst += bytes + rows * r->gap;
        r->column = at - rows * r->row;
    }
    r->arrived += bytes;
    ReadBytesArrived += bytes;
    if (r->arrived >= r->length) {
        short i;
        r->inUse = false;
        for (i = 0; i < MAX_COPY_EVENTS; i++)
            if (g.copyEvents[i].request == r->request && g.copyEvents[i].device == r->device)
                g.copyEvents[i].done = true;
    }
}

/* The copy out that a read data message belongs to, if a program is waiting for it */
static Read *findRead(short device, unsigned long request)
{
    short i;
    for (i = 0; i < MAX_READS; i++)
        if (g.reads[i].inUse && g.reads[i].device == device && g.reads[i].request == request)
            return &g.reads[i];
    return NULL;
}

static void route(short device, const unsigned char *m)
{
    unsigned short kind = (m[0] << 8) | m[1];
    short status = (short)((m[2] << 8) | m[3]);
    unsigned long request = Get32(m + 4);
    long len = Get32(m + 8);
    const unsigned char *payload = m + MESSAGE_HEADER_LEN;

    if (kind == wireReply && device == g.waitingDevice && request == g.waitingFor) {
        g.gotReply = true;
        g.replyStatus = status;
        g.replyLength = len > REPLY_LEN ? REPLY_LEN : len;
        Copy(g.reply, payload, g.replyLength);
    } else if (kind == wireReadData) {
        Read *r = findRead(device, request);
        if (r) {
            long room = r->length - r->arrived, n = len < room ? len : room;
            while (n > 0) {
                long k = r->gap == 0 || n < r->row - r->column ? n : r->row - r->column;
                Copy(r->dst, payload, k);
                arrive(r, k);
                payload += k;
                n -= k;
            }
        }
    }
    /* Anything else answers a request that is no longer wanted, and it is dropped. */
}

static const Read *directDestination(short device, const unsigned char *h)
{
    if (((h[0] << 8) | h[1]) != wireReadData)
        return NULL;
    return findRead(device, Get32(h + 4));
}

static void directDone(short device, const unsigned char *h, long bytes)
{
    Read *r = findRead(device, Get32(h + 4));
    if (r)
        arrive(r, bytes);
}

const Router wireRouter = {directDestination, directDone, route};

/* Reads what the device has queued and routes each message */
OSErr WirePump(short device)
{
    Device *dev = &g.devices[device];
    Boolean routed;
    long count = ScsiReceive(dev, dev->in, dev->inSize, &wireRouter, &routed), at;
    if (count < 0)
        return omErrTransport;
    if (routed)
        return noErr;
    for (at = 4; at + MESSAGE_HEADER_LEN <= 4 + count;) {
        const unsigned char *m = dev->in + at;
        long mlen = Get32(m + 8);
        if (at + MESSAGE_HEADER_LEN + mlen > 4 + count)
            return omErrTransport;
        route(device, m);
        at += MESSAGE_HEADER_LEN + mlen;
    }
    return noErr;
}
