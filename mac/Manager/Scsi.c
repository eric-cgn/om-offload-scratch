/*
 * The SCSI side of an Offload device. It uses the SCSI Manager of the Macintosh Plus ROM.
 * A device whose INQUIRY gives a blind size above 0 gets blind transfers in blocks no larger
 * than that size. Any other device gets polled transfers. Every command counts toward the
 * device's totals.
 */

#include <OSUtils.h>
#include "Manager.h"

/* The SCSI Manager traps of the Plus ROM. Multiversal has no SCSI.h. */
pascal OSErr SCSIGet(void) M68K_INLINE(0x3F3C, 0x0001, 0xA815);
pascal OSErr SCSISelect(short targetID) M68K_INLINE(0x3F3C, 0x0002, 0xA815);
pascal OSErr SCSICmd(Ptr buffer, short count) M68K_INLINE(0x3F3C, 0x0003, 0xA815);
pascal OSErr SCSIComplete(short *stat, short *message, unsigned long wait)
    M68K_INLINE(0x3F3C, 0x0004, 0xA815);
pascal OSErr SCSIRead(Ptr tibPtr) M68K_INLINE(0x3F3C, 0x0005, 0xA815);
pascal OSErr SCSIWrite(Ptr tibPtr) M68K_INLINE(0x3F3C, 0x0006, 0xA815);
pascal OSErr SCSIRBlind(Ptr tibPtr) M68K_INLINE(0x3F3C, 0x0008, 0xA815);
pascal OSErr SCSIWBlind(Ptr tibPtr) M68K_INLINE(0x3F3C, 0x0009, 0xA815);

enum { scInc = 1, scStop = 7 };

/* One transfer instruction. GCC for the 68000 aligns a long to 2 bytes, so this has the
 * 10-byte layout the SCSI Manager reads. */
typedef struct {
    short op;
    long param1;
    long param2;
} SCSIInstr;

/* How long SCSIComplete waits for the end of a command, in ticks. An INQUIRY during the scan
 * waits less, so that a target that never finishes doesn't hold up startup. */
#define COMPLETE_TICKS 120
#define INQUIRY_TICKS 20
/* How long a command to a device waits for a free bus, in ticks */
#define BUSY_TICKS 30
/* The most instructions one call of the SCSI Manager runs */
#define TIB_MAX 24
/* The most rows of a rectangle one call reads */
#define ROWS_MAX 72
/* The SCSI status of CHECK CONDITION */
#define STATUS_CHECK 2

/* Starts a command. It arbitrates, selects the target and sends the command block. It gives
 * selected as false when no target answered the selection, and then no command is under way. */
static OSErr start(short id, unsigned char *cdb, Boolean *selected)
{
    OSErr err = SCSIGet();
    *selected = false;
    if (err)
        return err;
    err = SCSISelect(id);
    if (err)
        return err;
    *selected = true;
    return SCSICmd((Ptr)cdb, 6);
}

/* Starts a command on a device that is known to be there. Another program's disk can hold the
 * bus, and then nothing has gone out yet, so this tries again for a while. */
static OSErr startDevice(Device *dev, unsigned char *cdb, Boolean *selected)
{
    unsigned long began = TickCount();
    OSErr err;
    do
        err = start(dev->s.info.scsiID, cdb, selected);
    while (!*selected && TickCount() - began < BUSY_TICKS);
    return err;
}

/* Ends a command and gives the target's status, or -1 if the SCSI Manager failed. It runs
 * after every command that got as far as selection, whatever happened, so that the bus is
 * always left free. */
static short finish(OSErr err, unsigned long wait)
{
    short stat = -1, msg = 0;
    OSErr cerr = SCSIComplete(&stat, &msg, wait);
    if (cerr)
        return -1;
    if (err)
        return stat == 0 ? -1 : (stat & 0x1E);
    return stat & 0x1E;
}

static OSErr runTib(Boolean in, Boolean blind, SCSIInstr *tib, short n)
{
    tib[n].op = scStop;
    tib[n].param1 = 0;
    tib[n].param2 = 0;
    if (blind)
        return in ? SCSIRBlind((Ptr)tib) : SCSIWBlind((Ptr)tib);
    return in ? SCSIRead((Ptr)tib) : SCSIWrite((Ptr)tib);
}

/* Moves the segments in one data phase. A blind device gets blocks of at most its blind size,
 * each its own TIB instruction, so the SCSI Manager checks the bus before each block and not
 * before each byte. Snow's bus has no pauses or timeouts, so Snow can't show whether a blind
 * block would lose data on a real Plus. This needs testing on a real Mac. */
static OSErr transfer(Boolean in, long blindSize, const Seg *segs, short count)
{
    SCSIInstr tib[TIB_MAX + 1];
    short n = 0, i;
    OSErr err;
    for (i = 0; i < count; i++) {
        const char *p = segs[i].p;
        long left = segs[i].n;
        while (left > 0) {
            long b = (blindSize > 0 && left > blindSize) ? blindSize : left;
            tib[n].op = scInc;
            tib[n].param1 = (long)p;
            tib[n].param2 = b;
            n++;
            p += b;
            left -= b;
            if (n == TIB_MAX) {
                err = runTib(in, blindSize > 0, tib, n);
                if (err)
                    return err;
                n = 0;
            }
        }
    }
    return n ? runTib(in, blindSize > 0, tib, n) : noErr;
}

static OSErr transferOne(Boolean in, long blindSize, void *buf, long len)
{
    Seg s;
    s.p = buf;
    s.n = len;
    return transfer(in, blindSize, &s, 1);
}

/* Reads bytes of a copy out into the rows it goes to. Each row is one instruction, since a loop
 * would take three. */
static OSErr transferRows(long blindSize, const Read *r, long n)
{
    SCSIInstr tib[ROWS_MAX + 1];
    unsigned char *p = r->dst;
    long k;
    short count = 0;
    OSErr err = noErr;
    if (r->gap == 0)
        return transferOne(true, blindSize, p, n);
    k = r->row - r->column;
    while (n > 0 && err == noErr) {
        if (k > n)
            k = n;
        if (blindSize > 0 && k > blindSize) {
            err = transferOne(true, blindSize, p, k);
        } else {
            tib[count].op = scInc;
            tib[count].param1 = (long)p;
            tib[count++].param2 = k;
        }
        n -= k;
        p += k + r->gap;
        k = r->row;
        if (count > 0 && (count == ROWS_MAX || n == 0)) {
            err = runTib(true, blindSize > 0, tib, count);
            count = 0;
        }
    }
    return err;
}

static void cdb6(unsigned char *cdb, unsigned char op, long len)
{
    cdb[0] = op;
    cdb[1] = 0;
    cdb[2] = len >> 16;
    cdb[3] = len >> 8;
    cdb[4] = len;
    cdb[5] = 0;
}

/* INQUIRY. It reads the 5-byte header first, then the bytes the device says follow. It gives
 * the bytes read, or -1 if no device answered. The device's blind size isn't known yet, so
 * these transfers are polled. */
short ScsiInquiry(short id, unsigned char *data, short max)
{
    unsigned char cdb[6];
    short got = 0;
    Boolean selected;
    OSErr err;
    cdb6(cdb, 0x12, 0);
    cdb[4] = max;
    err = start(id, cdb, &selected);
    if (!selected)
        return -1;
    if (err == noErr) {
        err = transferOne(true, 0, data, 5);
        if (err == noErr) {
            short more = data[4];
            got = 5;
            if (more > max - 5)
                more = max - 5;
            if (more > 0) {
                err = transferOne(true, 0, data + 5, more);
                if (err == noErr)
                    got += more;
            }
        }
    }
    if (finish(err, INQUIRY_TICKS) != 0 && got == 0)
        return -1;
    return got;
}

/* True when the INQUIRY data is a processor device with the OFLD signature */
Boolean ScsiIsOffload(const unsigned char *inq, short len)
{
    return len >= 42 && (inq[0] & 0x1F) == 3 && inq[36] == 'O' && inq[37] == 'F' &&
           inq[38] == 'L' && inq[39] == 'D';
}

/* REQUEST SENSE after a CHECK CONDITION. It gives the sense key, the additional sense code
 * and the information field, and whether the information is valid. */
static Boolean requestSense(Device *dev, short *key, short *code, unsigned long *info,
                            Boolean *valid)
{
    unsigned char cdb[6], sense[18];
    Boolean selected, ok = false;
    OSErr err;
    unsigned long began = TickCount();
    short i;
    for (i = 0; i < 18; i++)
        sense[i] = 0;
    cdb6(cdb, 0x03, 18);
    dev->s.commands++;
    err = startDevice(dev, cdb, &selected);
    if (!selected)
        return false;
    if (err == noErr) {
        err = transferOne(true, dev->blind, sense, 8);
        if (err == noErr) {
            short more = sense[7];
            if (more > 10)
                more = 10;
            if (more > 0)
                err = transferOne(true, dev->blind, sense + 8, more);
            ok = err == noErr;
        }
    }
    finish(err, COMPLETE_TICKS);
    dev->s.busyTicks += TickCount() - began;
    *valid = (sense[0] & 0x80) != 0;
    *key = sense[2] & 0x0F;
    *code = sense[12];
    *info = Get32(sense + 3);
    return ok;
}

/* SEND of the segments, which together are one or more whole requests. It gives noErr, or
 * omErrTransport when the device refused them, or errNoRoom when the device took only the
 * first requests. */
OSErr ScsiSend(Device *dev, const Seg *segs, short count, long total, long *accepted)
{
    unsigned char cdb[6];
    Boolean selected;
    OSErr err;
    short status;
    unsigned long began = TickCount();
    *accepted = 0;
    cdb6(cdb, 0x0A, total);
    dev->s.commands++;
    err = startDevice(dev, cdb, &selected);
    if (!selected)
        return omErrTransport;
    if (err == noErr)
        err = transfer(false, dev->blind, segs, count);
    status = finish(err, COMPLETE_TICKS);
    dev->s.busyTicks += TickCount() - began;
    if (status == 0) {
        dev->s.bytesSent += total;
        return noErr;
    }
    if (status == STATUS_CHECK) {
        short key, code;
        unsigned long info;
        Boolean valid;
        if (requestSense(dev, &key, &code, &info, &valid) && key == 9 && code == 0x80 && valid) {
            dev->s.bytesSent += total;
            *accepted = info;
            return errNoRoom;
        }
    }
    return omErrTransport;
}

/* The transport's side of a copy in. Each request carries the copy's handle, the offset of its
 * piece and the piece's bytes, and it must fit one SEND. A copy that fits a quarter of the
 * queue's buffer goes into the queue and shares a SEND with other requests. A longer copy goes
 * from the program's memory, and this sends it before it returns. */
OSErr TransportCopyIn(Device *dev, unsigned long context, unsigned long stream,
                      unsigned long handle, unsigned long offset, const void *src, long length)
{
    long limit = (long)dev->maxSend - HEADER_LEN - COPY_HEAD;
    long small = dev->outSize / 4, done = 0;
    unsigned long request;
    OSErr err = noErr;
    if (small > limit)
        small = limit;
    while (err == noErr && done < length) {
        long n = length - done > limit ? limit : length - done;
        const char *from = (const char *)src + done;
        unsigned char *p;
        if (length <= small)
            p = QueueStart(dev, wireCopyIn, 0, context, stream, COPY_HEAD + n, NULL, 0,
                           &request, &err);
        else
            p = QueueStart(dev, wireCopyIn, 0, context, stream, COPY_HEAD, from, n, &request,
                           &err);
        if (!p)
            break;
        Put32(p, handle);
        Put32(p + 4, offset + done);
        if (length <= small)
            Copy(p + COPY_HEAD, from, n);
        done += n;
    }
    if (length > small) {
        OSErr err2 = WireFlush(dev);
        if (err == noErr)
            err = err2;
    }
    return err;
}

/* Counts at or above this many bytes read message by message. A smaller count is read whole,
 * since each transfer has a cost of its own. */
#define DIRECT_COUNT 1024

/* Reads a big count message by message. The data of a copy out goes where the router says, and
 * the data of anything else goes through the buffer. A message that fits neither is read and
 * dropped. */
static OSErr receiveBig(Device *dev, long count, unsigned char *data, long max,
                        const Router *router)
{
    long left = count;
    short d = DeviceIndex(dev);
    OSErr err = noErr;
    while (left > 0 && err == noErr) {
        long len;
        const Read *dst;
        if (left < 12)
            return omErrTransport;
        err = transferOne(true, dev->blind, data, 12);
        if (err)
            return err;
        len = Get32(data + 8);
        if (12 + len > left)
            return omErrTransport;
        dst = len >= DIRECT_COUNT ? router->direct(d, data) : NULL;
        if (dst) {
            long room = dst->length - dst->arrived, n = len < room ? len : room;
            err = transferRows(dev->blind, dst, n);
            if (err == noErr)
                router->directDone(d, data, n);
            /* Bytes past the room are read and dropped. */
            if (err == noErr && len > n) {
                long rest = len - n;
                while (rest > 0 && err == noErr) {
                    long k = rest < max - 12 ? rest : max - 12;
                    err = transferOne(true, dev->blind, data + 12, k);
                    rest -= k;
                }
            }
        } else if (12 + len <= max) {
            if (len > 0)
                err = transferOne(true, dev->blind, data + 12, len);
            if (err == noErr)
                router->message(d, data);
        } else {
            long rest = len;
            while (rest > 0 && err == noErr) {
                long k = rest < max - 12 ? rest : max - 12;
                err = transferOne(true, dev->blind, data + 12, k);
                rest -= k;
            }
        }
        left -= 12 + len;
    }
    return err;
}

/* RECEIVE into data, the count and then the messages. The command asks for as much as the
 * device gives in one RECEIVE, which can be more than the buffer holds. The messages of a big
 * count are read one by one, so the buffer only has to hold a message that isn't a copy out's.
 * It gives the count, or -1. When routed comes back true, the manager has routed the messages
 * already and data holds nothing. */
long ScsiReceive(Device *dev, unsigned char *data, long max, const Router *router,
                 Boolean *routed)
{
    unsigned char cdb[6];
    long count = -1;
    Boolean selected;
    OSErr err;
    unsigned long began = TickCount();
    *routed = false;
    cdb6(cdb, 0x08, dev->maxReceive);
    dev->s.commands++;
    err = startDevice(dev, cdb, &selected);
    if (!selected)
        return -1;
    if (err == noErr) {
        err = transferOne(true, dev->blind, data, 4);
        if (err == noErr) {
            count = Get32(data);
            if (count > (long)dev->maxReceive - 4) {
                count = -1;
            } else if (count >= DIRECT_COUNT || count > max - 4) {
                *routed = true;
                if (receiveBig(dev, count, data, max, router) != noErr)
                    count = -1;
            } else if (count > 0 && transferOne(true, dev->blind, data + 4, count) != noErr) {
                count = -1;
            }
        }
    }
    err = finish(err, COMPLETE_TICKS);
    dev->s.busyTicks += TickCount() - began;
    if (err != 0 || count < 0)
        return -1;
    dev->s.bytesReceived += 4 + count;
    return count;
}
