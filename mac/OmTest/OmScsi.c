/*
 * The SCSI side of an Offload device. It uses the SCSI Manager of the Macintosh Plus ROM. A
 * transfer is polled, with a check on each byte, unless OMBlockSize is set. Then the data goes in
 * blind blocks of at most that size.
 */

#include <OSUtils.h>
#include "Om.h"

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

unsigned long OMScsiCommands;
unsigned short OMBlockSize;

enum { scInc = 1, scStop = 7 };

/* One transfer instruction. GCC for the 68000 aligns a long to 2 bytes, so this has the
 * 10-byte layout the SCSI Manager reads. */
typedef struct {
    short op;
    long param1;
    long param2;
} SCSIInstr;

/* How long SCSIComplete waits for the end of a command, in ticks */
#define COMPLETE_TICKS 120

/* Starts a command. It arbitrates, selects the target and sends the command block. */
static OSErr start(short id, unsigned char *cdb)
{
    OSErr err;
    OMScsiCommands++;
    err = SCSIGet();
    if (err)
        return err;
    err = SCSISelect(id);
    if (err == noErr)
        err = SCSICmd((Ptr)cdb, 6);
    return err;
}

/* Ends a command and gives the target's status, or -1 if the SCSI Manager failed. It is
 * called after every start, whatever happened, so that the bus is always left free. */
static short finish(OSErr err)
{
    short stat = -1, msg = 0;
    OSErr cerr = SCSIComplete(&stat, &msg, COMPLETE_TICKS);
    if (err || cerr)
        return -1;
    return stat & 0x1E;
}

static OSErr transfer(Boolean in, const void *buf, long len)
{
    SCSIInstr tib[2];
    OSErr err = noErr;
    long n;
    const char *p = buf;
    if (OMBlockSize == 0) {
        tib[0].op = scInc;
        tib[0].param1 = (long)buf;
        tib[0].param2 = len;
        tib[1].op = scStop;
        tib[1].param1 = 0;
        tib[1].param2 = 0;
        return in ? SCSIRead((Ptr)tib) : SCSIWrite((Ptr)tib);
    }
    /* Blind, one block at a time */
    while (len > 0 && err == noErr) {
        n = len > OMBlockSize ? OMBlockSize : len;
        tib[0].op = scInc;
        tib[0].param1 = (long)p;
        tib[0].param2 = n;
        tib[1].op = scStop;
        tib[1].param1 = 0;
        tib[1].param2 = 0;
        err = in ? SCSIRBlind((Ptr)tib) : SCSIWBlind((Ptr)tib);
        p += n;
        len -= n;
    }
    return err;
}

/* A transfer that is always polled, for the short ones */
static OSErr transfer_polled(Boolean in, const void *buf, long len)
{
    unsigned short saved = OMBlockSize;
    OSErr err;
    OMBlockSize = 0;
    err = transfer(in, buf, len);
    OMBlockSize = saved;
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

/* INQUIRY. It reads the 5-byte header first, then the bytes the device says follow, so a
 * device with a short answer doesn't leave the transfer waiting. It gives the bytes read, or
 * -1 if no device answered. */
short OMScsiInquiry(short id, unsigned char *data, short max)
{
    unsigned char cdb[6];
    short got = 0;
    OSErr err;
    cdb6(cdb, 0x12, 0);
    cdb[4] = max;
    err = start(id, cdb);
    if (err == noErr) {
        err = transfer_polled(true, data, 5);
        if (err == noErr) {
            short more = data[4];
            got = 5;
            if (more > max - 5)
                more = max - 5;
            if (more > 0) {
                err = transfer_polled(true, data + 5, more);
                if (err == noErr)
                    got += more;
            }
        }
    }
    if (finish(err) != 0 && got == 0)
        return -1;
    return got;
}

/* True when the INQUIRY data is a processor device with the OFLD signature */
Boolean OMScsiIsOffload(const unsigned char *inq, short len)
{
    return len >= 44 && (inq[0] & 0x1F) == 3 && inq[36] == 'O' && inq[37] == 'F' &&
           inq[38] == 'L' && inq[39] == 'D';
}

/* SEND of one or more requests. It gives noErr, omErrTransport when the device refused the SEND,
 * or omErrNoMemory when the device had no room for all of it. Then `*taken` is the number of
 * requests it took. */
OSErr OMScsiSend(short id, const unsigned char *data, long len, unsigned long *taken)
{
    unsigned char cdb[6], sense[18];
    OSErr err;
    short stat;
    *taken = 0;
    cdb6(cdb, 0x0A, len);
    err = start(id, cdb);
    if (err == noErr)
        err = transfer(false, data, len);
    stat = finish(err);
    if (stat == 0)
        return noErr;
    if (stat != 2)
        return omErrTransport;
    /* CHECK CONDITION. The sense says whether the device was out of room. */
    cdb6(cdb, 0x03, 18);
    err = start(id, cdb);
    if (err == noErr)
        err = transfer_polled(true, sense, 18);
    if (finish(err) != 0 || (sense[2] & 0x0F) != 9 || !(sense[0] & 0x80))
        return omErrTransport;
    *taken = OMGet32(sense + 3);
    return omErrNoMemory;
}

/* RECEIVE into data, the count and then the messages. It gives the count, or -1. */
long OMScsiReceive(short id, unsigned char *data, long max)
{
    unsigned char cdb[6];
    long count = -1;
    OSErr err;
    cdb6(cdb, 0x08, max);
    err = start(id, cdb);
    if (err == noErr) {
        err = transfer_polled(true, data, 4);
        if (err == noErr) {
            count = OMGet32(data);
            if (count > max - 4)
                count = -1;
            else if (count > 0 && transfer(true, data + 4, count) != noErr)
                count = -1;
        }
    }
    if (finish(err) != 0)
        return -1;
    return count;
}
