/*
 * MacTCP for the HTTPS demo. Net.h describes it. It finds the resolver in the System Folder
 * and calls it. The calls are asynchronous.
 */
#include <Multiverse.h>
#include <string.h>

#include "Net.h"

#define RCV_BUFFER 8192
#define STAGE 4000

enum { OPENRESOLVER = 1, CLOSERESOLVER = 2, STRTOADDR = 3 };
typedef OSErr (*dnr_proc)(long selector, ...);

#define NUM_ALT_ADDRS 4
typedef struct {
    long rtnCode;
    char cname[255];
    unsigned long addr[NUM_ALT_ADDRS];
} hostInfo;

static short ipp;
static Handle dnr;
static hostInfo info;
static char hostCopy[256];
static volatile Boolean answered;
static OSErr resolveErr;
static Boolean resolving;

static StreamPtr stream;
static Ptr rcvBuf;
static TCPiopb openPB, sendPB, recvPB, closePB;
static wdsEntry wds[2];
static unsigned char txBuf[STAGE];
static unsigned char rxStage[STAGE];
static Boolean opening, sending, receiving;

/* ------------------------------------------------------------------ the resolver */

static Boolean isResolverFile(const HFileInfo *pb)
{
    OSType type = pb->ioFlFndrInfo.fdType, creator = pb->ioFlFndrInfo.fdCreator;
    if (type == 'cdev' && (creator == 'ztcp' || creator == 'mtcp'))
        return true;
    return pb->ioNamePtr[0] == 10 && memcmp(pb->ioNamePtr + 1, "MacTCP DNR", 10) == 0;
}

/* Looks through the startup folder for the file that holds the resolver, and takes its 'dnrp'
 * resource. */
static Handle loadResolver(void)
{
    short boot = *(short *)0x210;
    long dir;
    short i, saveVol;
    long saveDir;
    HParamBlockRec vp;
    Str63 name;
    HFileInfo pb;
    Handle h = NULL;
    memset(&vp, 0, sizeof vp);
    vp.volumeParam.ioVRefNum = boot;
    if (PBHGetVInfoSync(&vp) != noErr)
        return NULL;
    dir = vp.volumeParam.ioVFndrInfo[0];
    {
        WDPBRec wd;
        memset(&wd, 0, sizeof wd);
        PBHGetVolSync(&wd);
        saveVol = wd.ioWDVRefNum;
        saveDir = wd.ioWDDirID;
    }
    for (i = 1;; i++) {
        memset(&pb, 0, sizeof pb);
        pb.ioNamePtr = name;
        pb.ioVRefNum = boot;
        pb.ioDirID = dir;
        pb.ioFDirIndex = i;
        if (PBGetCatInfoSync((CInfoPBPtr)&pb) != noErr)
            break;
        if ((pb.ioFlAttrib & 0x10) == 0 && isResolverFile(&pb)) {
            WDPBRec set;
            short ref;
            short was = CurResFile();
            memset(&set, 0, sizeof set);
            set.ioVRefNum = boot;
            set.ioWDDirID = dir;
            PBHSetVolSync(&set);
            ref = OpenResFile(name);
            if (ref != -1) {
                h = Get1IndResource('dnrp', 1);
                if (h) {
                    DetachResource(h);
                    MoveHHi(h);
                    HLock(h);
                }
                CloseResFile(ref);
            }
            UseResFile(was);
            if (h)
                break;
        }
    }
    {
        WDPBRec restore;
        memset(&restore, 0, sizeof restore);
        restore.ioVRefNum = saveVol;
        restore.ioWDDirID = saveDir;
        PBHSetVolSync(&restore);
    }
    return h;
}

unsigned long openDriverTicks, findTicks, resolverTicks;

OSErr NetOpen(void)
{
    unsigned long t0 = TickCount();
    if (ipp)
        return noErr;
    if (OpenDriver("\p.IPP", &ipp) != noErr) {
        ipp = 0;
        return notOpenErr;
    }
    openDriverTicks = TickCount() - t0;
    t0 = TickCount();
    dnr = loadResolver();
    findTicks = TickCount() - t0;
    t0 = TickCount();
    if (dnr && ((dnr_proc)*dnr)(OPENRESOLVER, (char *)NULL) != noErr) {
        DisposeHandle(dnr);
        dnr = NULL;
    }
    resolverTicks = TickCount() - t0;
    return noErr;
}

static pascal void resolveResult(hostInfo *h, char *user)
{
    (void)h;
    (void)user;
    answered = true; /* Called at interrupt time, so it only notes that the lookup ended. */
}

static Boolean dotted(const char *s, unsigned long *out)
{
    unsigned long parts[4], v;
    int n = 0, digits;
    while (n < 4) {
        v = 0;
        digits = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10 + (unsigned long)(*s++ - '0');
            digits++;
        }
        if (!digits || v > 255)
            return false;
        parts[n++] = v;
        if (n < 4) {
            if (*s != '.')
                return false;
            s++;
        }
    }
    if (*s)
        return false;
    *out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

OSErr NetResolveStart(const char *host)
{
    OSErr err;
    unsigned long a;
    answered = false;
    resolving = true;
    resolveErr = noErr;
    if (dotted(host, &a)) {
        info.addr[0] = a;
        info.rtnCode = noErr;
        answered = true;
        return noErr;
    }
    if (!dnr) {
        resolving = false;
        return noNameServer;
    }
    memset(&info, 0, sizeof info);
    strncpy(hostCopy, host, 255);
    hostCopy[255] = 0;
    err = ((dnr_proc)*dnr)(STRTOADDR, hostCopy, &info, (ProcPtr)resolveResult, (char *)0);
    if (err == noErr) {
        answered = true; /* It was in the cache. */
    } else if (err != cacheFault) {
        resolving = false;
        return err;
    }
    return noErr;
}

int NetResolvePoll(unsigned long *addr, OSErr *err)
{
    if (!resolving)
        return 1;
    if (!answered)
        return 0;
    resolving = false;
    *err = (OSErr)info.rtnCode;
    if (*err == noErr)
        *addr = info.addr[0];
    return 1;
}

/* ------------------------------------------------------------------ connections */

static void setup(TCPiopb *pb, short code)
{
    memset(pb, 0, sizeof *pb);
    pb->ioCRefNum = ipp;
    pb->csCode = code;
    pb->tcpStream = stream;
}

OSErr NetConnectStart(unsigned long addr, unsigned short port)
{
    TCPiopb pb;
    OSErr err;
    if (!rcvBuf)
        rcvBuf = NewPtr(RCV_BUFFER);
    if (!rcvBuf)
        return memFullErr;
    memset(&pb, 0, sizeof pb);
    pb.ioCRefNum = ipp;
    pb.csCode = TCPCreate;
    pb.csParam.create.rcvBuff = rcvBuf;
    pb.csParam.create.rcvBuffLen = RCV_BUFFER;
    err = PBControlSync((ParmBlkPtr)&pb);
    if (err != noErr)
        return err;
    stream = pb.tcpStream;
    setup(&openPB, TCPActiveOpen);
    openPB.csParam.open.ulpTimeoutValue = 30;
    openPB.csParam.open.ulpTimeoutAction = 1;
    openPB.csParam.open.validityFlags = 0xC0;
    openPB.csParam.open.commandTimeoutValue = 30;
    openPB.csParam.open.remoteHost = addr;
    openPB.csParam.open.remotePort = port;
    opening = true;
    openPB.ioResult = 1;
    PBControlAsync((ParmBlkPtr)&openPB);
    return noErr;
}

int NetConnectPoll(OSErr *err)
{
    if (!opening)
        return 1;
    if (openPB.ioResult > 0)
        return 0;
    opening = false;
    *err = openPB.ioResult;
    return 1;
}

OSErr NetSendStart(const unsigned char *p, long n)
{
    if (n > STAGE)
        return paramErr;
    memcpy(txBuf, p, (size_t)n);
    wds[0].length = (unsigned short)n;
    wds[0].ptr = (Ptr)txBuf;
    wds[1].length = 0;
    setup(&sendPB, TCPSend);
    sendPB.csParam.send.ulpTimeoutValue = 30;
    sendPB.csParam.send.ulpTimeoutAction = 1;
    sendPB.csParam.send.validityFlags = 0xC0;
    sendPB.csParam.send.pushFlag = true;
    sendPB.csParam.send.wdsPtr = (Ptr)wds;
    sending = true;
    sendPB.ioResult = 1;
    PBControlAsync((ParmBlkPtr)&sendPB);
    return noErr;
}

Boolean NetSendBusy(void)
{
    return sending;
}

int NetSendPoll(OSErr *err)
{
    if (!sending)
        return 1;
    if (sendPB.ioResult > 0)
        return 0;
    sending = false;
    *err = sendPB.ioResult;
    return 1;
}

OSErr NetRecvStart(void)
{
    setup(&recvPB, TCPRcv);
    recvPB.csParam.receive.commandTimeoutValue = 0;
    recvPB.csParam.receive.rcvBuff = (Ptr)rxStage;
    recvPB.csParam.receive.rcvBuffLen = STAGE;
    receiving = true;
    recvPB.ioResult = 1;
    PBControlAsync((ParmBlkPtr)&recvPB);
    return noErr;
}

Boolean NetRecvBusy(void)
{
    return receiving;
}

int NetRecvPoll(const unsigned char **p, long *n, OSErr *err)
{
    if (!receiving)
        return 1;
    if (recvPB.ioResult > 0)
        return 0;
    receiving = false;
    *err = recvPB.ioResult;
    *n = 0;
    if (*err == noErr) {
        *p = rxStage;
        *n = recvPB.csParam.receive.rcvBuffLen;
    } else if (*err == connectionClosing || *err == connectionTerminated) {
        *err = noErr;
    }
    return 1;
}

void NetClose(Boolean abort)
{
    TCPiopb pb;
    unsigned long start;
    if (!stream)
        return;
    if (!abort) {
        setup(&closePB, TCPClose);
        closePB.csParam.close.validityFlags = 0xC0;
        closePB.csParam.close.ulpTimeoutValue = 5;
        closePB.csParam.close.ulpTimeoutAction = 1;
        closePB.ioResult = 1;
        PBControlAsync((ParmBlkPtr)&closePB);
        start = TickCount();
        while (closePB.ioResult > 0 && TickCount() - start < 120)
            SystemTask();
    }
    setup(&pb, TCPAbort);
    PBControlSync((ParmBlkPtr)&pb);
    start = TickCount();
    while ((opening && openPB.ioResult > 0) || (sending && sendPB.ioResult > 0) ||
           (receiving && recvPB.ioResult > 0) || (!abort && closePB.ioResult > 0)) {
        SystemTask();
        if (TickCount() - start > 600)
            break;
    }
    opening = sending = receiving = false;
    setup(&pb, TCPRelease);
    PBControlSync((ParmBlkPtr)&pb);
    stream = NULL;
}

void NetShutdown(void)
{
    NetClose(true);
    if (rcvBuf) {
        DisposePtr(rcvBuf);
        rcvBuf = NULL;
    }
    if (dnr) {
        ((dnr_proc)*dnr)(CLOSERESOLVER);
        DisposeHandle(dnr);
        dnr = NULL;
    }
}
