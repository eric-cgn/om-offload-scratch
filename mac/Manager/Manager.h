/*
 * The Offload Manager's private interface. The manager lives in the system heap from startup.
 * It is one flat code resource, 'INIT' -4064 in the Offload Manager file, which detaches
 * itself after it runs. docs/protocol.md describes the protocol.
 */
#ifndef MANAGER_H
#define MANAGER_H

#include <MacTypes.h>
#include <Memory.h>
#include "OmDispatch.h"

/* Calls and message kinds of the wire format */
enum {
    wireDeviceInfo = 1,
    wireListBuiltins = 2,
    wireOpenContext = 3,
    wireCloseContext = 4,
    wireFindFunction = 5,
    wireLaunch = 6,
    wireLoadModule = 7,
    wireCreateStream = 8,
    wireDestroyStream = 9,
    wireFindBuiltin = 11,
    wireStatistics = 12,
    wireRecordEvent = 13,
    wireReadEvent = 14,
    wireFreeEvent = 15,
    wireWaitEvent = 19,
    wireQueryStream = 20,
    wireCopyIn = 21,
    wireCopyOut = 22
};
enum { wireReply = 1, wireReadData = 2 };

#define HEADER_LEN 20
#define MESSAGE_HEADER_LEN 12
/* The most argument bytes a program gives a launch, on every device. The manager puts the
 * built-in's id in front of a built-in's arguments, so a launch carries at most 4100 bytes. */
#define MAX_ARGS 4096
#define CALL_HEAD_LEN 4
/* A launch request's payload before the arguments: the function and the handle it creates */
#define LAUNCH_HEAD 8
/* A copy in request's payload before its bytes: the handle and the offset */
#define COPY_HEAD 8
/* The least a device takes in a SEND and gives in a RECEIVE */
#define MIN_SEND (HEADER_LEN + LAUNCH_HEAD + CALL_HEAD_LEN + MAX_ARGS)
#define MIN_RECEIVE (4 + MESSAGE_HEADER_LEN + MAX_ARGS)
/* The reply payloads the manager keeps */
#define REPLY_LEN 4096
/* The schemas of every device's built-ins */
#define SCHEMA_POOL 4096

/* The queue of requests that wait to go out in one SEND */
#define MAX_REQUESTS 128
#define MAX_DIRECT 16
/* Copies out that wait for their data. A program can have this many in flight at once. */
#define MAX_READS 64

/* Ticks a request waits for its reply */
#define REPLY_TICKS 300
/* Ticks a call holds for room on the device before it gives up */
#define HOLD_TICKS 900

/* An internal result of a SEND: the device took only some of the requests */
#define errNoRoom 1

/* Data that goes out in a SEND, from the queue's buffer or straight from a program */
typedef struct {
    const void *p;
    long n;
} Seg;

/* Data that stays in the program's memory until the SEND that carries it */
typedef struct {
    long pos; /* The buffer byte it follows */
    const void *p;
    long n;
} Direct;

typedef struct {
    OMDeviceStatus s;
    unsigned long nextRequest;
    short contexts;
    unsigned long maxSend, maxReceive, blind;
    unsigned long builtinVersion[OM_MAX_BUILTINS];
    short builtinSchema[OM_MAX_BUILTINS]; /* Offsets of Pascal strings in g.schemas */
    unsigned long closedHigh, closedLow; /* Compute cycles of contexts that have closed */
    /* The queue. The requests wait in out, and the data that goes straight from a program
     * waits in direct. They go out in one SEND, which is the buffer with each piece of direct
     * data after the byte it follows. */
    unsigned char *out;
    long outSize, outUsed;
    short requests;
    long requestEnd[MAX_REQUESTS]; /* Where each queued request ends, counting direct data */
    short directCount;
    long directBytes;
    Direct direct[MAX_DIRECT];
    unsigned char *in;
    long inSize;
} Device;

typedef struct {
    Boolean inUse;
    long key[2];
    Str31 name;
} Program;

/* The calls the manager makes for itself with the call kernel */
enum { biAlloc, biFree, biCount };

typedef struct Context {
    Boolean inUse;
    short program;
    short device; /* Index into the device table */
    short index;  /* Index into the context table */
    Device *dev;
    unsigned long id;
    unsigned short generation;
    short refs;
    short modules;
    long moduleBytes;
    unsigned long plainBytes;
    unsigned long opaqueBytes;
    unsigned long callModule;
    unsigned long callFunction;
    unsigned long builtinId[biCount]; /* The ids of mem.alloc and mem.free */
    Boolean ready;                    /* The call kernel is loaded and the ids are found */
    unsigned long nextMem;
    unsigned long nextEvent;
    short streamCount;
    OMStreamStatus streams[OM_MAX_STREAMS];
    /* The request of the copy out that is the last step of the stream, or 0 */
    unsigned long lastCopyOut[OM_MAX_STREAMS];
} Context;

/* A copy out whose bytes haven't all arrived. The note says where the bytes go and how many
 * have come. The device sends them in order, in as many messages as it takes. */
typedef struct {
    Boolean inUse;
    short device;
    short context;
    unsigned long stream;
    unsigned long request;
    unsigned char *dst;  /* Where the next byte goes */
    long length;
    long arrived;
    long row, gap;       /* The bytes in a row, and the bytes to skip after it */
    long column;         /* The bytes of the current row that have arrived */
} Read;

typedef struct {
    unsigned long arch;
    Ptr image;
    long length;
} CallKernel;

#define MAX_CALL_KERNELS 4

/* An event recorded right after a copy out. It has happened once the copy's last byte is here,
 * so the manager doesn't have to ask the device. */
typedef struct {
    short device;
    short context;
    unsigned long event;
    unsigned long request; /* The copy out's */
    Boolean done;
} CopyEvent;

#define MAX_COPY_EVENTS 16

typedef struct {
    Device devices[OM_MAX_DEVICES];
    short deviceCount;
    short scsiCount;
    Program programs[OM_MAX_PROGRAMS];
    Context contexts[OM_MAX_CONTEXTS];
    Read reads[MAX_READS];
    CopyEvent copyEvents[MAX_COPY_EVENTS]; /* The newest replaces the oldest. */
    short nextCopyEvent;
    /* The reply to the request the manager waits for */
    unsigned long waitingFor;
    short waitingDevice;
    Boolean gotReply;
    short replyStatus;
    long replyLength;
    unsigned char reply[REPLY_LEN];
    unsigned char schemas[SCHEMA_POOL];
    short schemasUsed;
    unsigned short scanGeneration; /* Changes when the schemas are read again */
    short faultCount;
    OMFault faults[OM_MAX_FAULTS];
    OMSettings settings;
    CallKernel callKernels[MAX_CALL_KERNELS];
    short callKernelCount;
    long systemHeapBytes;
    unsigned long launchGeneration;
    short answerMode; /* How programs are told apart, or -1 before the first call */
    /* The last stream a program used, so that the next step on it needs no search */
    OMStreamRef lastStream;
    struct Context *lastContext;
    OMStreamStatus *lastStatus;
    unsigned short lastGeneration;
    long lastKey[2];
    Boolean busy;
    ProcPtr oldExitToShell;
    ProcPtr oldLaunch;
} Globals;

extern Globals g;
extern OMDispatchTable omTable;

/* Byte order and short copies, inline because each call costs a 68000 about 25 microseconds.
 * The 68000 is big-endian, and it takes a long at any even address. The wire's numbers are
 * big-endian, so one move does it when the address is even. */
typedef unsigned long __attribute__((may_alias)) AliasLong;
typedef unsigned short __attribute__((may_alias)) AliasShort;
#define INLINE static inline __attribute__((always_inline))

INLINE void Put32(unsigned char *p, unsigned long v)
{
    if (!((unsigned long)p & 1)) {
        *(AliasLong *)p = v;
    } else {
        const unsigned char *b = (const unsigned char *)&v;
        p[0] = b[0];
        p[1] = b[1];
        p[2] = b[2];
        p[3] = b[3];
    }
}

INLINE void Put16(unsigned char *p, unsigned short v)
{
    if (!((unsigned long)p & 1)) {
        *(AliasShort *)p = v;
    } else {
        p[0] = v >> 8;
        p[1] = v;
    }
}

INLINE unsigned long Get32(const unsigned char *p)
{
    if (!((unsigned long)p & 1)) {
        return *(const AliasLong *)p;
    } else {
        unsigned long v;
        unsigned char *b = (unsigned char *)&v;
        b[0] = p[0];
        b[1] = p[1];
        b[2] = p[2];
        b[3] = p[3];
        return v;
    }
}

/* Short copies go by longs when both addresses are even. Longer ones use the BlockMove trap. */
INLINE void Copy(void *to, const void *from, long len)
{
    unsigned char *t = to;
    const unsigned char *f = from;
    if (len > 32) {
        BlockMove(from, to, len);
        return;
    }
    if (!(((unsigned long)t | (unsigned long)f) & 1)) {
        while (len >= 4) {
            *(AliasLong *)t = *(const AliasLong *)f;
            t += 4;
            f += 4;
            len -= 4;
        }
    }
    while (len-- > 0)
        *t++ = *f++;
}

/* Scsi.c */
short ScsiInquiry(short id, unsigned char *data, short max);
Boolean ScsiIsOffload(const unsigned char *inquiry, short len);
/* Sends the segments in one SEND. It gives errNoRoom when the device took only some of the
 * requests, and then accepted is the number it took. */
OSErr ScsiSend(Device *dev, const Seg *segs, short count, long total, long *accepted);
/* The transport's side of a copy in. The Mac gives the transport the whole copy, and the
 * transport sends it as the device takes it. The SCSI transport cuts the copy into requests
 * that each fit a SEND. A transport that carries a stream of bytes could send one request of
 * any length. The program may reuse its buffer when this returns. */
OSErr TransportCopyIn(Device *dev, unsigned long context, unsigned long stream,
                      unsigned long handle, unsigned long offset, const void *src, long length);
/* Where a big read message goes. A RECEIVE reads the count first. When the count is large it
 * reads each message's header and then, for the data of a copy out the program is waiting for,
 * the bytes straight into the program's buffer instead of through the receive buffer. */
typedef struct {
    /* Gives the copy out that the data after the message header belongs to, or NULL */
    const Read *(*direct)(short device, const unsigned char *header);
    /* Tells that the data went to the buffer, and how many bytes */
    void (*directDone)(short device, const unsigned char *header, long bytes);
    /* Routes a whole message, its header followed by its payload */
    void (*message)(short device, const unsigned char *message);
} Router;
long ScsiReceive(Device *dev, unsigned char *data, long max, const Router *router,
                 Boolean *routed);

/* Waiting without asking. A call that waits for the device asks whether it is done, and when
 * the answer is not yet it pauses before it asks again. The pause grows with the time spent
 * waiting, to a small limit. A pause never reaches
 * past the caller's deadline. Progress, such as the data of a copy out arriving, starts the
 * pause over. The pause is a loop on TickCount and nothing else, because the program that called is
 * blocked, and another program must not run inside a call that the manager is serving. It
 * keeps the SCSI bus free for the other devices on it. */
typedef struct {
    unsigned long start; /* TickCount when the wait began or when progress last came */
} Backoff;
void BackoffStart(Backoff *b);
void BackoffProgress(Backoff *b);
void BackoffWait(Backoff *b, unsigned long deadline);

/* Wire.c */
short DeviceIndex(const Device *dev);
OSErr QueueRequest(Device *dev, unsigned short call, unsigned short flags, unsigned long context,
                   unsigned long stream, const unsigned char *head, long headLen,
                   const void *body, long bodyLen, const void *direct, long directLen,
                   unsigned long *request);
OSErr WireFlush(Device *dev);
unsigned char *QueueStart(Device *dev, unsigned short call, unsigned short flags,
                          unsigned long context, unsigned long stream, long inBuffer,
                          const void *direct, long directLen, unsigned long *request,
                          OSErr *err);
OSErr WireRequest(Device *dev, unsigned short call, unsigned long context, unsigned long stream,
                  const unsigned char *head, long headLen, const void *body, long bodyLen);
OSErr WirePump(short device);
extern const Router wireRouter;
OSErr AddRead(short device, short context, unsigned long stream, unsigned long request,
              void *dst, long length, long row, long gap);
/* The bytes of copies out that have arrived, so that a wait can tell whether data moved */
extern unsigned long ReadBytesArrived;
Boolean ReadsFull(void);
short ReadsPending(short device, unsigned long stream);
void DropReads(short device, unsigned long stream);
void DropContextRequests(Device *dev, unsigned long contextId, short context);
void AddFault(short device, short context, unsigned long stream, short status);

/* How the manager tells programs apart */
enum { modeSingle, modeMultiFinder, modeProcessManager };

/* Manager.c */
OSErr ProbeDevice(Device *dev);
void ScanScsi(Boolean rescan);
void BuildNetDevices(void);
void ProgramGone(void);
void LaunchHappening(void);
Context *ContextFor(OMContextRef ctx, OSErr *err);
Context *ContextAtIndex(short i, OSErr *err);
Context *StreamFor(OMStreamRef stream, OMStreamStatus **s, OSErr *err);
/* The usual case without a call: the same program as last time, on a Mac without MultiFinder */
INLINE Context *FastStreamFor(OMStreamRef stream, OMStreamStatus **s, OSErr *err)
{
    if (stream == g.lastStream && g.answerMode == modeSingle && g.lastContext->inUse &&
        g.lastContext->generation == g.lastGeneration &&
        g.lastKey[1] == (long)g.launchGeneration) {
        *s = g.lastStatus;
        *err = noErr;
        return g.lastContext;
    }
    return StreamFor(stream, s, err);
}
OMStreamRef StreamHandle(Context *c, unsigned long number);
unsigned long StreamNumber(OMStreamRef stream);
OMStreamStatus *FindStream(Context *c, unsigned long id);
short ContextIndex(Context *c);
OSErr ContextRequest(Context *c, unsigned short call, unsigned long stream,
                     const unsigned char *head, long headLen, const void *body, long bodyLen);
OSErr LoadModule(Context *c, const void *image, long length, OMModuleRef *module,
                 StringPtr missing);
OSErr FindFunction(Context *c, OMModuleRef module, ConstStringPtr name,
                   OMFunctionRef *function);

/* Steps.c */
OSErr SetUpContext(Context *c);
pascal OSErr MGetBuiltin(OMContextRef ctx, ConstStringPtr name, unsigned long version,
                         OMFunctionRef *function);
pascal OSErr MMemAlloc(OMStreamRef stream, long size, OMMem *mem);
pascal OSErr MMemFree(OMStreamRef stream, OMMem mem);
pascal OSErr MCopyToDevice(OMStreamRef stream, OMMem dst, long offset, const void *src,
                           long length);
pascal OSErr MCopyFromDevice(OMStreamRef stream, void *dst, OMMem src, long offset,
                             long length);
pascal OSErr MCopyFromDevice2D(OMStreamRef stream, void *dst, long dstRowBytes, OMMem src,
                               long offset, long srcRowBytes, long width, long height);
pascal OSErr MLaunch(OMStreamRef stream, OMFunctionRef function, const void *args,
                     long argLength, OMMem *created);
pascal OSErr MEventRecord(OMStreamRef stream, OMEvent *event);
pascal OSErr MStreamWaitEvent(OMStreamRef stream, OMEvent event);
pascal OSErr MEventQuery(OMEvent event, Boolean *happened);
pascal OSErr MEventWait(OMEvent event, long timeout);
pascal OSErr MEventFree(OMEvent event);
pascal OSErr MStreamWait(OMStreamRef stream, long timeout);

/* The dispatch entries refuse to run inside another, since the manager has one reply buffer
 * and one set of queues. */
#define ENTER()                \
    if (g.busy)                \
        return omErrBusy;      \
    g.busy = true
#define LEAVE(e)               \
    do {                       \
        g.busy = false;        \
        return (e);            \
    } while (0)

/* ShowIcon.c */
void ShowIcon(Handle icn);

#endif
