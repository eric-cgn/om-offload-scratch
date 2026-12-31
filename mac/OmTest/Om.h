/*
 * The calls that OmTest makes to an Offload device. They follow docs/interface.md.
 * docs/protocol.md describes the requests.
 */
#ifndef OM_H
#define OM_H

#include <MacTypes.h>
#include "OmTypes.h"

enum {
    omCallDeviceInfo = 1,
    omCallListBuiltins = 2,
    omCallOpenContext = 3,
    omCallCloseContext = 4,
    omCallFindFunction = 5,
    omCallLaunch = 6,
    omCallLoadModule = 7,
    omCallCreateStream = 8,
    omCallDestroyStream = 9,
    omCallFindBuiltin = 11,
    omCallStatistics = 12,
    omCallRecordEvent = 13,
    omCallReadEvent = 14,
    omCallFreeEvent = 15,
    omCallWaitEvent = 19,
    omCallStreamQuery = 20,
    omCallCopyIn = 21,
    omCallCopyOut = 22
};
enum { omKindReply = 1, omKindReadData = 2 };

/* Statuses. These numbers stand in until the Offload Manager gives its errors their numbers. */
enum {
    omErrBadCall = -1,
    omErrBadContext = -2,
    omErrBadStream = -3,
    omErrBadFunction = -4,
    omErrNotFound = -5,
    omErrParamTooLarge = -6,
    omErrBadParam = -7,
    omErrNoMemory = -8,
    omErrResultTooLarge = -9,
    omErrMissingImport = -12,
    omErrBadModule = -13,
    omErrWrongArch = -14,
    omErrKernelFault = -15,
    omErrBadMem = -17,
    omErrBadEvent = -18,
    /* The Mac side's own errors */
    omErrNoReply = -20,
    omErrTransport = -21,
    omErrTooBig = -22
};

/* The most argument bytes one launch carries, the same on every device */
#define OM_MAX_ARGS 4096
#define OM_MAX_ARCHES 8
#define OM_MAX_IDS 12
#define OM_MAX_READS 64

/* A copy out whose bytes haven't all come. They arrive in order, in as many messages as it takes. */
typedef struct {
    unsigned long request;
    unsigned char *dst;
    long len;
    long arrived;
    Boolean done;
} OMRead;

typedef struct {
    short scsiID;
    unsigned long nextRequest;
    /* What the device reports: INQUIRY's blind size, and device info's two sizes */
    unsigned short blindSize;
    unsigned long maxSend;
    unsigned long maxReceive;
    /* The requests packed for the next SEND */
    unsigned char *sendBuf;
    long sendLen;
    long sendCount;
    unsigned char *recvBuf;
    /* The reply a waiting call wants, and the one that came */
    unsigned long wantReply;
    Boolean gotReply;
    long replyLen;
    unsigned char *replyBuf;
    OMRead reads[OM_MAX_READS];
    short readCount;
} OMDevice;

typedef struct {
    char name[29];
    unsigned long version;
    unsigned long id;
} OMBuiltinID;

typedef struct {
    OMDevice *device;
    unsigned long id;
    /* The call kernel's function, 0 until the context loads it */
    unsigned long callFunction;
    /* The next handle and event numbers the Mac names */
    unsigned long nextMem;
    unsigned long nextEvent;
    short idCount;
    OMBuiltinID ids[OM_MAX_IDS];
} OMContext;


typedef struct {
    unsigned long runtimeVersion;
    unsigned short archCount;
    unsigned char arches[OM_MAX_ARCHES][4];
    unsigned long memoryTotal;
    unsigned long memoryFree;
    unsigned long maxSend;
    unsigned long maxReceive;
    Str255 name;
} OMDeviceInfo;

/* A message from the device. Its payload stays good until the next call into the library. */
typedef struct {
    unsigned short kind;
    short status;
    unsigned long request;
    unsigned long length;
    const unsigned char *payload;
} OMMessage;

/* OmScsi.c, the transport */
extern unsigned long OMScsiCommands; /* every command issued, for counting */
extern unsigned short OMBlockSize;   /* 0 for polled transfers, else the blind block */
short OMScsiInquiry(short id, unsigned char *data, short max);
Boolean OMScsiIsOffload(const unsigned char *inquiry, short len);
/* Gives noErr, omErrTransport, or omErrNoMemory with `*taken` set when the device took only
 * the first `*taken` requests. */
OSErr OMScsiSend(short id, const unsigned char *data, long len, unsigned long *taken);
long OMScsiReceive(short id, unsigned char *data, long max);

/* OmLib.c, the driver */
void OMBigEndian32(unsigned char *p, unsigned long v);
unsigned long OMGet32(const unsigned char *p);
OSErr OMOpenDevice(OMDevice *dev, short scsiID, unsigned short blindSize);
void OMCloseDevice(OMDevice *dev);
OSErr OMGetDeviceInfo(OMDevice *dev, OMDeviceInfo *info);
OSErr OMGetBuiltin(OMDevice *dev, unsigned long index, unsigned long *count, StringPtr name,
                   unsigned long *version, StringPtr schema);
OSErr OMOpenContext(OMDevice *dev, OMContext *ctx);
OSErr OMCloseContext(OMContext *ctx);
OSErr OMLoadModule(OMContext *ctx, const void *image, long len, unsigned long *module);
OSErr OMGetFunction(OMContext *ctx, unsigned long module, ConstStringPtr name,
                    unsigned long *function);
OSErr OMCreateStream(OMContext *ctx, unsigned long *stream);
OSErr OMDestroyStream(OMContext *ctx, unsigned long stream);
/* Steps. None waits for the device, and each returns at once with its request number. */
OSErr OMMemAlloc(OMContext *ctx, unsigned long stream, long size, OMMem *mem);
OSErr OMMemFree(OMContext *ctx, unsigned long stream, OMMem mem);
OSErr OMCopyToDevice(OMContext *ctx, unsigned long stream, OMMem dst, long offset,
                     const void *src, long length);
OSErr OMCopyFromDevice(OMContext *ctx, unsigned long stream, void *dst, OMMem src, long offset,
                       long length);
OSErr OMLaunch(OMContext *ctx, unsigned long stream, unsigned long function, const void *args,
               long argLength, OMMem *created);
/* Launches a built-in through the call kernel. The arguments are the built-in's struct from
 * OMBuiltins.h. */
OSErr OMLaunchBuiltin(OMContext *ctx, unsigned long stream, const char *name, const void *args,
                      long argLength, OMMem *created);
OSErr OMEventRecord(OMContext *ctx, unsigned long stream, unsigned long *event);
/* Frees the event for the program. Steps already queued still see it happen. */
OSErr OMEventFree(OMContext *ctx, unsigned long event);
OSErr OMStreamWaitEvent(OMContext *ctx, unsigned long stream, unsigned long event);
OSErr OMEventQuery(OMContext *ctx, unsigned long event, Boolean *happened, unsigned long *timeHigh,
                   unsigned long *timeLow);
/* Waits until the stream is idle, and gives the first error and the request number of the step
 * that had it. The error is cleared. */
OSErr OMStreamWait(OMContext *ctx, unsigned long stream, long ticks, OSErr *stepError,
                   unsigned long *step);
OSErr OMFlush(OMDevice *dev);
OSErr OMGetMemoryUse(OMContext *ctx, unsigned long *plain, unsigned long *opaque);
/* The request number of the step queued last */
extern unsigned long OMLastRequest;
/* The most bytes of a module image that one piece of a load carries */
extern long OMLoadPiece;

#endif
