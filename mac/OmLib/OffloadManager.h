/*
 * OffloadManager.h is the interface a program uses to run work on an Offload device. Link
 * libOmLib.a with it. The library finds the Offload Manager through Gestalt and calls it.
 * This file follows docs/interface.md.
 *
 * A program opens a context on a device. The context owns the program's device memory,
 * streams, events, modules and functions. A stream is an ordered queue of steps. A step is an
 * allocation, a copy or a launch. A launch runs one kernel or one built-in once. A kernel never
 * talks to the Mac while it runs.
 *
 * The calls that queue steps return at once and hand back handles the manager numbered
 * itself. The manager packs the queued steps into as few SCSI commands as it can and sends
 * them when its buffer fills, or when the program waits or queries. A step that fails stops
 * the steps behind it on its stream. The next wait or query on the stream returns the error.
 */
#ifndef OFFLOAD_MANAGER_H
#define OFFLOAD_MANAGER_H

#include <MacTypes.h>
#include "OmTypes.h"

/* The Gestalt selector. Its response is the address of the manager's dispatch table. */
#define gestaltOffloadManager 'omgr'

/* Errors. These numbers stand in until the Offload Manager gives its errors their numbers. */
enum {
    omErrBadCall = -1,         /* The device doesn't know the request's call. */
    omErrBadContext = -2,      /* The context isn't open. */
    omErrBadStream = -3,       /* The context has no such stream. */
    omErrBadFunction = -4,     /* The function isn't in the context. */
    omErrNotFound = -5,        /* No module, function or built-in has that name or version. */
    omErrTooBig = -6,          /* A launch carries more than 4096 bytes of arguments. */
    omErrBadParam = -7,        /* A payload or an argument block doesn't follow its layout. */
    omErrNoMemory = -8,        /* The device has no room for what was asked. */
    omErrResultTooLarge = -9,  /* A built-in's result didn't fit. */
    omErrMissingImport = -12,  /* The module calls a built-in the device doesn't have. */
    omErrBadModule = -13,      /* The module image is damaged. */
    omErrWrongArch = -14,      /* The module has no build for an architecture the device runs. */
    omErrKernelFault = -15,    /* The kernel faulted, and the device ended its launch. */
    omErrBadMem = -17,         /* The memory handle isn't one the call may use. */
    omErrBadEvent = -18,       /* The event isn't one the call may use. */
    /* The Mac side's own errors */
    omErrNoReply = -20,        /* The device didn't answer in time. */
    omErrTransport = -21,      /* The SCSI transfer failed. */
    omErrTooLarge = -22,       /* The data is larger than the manager handles. */
    omErrNoManager = -23,      /* The Offload Manager isn't installed. */
    omErrBadDevice = -24,      /* No device has that number. */
    omErrDeviceOff = -25,      /* The device is turned off in the control panel. */
    omErrNotReachable = -26,   /* The device isn't answering. */
    omErrBusy = -27,           /* The manager is already working on another call. */
    omErrTooMany = -28,        /* The manager has no room for another program or stream. */
    omErrNoCallKernel = -30    /* The manager has no call kernel for the device's kernels. */
};

/* Device kinds */
enum { omKindSCSI = 1, omKindLocalTalk = 2, omKindEthernet = 3 };

/* Device flags */
enum {
    omDeviceOn = 0x0001,        /* The control panel allows programs to use it. */
    omDevicePresent = 0x0002,   /* The manager found it and it answers. */
    omDevicePreferred = 0x0004, /* Programs get it from OMGetPreferredDevice. */
    omDeviceInsecure = 0x0008,  /* Other machines can see the data sent to it. */
    omDeviceAdded = 0x0010      /* Someone added it by hand in the control panel. */
};

#define OM_MAX_ARCHS 4
#define OM_MAX_BUILTINS 48

typedef unsigned long OMContextRef;
typedef unsigned long OMStreamRef;
typedef unsigned long OMModuleRef;
typedef unsigned long OMFunctionRef;
typedef unsigned long OMEvent; /* A handle to an event */

typedef struct {
    short kind;
    short flags;
    short scsiID;        /* For a SCSI device */
    Str32 address;       /* For a network device, its NBP name or its Ethernet address */
    Str32 zone;          /* For a LocalTalk device, its zone, or empty */
    unsigned long runtimeVersion;
    short archCount;
    unsigned long arch[OM_MAX_ARCHS]; /* In the device's order of preference */
    unsigned long memoryTotal;
    unsigned long memoryFree;
    Str31 name;
    short builtinCount;
    unsigned long clockHz; /* The device's clock rate, or 0 when it has no timing model */
} OMDeviceInfo;

/* Finding a device. Devices are numbered from 1. */
OSErr OMGetManagerVersion(long *version);
OSErr OMCountDevices(short *count);
OSErr OMGetDeviceInfo(short device, OMDeviceInfo *info);
OSErr OMGetPreferredDevice(short *device);
/* The device's built-ins, numbered from 1, for a list such as the control panel's. A program
 * runs a built-in with OMGetBuiltin. */
OSErr OMListBuiltin(short device, short index, StringPtr name, unsigned long *version,
                    StringPtr schema);

/* Setting up. Each of these waits for the device once. */
OSErr OMOpenContext(short device, OMContextRef *ctx);
OSErr OMCloseContext(OMContextRef ctx);
OSErr OMCreateStream(OMContextRef ctx, OMStreamRef *stream);
OSErr OMDestroyStream(OMStreamRef stream);
OSErr OMLoadModule(OMContextRef ctx, const void *image, long length, OMModuleRef *module,
                   StringPtr missing); /* An image of any size */
OSErr OMGetFunction(OMContextRef ctx, OMModuleRef module, ConstStringPtr name,
                    OMFunctionRef *function);
OSErr OMGetBuiltin(OMContextRef ctx, ConstStringPtr name, unsigned long version,
                   OMFunctionRef *function);

/* Steps. None of these waits for the device to do the work. */
OSErr OMMemAlloc(OMStreamRef stream, long size, OMMem *mem);
OSErr OMMemFree(OMStreamRef stream, OMMem mem);
/* A copy takes any length, and the device's firmware does it in the stream's order. When
 * OMCopyToDevice returns, the program may reuse its buffer. After OMCopyFromDevice, the buffer
 * must stay in place until a wait or a query says the copy is done. The manager keeps a note for
 * each copy from the device that hasn't finished. When 64 are waiting, OMCopyFromDevice holds
 * until one finishes. */
OSErr OMCopyToDevice(OMStreamRef stream, OMMem dst, long offset, const void *src, long length);
OSErr OMCopyFromDevice(OMStreamRef stream, void *dst, OMMem src, long offset, long length);
/* Copies a rectangle: height rows of width bytes. The rows start dstRowBytes apart in the Mac's
 * memory and srcRowBytes apart in the device's. The bytes between them are left alone, so a
 * picture can go straight to the screen. */
OSErr OMCopyFromDevice2D(OMStreamRef stream, void *dst, long dstRowBytes, OMMem src, long offset,
                         long srcRowBytes, long width, long height);
/* Runs a kernel or a built-in once. The arguments are at most 4096 bytes. A program passes a
 * struct, which holds ordinary values of the Mac. Every number on the wire is big-endian, which
 * is the Mac's own byte order, so nothing converts them. A kernel swaps the numbers it reads.
 * OMBuiltins.h has a struct for each built-in. created gets the handle of the device memory
 * that the launch makes, or it is NULL. */
OSErr OMLaunch(OMStreamRef stream, OMFunctionRef function, const void *args, long argLength,
               OMMem *created);
OSErr OMEventRecord(OMStreamRef stream, OMEvent *event);
OSErr OMStreamWaitEvent(OMStreamRef stream, OMEvent event);
/* Frees the event. The handle is no good to the program afterward. Steps already queued that
 * wait for the event still see it happen. */
OSErr OMEventFree(OMEvent event);
/* Asks whether the event has happened. An error that an earlier step of its stream had comes
 * back as the result. */
OSErr OMEventQuery(OMEvent event, Boolean *happened);

/* Waiting. The timeout is in ticks. These return the first error that a step had on the
 * stream, or omErrNoReply when the time runs out. */
OSErr OMEventWait(OMEvent event, long timeout);
OSErr OMStreamWait(OMStreamRef stream, long timeout);

/* What the device says about one of the program's contexts */
typedef struct {
    unsigned long plainBytes;  /* Device memory the program allocated */
    unsigned long opaqueBytes; /* State that built-ins keep for it */
    short modules;
    unsigned long moduleBytes;
    short streams;
    unsigned long cyclesHigh; /* Device cycles its streams used, as a 64-bit count */
    unsigned long cyclesLow;
} OMContextStatistics;

OSErr OMGetStatistics(OMContextRef ctx, OMContextStatistics *stats);

/*
 * What the manager knows, for the control panel and Offload Monitor. OMGetStatus copies it.
 */
#define OM_MAX_DEVICES 8
#define OM_MAX_NET 4
#define OM_MAX_PROGRAMS 8
#define OM_MAX_CONTEXTS 8
#define OM_MAX_STREAMS 4
#define OM_MAX_FAULTS 6

typedef struct {
    OMDeviceInfo info;
    unsigned long bytesSent;
    unsigned long bytesReceived;
    unsigned long commands;  /* SCSI commands sent to it */
    unsigned long busyTicks; /* Ticks the Mac spent waiting on it */
    /* Device cycles, as 64-bit counts. They are 0 on a device with no timing model. */
    unsigned long computeHigh, computeLow;   /* The kernels and built-ins of every context */
    unsigned long firmwareHigh, firmwareLow; /* The firmware handling SCSI commands */
    unsigned long busHigh, busLow;           /* SCSI commands, selection to status */
} OMDeviceStatus;

typedef struct {
    unsigned long id;      /* The device's number for the stream */
    Boolean running;       /* The device says a kernel runs on it */
    short waiting;         /* The device's count of steps waiting behind the running one */
} OMStreamStatus;

typedef struct {
    short program;  /* Index into programs, or -1 when the slot is free */
    short device;   /* Device number */
    unsigned long id;
    short modules;
    long moduleBytes;
    unsigned long plainBytes;  /* From the device's statistics */
    unsigned long opaqueBytes;
    short streamCount;
    OMStreamStatus streams[OM_MAX_STREAMS];
} OMContextStatus;

typedef struct {
    Boolean inUse;
    Str31 name;
} OMProgramStatus;

typedef struct {
    unsigned long ticks;
    short device;
    Str31 program;
    unsigned long stream;
    short status;
} OMFault;

typedef struct {
    unsigned long ticks;        /* TickCount when the status was taken */
    short deviceCount;
    OMDeviceStatus devices[OM_MAX_DEVICES];
    OMProgramStatus programs[OM_MAX_PROGRAMS];
    OMContextStatus contexts[OM_MAX_CONTEXTS];
    short faultCount;           /* Faults since startup */
    OMFault faults[OM_MAX_FAULTS]; /* The latest, newest first */
    long systemHeapBytes;       /* The system heap the manager holds */
} OMStatus;

/* The settings the control panel changes. They live in the manager's file. */
typedef struct {
    short kind;
    Boolean on;
    Boolean pad;
    Str32 address;
    Str32 zone;
} OMNetDevice;

typedef struct {
    short version;       /* 1 */
    short preferredKind; /* 0 for the first device found, or a device kind */
    short preferred;     /* The SCSI ID, or the index into net */
    unsigned char scsiOff; /* A bit for each SCSI ID that is turned off */
    unsigned char netCount;
    OMNetDevice net[OM_MAX_NET];
} OMSettings;

OSErr OMGetStatus(OMStatus *status);
OSErr OMRefreshDevice(short device);
OSErr OMRescan(void);
OSErr OMGetSettings(OMSettings *settings);
OSErr OMSetSettings(const OMSettings *settings);

#endif
