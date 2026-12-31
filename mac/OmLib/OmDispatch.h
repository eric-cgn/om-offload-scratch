/*
 * The Offload Manager's dispatch table. Gestalt's 'omgr' selector gives its address. The
 * library calls through it, and only the library and the manager include this file. Every
 * entry uses Pascal calling conventions, so a program built with any compiler can call it.
 * A later version adds entries at the end and raises the version.
 */
#ifndef OM_DISPATCH_H
#define OM_DISPATCH_H

#include "OffloadManager.h"

#define OM_DISPATCH_VERSION 4

typedef struct {
    long version;
    long count;
    pascal OSErr (*countDevices)(short *count);
    pascal OSErr (*getDeviceInfo)(short device, OMDeviceInfo *info);
    pascal OSErr (*listBuiltin)(short device, short index, StringPtr name,
                                unsigned long *version, StringPtr schema);
    pascal OSErr (*getPreferredDevice)(short *device);
    pascal OSErr (*openContext)(short device, OMContextRef *ctx);
    pascal OSErr (*closeContext)(OMContextRef ctx);
    pascal OSErr (*createStream)(OMContextRef ctx, OMStreamRef *stream);
    pascal OSErr (*destroyStream)(OMStreamRef stream);
    pascal OSErr (*loadModule)(OMContextRef ctx, const void *image, long length,
                               OMModuleRef *module, StringPtr missing);
    pascal OSErr (*getFunction)(OMContextRef ctx, OMModuleRef module, ConstStringPtr name,
                                OMFunctionRef *function);
    pascal OSErr (*getBuiltin)(OMContextRef ctx, ConstStringPtr name, unsigned long version,
                               OMFunctionRef *function);
    pascal OSErr (*memAlloc)(OMStreamRef stream, long size, OMMem *mem);
    pascal OSErr (*memFree)(OMStreamRef stream, OMMem mem);
    pascal OSErr (*copyToDevice)(OMStreamRef stream, OMMem dst, long offset, const void *src,
                                 long length);
    pascal OSErr (*copyFromDevice)(OMStreamRef stream, void *dst, OMMem src, long offset,
                                   long length);
    pascal OSErr (*launch)(OMStreamRef stream, OMFunctionRef function, const void *args,
                           long argLength, OMMem *created);
    pascal OSErr (*eventRecord)(OMStreamRef stream, OMEvent *event);
    pascal OSErr (*streamWaitEvent)(OMStreamRef stream, OMEvent event);
    pascal OSErr (*eventQuery)(OMEvent event, Boolean *happened);
    pascal OSErr (*eventWait)(OMEvent event, long timeout);
    pascal OSErr (*eventFree)(OMEvent event);
    pascal OSErr (*streamWait)(OMStreamRef stream, long timeout);
    pascal OSErr (*getStatistics)(OMContextRef ctx, OMContextStatistics *stats);
    pascal OSErr (*getStatus)(OMStatus *status);
    pascal OSErr (*refreshDevice)(short device);
    pascal OSErr (*rescan)(void);
    pascal OSErr (*getSettings)(OMSettings *settings);
    pascal OSErr (*setSettings)(const OMSettings *settings);
    pascal OSErr (*copyFromDevice2D)(OMStreamRef stream, void *dst, long dstRowBytes, OMMem src,
                                     long offset, long srcRowBytes, long width, long height);
} OMDispatchTable;

#define OM_DISPATCH_COUNT 29

#endif
