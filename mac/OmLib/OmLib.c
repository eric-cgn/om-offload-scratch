/*
 * The library that programs link. It keeps no state of its own. Each call asks Gestalt for
 * the manager's dispatch table and calls the entry there, so the library also works inside
 * code resources such as desk accessories.
 */

#include <Gestalt.h>
#include "OmDispatch.h"

/* A program keeps the manager's table after the first call, since Gestalt is slow on System 6.
 * Desk accessories and control panels are built with OM_NO_CACHE and ask Gestalt each time,
 * because they have no globals of their own. */
#ifndef OM_NO_CACHE
static OMDispatchTable *cached;
#endif

static OMDispatchTable *table(void)
{
    long response = 0;
    OMDispatchTable *t;
#ifndef OM_NO_CACHE
    if (cached)
        return cached;
#endif
    if (Gestalt(gestaltOffloadManager, &response) != noErr || response == 0)
        return NULL;
    t = (OMDispatchTable *)response;
    if (t->version < 1 || t->count < OM_DISPATCH_COUNT)
        return NULL;
#ifndef OM_NO_CACHE
    cached = t;
#endif
    return t;
}

#define CALL(entry, args)                    \
    do {                                     \
        OMDispatchTable *t = table();        \
        return t ? t->entry args : omErrNoManager; \
    } while (0)

OSErr OMGetManagerVersion(long *version)
{
    OMDispatchTable *t = table();
    *version = t ? t->version : 0;
    return t ? noErr : omErrNoManager;
}

OSErr OMCountDevices(short *count)
{
    *count = 0;
    CALL(countDevices, (count));
}

OSErr OMGetDeviceInfo(short device, OMDeviceInfo *info) { CALL(getDeviceInfo, (device, info)); }

OSErr OMListBuiltin(short device, short index, StringPtr name, unsigned long *version,
                    StringPtr schema)
{
    name[0] = 0;
    schema[0] = 0;
    CALL(listBuiltin, (device, index, name, version, schema));
}

OSErr OMGetPreferredDevice(short *device)
{
    *device = 0;
    CALL(getPreferredDevice, (device));
}

OSErr OMOpenContext(short device, OMContextRef *ctx)
{
    *ctx = 0;
    CALL(openContext, (device, ctx));
}

OSErr OMCloseContext(OMContextRef ctx) { CALL(closeContext, (ctx)); }

OSErr OMCreateStream(OMContextRef ctx, OMStreamRef *stream)
{
    *stream = 0;
    CALL(createStream, (ctx, stream));
}

OSErr OMDestroyStream(OMStreamRef stream) { CALL(destroyStream, (stream)); }

OSErr OMLoadModule(OMContextRef ctx, const void *image, long length, OMModuleRef *module,
                   StringPtr missing)
{
    *module = 0;
    CALL(loadModule, (ctx, image, length, module, missing));
}

OSErr OMGetFunction(OMContextRef ctx, OMModuleRef module, ConstStringPtr name,
                    OMFunctionRef *function)
{
    *function = 0;
    CALL(getFunction, (ctx, module, name, function));
}

OSErr OMGetBuiltin(OMContextRef ctx, ConstStringPtr name, unsigned long version,
                   OMFunctionRef *function)
{
    *function = 0;
    CALL(getBuiltin, (ctx, name, version, function));
}

OSErr OMMemAlloc(OMStreamRef stream, long size, OMMem *mem)
{
    *mem = 0;
    CALL(memAlloc, (stream, size, mem));
}

OSErr OMMemFree(OMStreamRef stream, OMMem mem) { CALL(memFree, (stream, mem)); }

OSErr OMCopyToDevice(OMStreamRef stream, OMMem dst, long offset, const void *src, long length)
{
    CALL(copyToDevice, (stream, dst, offset, src, length));
}

OSErr OMCopyFromDevice(OMStreamRef stream, void *dst, OMMem src, long offset, long length)
{
    CALL(copyFromDevice, (stream, dst, src, offset, length));
}

OSErr OMCopyFromDevice2D(OMStreamRef stream, void *dst, long dstRowBytes, OMMem src, long offset,
                         long srcRowBytes, long width, long height)
{
    CALL(copyFromDevice2D, (stream, dst, dstRowBytes, src, offset, srcRowBytes, width, height));
}

OSErr OMLaunch(OMStreamRef stream, OMFunctionRef function, const void *args, long argLength,
               OMMem *created)
{
    if (created)
        *created = 0;
    CALL(launch, (stream, function, args, argLength, created));
}

OSErr OMEventRecord(OMStreamRef stream, OMEvent *event)
{
    *event = 0;
    CALL(eventRecord, (stream, event));
}

OSErr OMStreamWaitEvent(OMStreamRef stream, OMEvent event)
{
    CALL(streamWaitEvent, (stream, event));
}

OSErr OMEventQuery(OMEvent event, Boolean *happened)
{
    *happened = false;
    CALL(eventQuery, (event, happened));
}

OSErr OMEventWait(OMEvent event, long timeout) { CALL(eventWait, (event, timeout)); }

OSErr OMEventFree(OMEvent event) { CALL(eventFree, (event)); }

OSErr OMStreamWait(OMStreamRef stream, long timeout) { CALL(streamWait, (stream, timeout)); }

OSErr OMGetStatistics(OMContextRef ctx, OMContextStatistics *stats)
{
    CALL(getStatistics, (ctx, stats));
}

OSErr OMGetStatus(OMStatus *status) { CALL(getStatus, (status)); }

OSErr OMRefreshDevice(short device) { CALL(refreshDevice, (device)); }

OSErr OMRescan(void) { CALL(rescan, ()); }

OSErr OMGetSettings(OMSettings *settings) { CALL(getSettings, (settings)); }

OSErr OMSetSettings(const OMSettings *settings) { CALL(setSettings, (settings)); }
