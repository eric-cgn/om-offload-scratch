/*
 * An H.263 decompressor for QuickTime that decodes on an Offload device. It is a standard image
 * decompressor component, so any program that plays movies can use it. The device needs no video
 * support: this extension holds the decoder, a kernel module, and loads it into the device.
 */
#include <Types.h>
#include <Memory.h>
#include <Resources.h>
#include <Components.h>
#include <ImageCodec.h>
#include <Quickdraw.h>
#include <Retro68Runtime.h>
#include "OffloadManager.h"

#define MOST_DATA 24576L    /* The largest compressed picture */
#define KERNEL 'OMkm', 128  /* The resource with the kernel module */

/* The kernels' parameters. kernels/h263/src/kernel.rs describes them. */
typedef struct {
    unsigned long width, height;
} StartArgs;

typedef struct {
    OMMem state, data;
    unsigned long length;
    OMMem pixels;               /* 0 when the picture isn't shown */
} PictureArgs;

typedef struct {
    Component self;
    OMContextRef context;
    OMStreamRef stream;
    OMFunctionRef picture;
    OMMem state, data, pixels;
    short width, height;
    /* The picture on its way to the screen, if there is one */
    Boolean waiting;
    OMEvent arrived;
    ImageSequence sequence;
    ICMCompletionProcRecord completion;
} Codec;

static ComponentResult getInfo(CodecInfo *info)
{
    static const CodecInfo ours = {
        "\pH.263 Offload", 1, 1, 'OmOf',
        codecInfoDoes8 | codecInfoDoesTemporal, 0,
        codecInfoDepth24 | codecInfoSequenceSensitive,
        0, 128, 0, 40, 0, 0, 1, 1, 0, 0, 0
    };
    *info = ours;
    return noErr;
}

/* Reads the picture that is on its way and tells QuickTime that it is on the screen. */
static OSErr finish(Codec *c)
{
    OSErr err;
    if (!c->waiting)
        return noErr;
    c->waiting = false;
    err = OMEventWait(c->arrived, 120);
    OMEventFree(c->arrived);
    if (c->completion.completionProc)
        ICMDecompressComplete(c->sequence, err, codecCompletionSource | codecCompletionDest,
                              &c->completion);
    return err;
}

static void stop(Codec *c)
{
    finish(c);
    if (c->context)
        OMCloseContext(c->context);
    c->context = 0;
}

/* Opens a context, loads the module into it and makes the decoder's memory. */
static OSErr start(Codec *c, short width, short height)
{
    short device, file;
    OMModuleRef module;
    OMFunctionRef first;
    StartArgs a;
    Handle kernel;
    OSErr err;

    if (c->context && c->width == width && c->height == height)
        return noErr;
    stop(c);
    err = OMGetPreferredDevice(&device);
    if (!err)
        err = OMOpenContext(device, &c->context);
    if (err)
        return err;
    file = OpenComponentResFile(c->self);
    kernel = Get1Resource(KERNEL);
    if (kernel) {
        HLock(kernel);
        err = OMLoadModule(c->context, *kernel, GetHandleSize(kernel), &module, NULL);
    } else {
        err = resNotFound;
    }
    CloseComponentResFile(file);
    if (!err)
        err = OMGetFunction(c->context, module, "\pstart", &first);
    if (!err)
        err = OMGetFunction(c->context, module, "\ppicture", &c->picture);
    if (!err)
        err = OMCreateStream(c->context, &c->stream);
    a.width = width;
    a.height = height;
    if (!err)
        err = OMLaunch(c->stream, first, &a, sizeof a, &c->state);
    if (!err)
        err = OMMemAlloc(c->stream, MOST_DATA, &c->data);
    if (!err)
        err = OMMemAlloc(c->stream, (long)width * height, &c->pixels);
    if (!err)
        err = OMStreamWait(c->stream, 120);
    c->width = width;
    c->height = height;
    if (err)
        stop(c);
    return err;
}

/* Tells QuickTime what the decoder needs: whole pictures in 256 colors, at their own size.
 * QuickTime does the rest when a movie is scaled, clipped or on a screen with other colors. */
static ComponentResult prepare(Codec *c, CodecDecompressParams *p)
{
    CodecCapabilities *can = p->capabilities;
    ImageDescription *d = *p->imageDescription;

    can->wantedPixelSize = 8;
    can->bandMin = can->bandInc = d->height;
    can->extendWidth = can->extendHeight = 0;
    can->flags = codecCanAsync;
    return start(c, d->width, d->height);
}

/* Sends a picture to the device. When QuickTime can wait for it, the picture reaches the screen
 * during the next call: the Mac reads it while the device decodes the one after. */
static ComponentResult decompress(Codec *c, CodecDecompressParams *p)
{
    long length = (**p->imageDescription).dataSize;
    long rowBytes = p->dstPixMap.rowBytes & 0x3FFF;
    Ptr to = p->dstPixMap.baseAddr + (p->dstRect.top - p->dstPixMap.bounds.top) * rowBytes +
             (p->dstRect.left - p->dstPixMap.bounds.left);
    /* QuickTime is late and only needs this picture for the ones after it. */
    Boolean unseen = (p->conditionFlags & codecConditionCatchUpDiff) != 0;
    Boolean later = p->completionProcRecord.completionProc != NULL;
    PictureArgs a;
    OMEvent arrived;
    OSErr err;

    if (!c->context)
        return codecErr;
    if (length > MOST_DATA)
        return codecBadDataErr;
    a.state = c->state;
    a.data = c->data;
    a.length = length;
    a.pixels = unseen ? 0 : c->pixels;
    err = OMCopyToDevice(c->stream, c->data, 0, p->data, length);
    if (!err)
        err = OMLaunch(c->stream, c->picture, &a, sizeof a, NULL);
    if (!err && !unseen)
        err = OMCopyFromDevice2D(c->stream, to, rowBytes, c->pixels, 0, c->width, c->width,
                                 c->height);
    if (!err && !unseen)
        err = OMEventRecord(c->stream, &arrived);
    /* This sends the steps above and then reads the picture before. */
    finish(c);
    if (err)
        return err;
    if (unseen) {
        /* The device decodes it before the next one, so the Mac doesn't wait. */
        if (later)
            ICMDecompressComplete(p->sequenceID, noErr, codecCompletionSource | codecCompletionDest,
                                  &p->completionProcRecord);
        return noErr;
    }
    c->arrived = arrived;
    c->sequence = p->sequenceID;
    c->completion = p->completionProcRecord;
    c->waiting = true;
    return later ? noErr : finish(c);
}

/* The parameters are in the order they sit on the stack, so the last one comes first. */
pascal ComponentResult CodecMain(ComponentParameters *params, Handle storage)
{
    Codec *c = (Codec *)storage;
    long *q = params->params;

    RETRO68_RELOCATE();
    switch (params->what) {
    case kComponentOpenSelect:
        c = (Codec *)NewPtrClear(sizeof *c);
        if (!c)
            return memFullErr;
        c->self = (Component)q[0];
        SetComponentInstanceStorage((ComponentInstance)q[0], (Handle)c);
        return noErr;
    case kComponentCloseSelect:
        if (c) {
            stop(c);
            DisposePtr((Ptr)c);
        }
        return noErr;
    case kComponentVersionSelect:
        return 0x00010001;
    case kComponentCanDoSelect:
        switch (*(short *)q) {
        case kComponentOpenSelect:
        case kComponentCloseSelect:
        case kComponentVersionSelect:
        case kComponentCanDoSelect:
        case kImageCodecGetCodecInfoSelect:
        case kImageCodecPreDecompressSelect:
        case kImageCodecBandDecompressSelect:
        case kImageCodecBusySelect:
        case kImageCodecFlushSelect:
            return 1;
        }
        return 0;
    case kImageCodecGetCodecInfoSelect:
        return getInfo((CodecInfo *)q[0]);
    case kImageCodecPreDecompressSelect:
        return prepare(c, (CodecDecompressParams *)q[0]);
    case kImageCodecBandDecompressSelect:
        return decompress(c, (CodecDecompressParams *)q[0]);
    case kImageCodecBusySelect: {
        Boolean arrived;
        if (c->waiting && (OMEventQuery(c->arrived, &arrived) != noErr || arrived))
            finish(c);
        return c->waiting;
    }
    case kImageCodecFlushSelect:
        return finish(c);
    }
    return codecUnimpErr;
}
