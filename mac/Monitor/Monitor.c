/*
 * Offload Monitor, a desk accessory that shows what the Offload Manager knows, much as
 * nvidia-smi does for NVIDIA's cards. It reads everything through the library and never
 * talks to SCSI itself. It redraws four times a second, and only the lines that changed.
 * Once a second it asks the manager to read each device's free memory again.
 *
 * tools/drvr.py puts the DRVR header in front of this code. Each of the header's five routines
 * sets D0 to its number and jumps to the start of this code, which goes on to DrvrEntry.
 */

#include <Devices.h>
#include <Events.h>
#include <Fonts.h>
#include <Memory.h>
#include <Quickdraw.h>
#include <Resources.h>
#include <Windows.h>
#include <Retro68Runtime.h>
#include "OffloadManager.h"
#include "Text.h"

#define MAX_LINES 16
#define LINE_LEN 96
#define LINE_HEIGHT 11
#define RATE_TICKS 60

/* The strings, in the 'STR#' this desk accessory owns */
enum {
    strTitle = 1,
    strRow,
    strDevices,
    strScsiID,
    strLocalTalk,
    strEthernet,
    strMemory,
    strBusy,
    strOff,
    strNotReachable,
    strMissing,
    strNoDevices,
    strNoManager,
    strPrograms,
    strModules,
    strMemoryUsed,
    strNoPrograms,
    strWork,
    strStream,
    strRunning,
    strRunWait,
    strIdle,
    strNoWork,
    strFaults,
    strAgo,
    strError,
    strNoFaults,
    strTransfers,
    strSent,
    strReceived,
    strRate,
    strHeap,
    strQueued,
    strBuiltinState,
    strTime,
    strDeviceBusy,
    strBus
};

enum { selOpen, selPrime, selControl, selStatus, selClose };

typedef struct {
    short strings;
    OMStatus st;
    unsigned long rateTicks;
    unsigned long baseBusy[OM_MAX_DEVICES];
    unsigned long baseCommands[OM_MAX_DEVICES];
    short busy[OM_MAX_DEVICES];
    long rate[OM_MAX_DEVICES];
    short count;
    unsigned char lines[MAX_LINES][LINE_LEN];
    unsigned char shown[MAX_LINES][LINE_LEN];
} Monitor;

/* The first column holds a device or program name of up to 31 characters. */
static const short tabs[] = {8, 18, 196, 278, 385, 452};

long DrvrMain(long sel, ParmBlkPtr pb, DCtlPtr dce);

asm(".section .text.entry,\"ax\"\n"
    ".globl DrvrEntry\n"
    "DrvrEntry:\n"
    "    ext.l %d0\n"
    "    movem.l %d0/%a0-%a1,-(%sp)\n"
    "    move.l %a1,-(%sp)\n"
    "    move.l %a0,-(%sp)\n"
    "    move.l %d0,-(%sp)\n"
    "    jsr DrvrMain(%pc)\n"
    "    lea 12(%sp),%sp\n"
    "    move.l %d0,%d1\n"
    "    movem.l (%sp)+,%d2/%a0-%a1\n"
    "    move.l %d1,%d0\n"
    /* Open and Close return at once. Prime, Control and Status go to IODone, unless the
     * call was immediate. */
    "    tst.w %d2\n"
    "    beq.s 1f\n"
    "    cmp.w #4,%d2\n"
    "    beq.s 1f\n"
    "    move.w 6(%a0),%d1\n"
    "    btst #9,%d1\n"
    "    bne.s 1f\n"
    "    move.l 0x8FC,-(%sp)\n"
    "1:  rts\n"
    ".text\n");

static void str(Monitor *m, short index, StringPtr s)
{
    GetStr(m->strings, index, s);
}

/* Starts the next line from a template of four columns */
static void line(Monitor *m, ConstStringPtr a0, ConstStringPtr a1, ConstStringPtr a2,
                 ConstStringPtr a3)
{
    Str255 s;
    if (m->count >= MAX_LINES)
        return;
    str(m, strRow, s);
    Fill(s, a0, a1, a2, a3);
    if (s[0] >= LINE_LEN)
        s[0] = LINE_LEN - 1;
    CopyStr(m->lines[m->count++], s);
}

static void heading(Monitor *m, short index)
{
    Str255 s;
    if (m->count >= MAX_LINES)
        return;
    str(m, index, s);
    CopyStr(m->lines[m->count++], s);
}

static void note(Monitor *m, short index)
{
    Str255 s;
    str(m, index, s);
    line(m, s, NULL, NULL, NULL);
}

static void deviceName(const OMDeviceStatus *d, StringPtr s)
{
    if (d->info.kind == omKindSCSI)
        CopyStr(s, d->info.name);
    else
        CopyStr(s, d->info.address);
}

static void deviceKind(Monitor *m, const OMDeviceInfo *d, StringPtr s)
{
    Str15 n;
    if (d->kind == omKindSCSI) {
        str(m, strScsiID, s);
        NumStr(d->scsiID, n);
        Fill(s, n, NULL, NULL, NULL);
    } else {
        str(m, d->kind == omKindLocalTalk ? strLocalTalk : strEthernet, s);
    }
}

/* Busy time and commands a second, over the last second */
static void rates(Monitor *m)
{
    unsigned long now = m->st.ticks, span = now - m->rateTicks;
    short i;
    if (m->rateTicks && span < RATE_TICKS)
        return;
    for (i = 0; i < m->st.deviceCount; i++) {
        const OMDeviceStatus *d = &m->st.devices[i];
        if (m->rateTicks && span > 0) {
            m->busy[i] = (short)((d->busyTicks - m->baseBusy[i]) * 100 / span);
            if (m->busy[i] > 100)
                m->busy[i] = 100;
            m->rate[i] = (d->commands - m->baseCommands[i]) * 60 / span;
        }
        m->baseBusy[i] = d->busyTicks;
        m->baseCommands[i] = d->commands;
    }
    m->rateTicks = now;
}

/* Milliseconds in a count of device cycles at a clock rate, which is in hertz */
static unsigned long cycleMs(unsigned long high, unsigned long low, unsigned long hz)
{
    /* Divides the 64-bit count by hz / 1000 one bit at a time. */
    unsigned long div = hz / 1000, rem = 0, q = 0;
    short i;
    if (div == 0)
        return 0;
    for (i = 63; i >= 0; i--) {
        unsigned long bit = i >= 32 ? (high >> (i - 32)) & 1 : (low >> i) & 1;
        rem = (rem << 1) | bit;
        q <<= 1;
        if (rem >= div) {
            rem -= div;
            q |= 1;
        }
    }
    return q;
}

/* What the device was busy with beside the time its SCSI commands took */
static void times(Monitor *m)
{
    Str255 name, busy, bus;
    Str15 a;
    short i, n = 0;
    for (i = 0; i < m->st.deviceCount; i++) {
        const OMDeviceStatus *d = &m->st.devices[i];
        unsigned long hz = d->info.clockHz;
        if (d->info.kind != omKindSCSI || hz == 0 || !(d->info.flags & omDevicePresent))
            continue;
        if (n++ == 0)
            heading(m, strTime);
        deviceName(d, name);
        /* The device is busy when its kernels run and when its firmware handles commands. */
        {
            unsigned long high = d->computeHigh, low = d->computeLow + d->firmwareLow;
            if (low < d->computeLow)
                high++;
            high += d->firmwareHigh;
            str(m, strDeviceBusy, busy);
            NumStr(cycleMs(high, low, hz), a);
        }
        Fill(busy, a, NULL, NULL, NULL);
        str(m, strBus, bus);
        NumStr(cycleMs(d->busHigh, d->busLow, hz), a);
        Fill(bus, a, NULL, NULL, NULL);
        line(m, name, busy, bus, (ConstStringPtr)"\0");
    }
}

static void devices(Monitor *m)
{
    Str255 name, kind, mem, state;
    Str15 a, b;
    short i;
    heading(m, strDevices);
    if (m->st.deviceCount == 0)
        note(m, strNoDevices);
    for (i = 0; i < m->st.deviceCount; i++) {
        const OMDeviceStatus *d = &m->st.devices[i];
        deviceName(d, name);
        deviceKind(m, &d->info, kind);
        mem[0] = 0;
        if (!(d->info.flags & omDevicePresent)) {
            str(m, d->info.kind == omKindSCSI ? strMissing : strNotReachable, state);
        } else {
            str(m, strMemory, mem);
            KStr(d->info.memoryTotal - d->info.memoryFree, a);
            KStr(d->info.memoryFree, b);
            Fill(mem, a, b, NULL, NULL);
            if (d->info.flags & omDeviceOn) {
                str(m, strBusy, state);
                NumStr(m->busy[i], a);
                Fill(state, a, NULL, NULL, NULL);
            } else {
                str(m, strOff, state);
            }
        }
        line(m, name, kind, mem, state);
    }
}

static void programs(Monitor *m)
{
    Str255 dev, mods, mem, state;
    Str15 a, b;
    short i, n = 0;
    heading(m, strPrograms);
    for (i = 0; i < OM_MAX_CONTEXTS; i++) {
        const OMContextStatus *c = &m->st.contexts[i];
        if (c->program < 0)
            continue;
        deviceName(&m->st.devices[c->device - 1], dev);
        str(m, strModules, mods);
        NumStr(c->modules, a);
        KStr(c->moduleBytes, b);
        Fill(mods, a, b, NULL, NULL);
        str(m, strMemoryUsed, mem);
        NumStr(c->plainBytes, a);
        Fill(mem, a, NULL, NULL, NULL);
        str(m, strBuiltinState, state);
        NumStr(c->opaqueBytes, a);
        Fill(state, a, NULL, NULL, NULL);
        line(m, m->st.programs[c->program].name, mods, mem, (ConstStringPtr)"\0");
        line(m, dev, state, (ConstStringPtr)"\0", (ConstStringPtr)"\0");
        n++;
    }
    if (n == 0)
        note(m, strNoPrograms);
}

static void work(Monitor *m)
{
    Str255 stream, state;
    Str15 a;
    short i, k, n = 0;
    heading(m, strWork);
    for (i = 0; i < OM_MAX_CONTEXTS; i++) {
        const OMContextStatus *c = &m->st.contexts[i];
        if (c->program < 0)
            continue;
        for (k = 0; k < c->streamCount; k++) {
            const OMStreamStatus *s = &c->streams[k];
            short queued = s->waiting;
            str(m, strStream, stream);
            NumStr(s->id, a);
            Fill(stream, a, NULL, NULL, NULL);
            if (s->running && queued > 0)
                str(m, strRunWait, state);
            else if (s->running)
                str(m, strRunning, state);
            else if (queued > 0)
                str(m, strQueued, state);
            else
                str(m, strIdle, state);
            NumStr(queued, a);
            Fill(state, a, NULL, NULL, NULL);
            line(m, m->st.programs[c->program].name, stream, state, (ConstStringPtr)"\0");
            n++;
        }
    }
    if (n == 0)
        note(m, strNoWork);
}

static void faults(Monitor *m)
{
    Str255 ago, where, err;
    Str15 a;
    short i, n = m->st.faultCount < OM_MAX_FAULTS ? m->st.faultCount : OM_MAX_FAULTS;
    heading(m, strFaults);
    if (n > 3)
        n = 3;
    for (i = 0; i < n; i++) {
        const OMFault *f = &m->st.faults[i];
        str(m, strAgo, ago);
        NumStr((m->st.ticks - f->ticks) / 60, a);
        Fill(ago, a, NULL, NULL, NULL);
        where[0] = 0;
        if (f->stream) {
            str(m, strStream, where);
            NumStr(f->stream, a);
            Fill(where, a, NULL, NULL, NULL);
        }
        str(m, strError, err);
        NumStr(f->status, a);
        Fill(err, a, NULL, NULL, NULL);
        line(m, f->program, ago, where, err);
    }
    if (n == 0)
        note(m, strNoFaults);
}

static void transfers(Monitor *m)
{
    Str255 name, sent, received, rate;
    Str15 a;
    short i;
    heading(m, strTransfers);
    for (i = 0; i < m->st.deviceCount; i++) {
        const OMDeviceStatus *d = &m->st.devices[i];
        if (d->info.kind != omKindSCSI)
            continue;
        deviceName(d, name);
        str(m, strSent, sent);
        KStr(d->bytesSent, a);
        Fill(sent, a, NULL, NULL, NULL);
        str(m, strReceived, received);
        KStr(d->bytesReceived, a);
        Fill(received, a, NULL, NULL, NULL);
        str(m, strRate, rate);
        NumStr(m->rate[i], a);
        Fill(rate, a, NULL, NULL, NULL);
        line(m, name, sent, received, rate);
    }
}

static void build(Monitor *m)
{
    Str255 s;
    Str15 a;
    m->count = 0;
    if (OMGetStatus(&m->st) != noErr) {
        heading(m, strNoManager);
        return;
    }
    rates(m);
    devices(m);
    times(m);
    programs(m);
    work(m);
    faults(m);
    transfers(m);
    str(m, strHeap, s);
    KStr(m->st.systemHeapBytes, a);
    Fill(s, a, NULL, NULL, NULL);
    m->count++;
    if (m->count <= MAX_LINES)
        CopyStr(m->lines[m->count - 1], s);
    else
        m->count = MAX_LINES;
}

static Boolean same(const unsigned char *a, const unsigned char *b)
{
    short i;
    for (i = 0; i <= a[0]; i++)
        if (a[i] != b[i])
            return false;
    return true;
}

/* Draws one line, moving to the next tab stop at each tab */
static void drawLine(WindowPtr w, short i, const unsigned char *s)
{
    Rect r;
    short k, start = 1, tab = 0;
    SetRect(&r, 0, i * LINE_HEIGHT + 2, w->portRect.right, (i + 1) * LINE_HEIGHT + 2);
    EraseRect(&r);
    TextFace(s[0] && s[1] != '\t' ? bold : 0);
    for (k = 1; k <= s[0] + 1; k++) {
        if (k > s[0] || s[k] == '\t') {
            MoveTo(tabs[tab], r.bottom - 3);
            DrawText((Ptr)s, start, k - start);
            if (tab < 5)
                tab++;
            start = k + 1;
        }
    }
    TextFace(0);
}

static void draw(Monitor *m, WindowPtr w, Boolean all)
{
    short i;
    GrafPtr port;
    GetPort(&port);
    SetPort(w);
    TextFont(3);
    TextSize(9);
    for (i = 0; i < MAX_LINES; i++) {
        const unsigned char *s = i < m->count ? m->lines[i] : (const unsigned char *)(ConstStringPtr)"\0";
        if (all || !same(s, m->shown[i])) {
            drawLine(w, i, s);
            CopyStr(m->shown[i], s);
        }
    }
    SetPort(port);
}

/* Asks the manager to read each present device's free memory again */
static void refreshDevices(Monitor *m)
{
    short i;
    for (i = 0; i < m->st.deviceCount; i++)
        if (m->st.devices[i].info.kind == omKindSCSI &&
            (m->st.devices[i].info.flags & omDevicePresent))
            OMRefreshDevice(i + 1);
}

static OSErr doOpen(DCtlPtr dce)
{
    Rect r;
    Str255 title;
    WindowPtr w;
    Handle h;
    short strings = (short)(0xC000 | ((~dce->dCtlRefNum) << 5));
    if (dce->dCtlWindow) {
        SelectWindow((WindowPtr)dce->dCtlWindow);
        return noErr;
    }
    h = NewHandleClear(sizeof(Monitor));
    if (!h)
        return MemError();
    dce->dCtlStorage = h;
    ((Monitor *)*h)->strings = strings;
    GetStr(strings, strTitle, title);
    SetRect(&r, 6, 160, 506, 160 + MAX_LINES * LINE_HEIGHT + 4);
    w = NewWindow(NULL, &r, title, true, noGrowDocProc, (WindowPtr)-1, true, 0);
    if (!w) {
        DisposeHandle(h);
        dce->dCtlStorage = NULL;
        return memFullErr;
    }
    ((WindowPeek)w)->windowKind = dce->dCtlRefNum;
    dce->dCtlWindow = (WindowPtr)w;
    HLock(h);
    build((Monitor *)*h);
    HUnlock(h);
    return noErr;
}

static void doClose(DCtlPtr dce)
{
    if (dce->dCtlWindow)
        DisposeWindow((WindowPtr)dce->dCtlWindow);
    dce->dCtlWindow = NULL;
    if (dce->dCtlStorage)
        DisposeHandle(dce->dCtlStorage);
    dce->dCtlStorage = NULL;
}

static void doControl(CntrlParam *pb, DCtlPtr dce)
{
    Monitor *m;
    WindowPtr w = (WindowPtr)dce->dCtlWindow;
    if (!dce->dCtlStorage || !w)
        return;
    HLock(dce->dCtlStorage);
    m = (Monitor *)*dce->dCtlStorage;
    if (pb->csCode == accRun) {
        unsigned long before = m->rateTicks;
        build(m);
        draw(m, w, false);
        if (m->rateTicks != before)
            refreshDevices(m);
    } else if (pb->csCode == accEvent) {
        EventRecord *ev;
        BlockMove(pb->csParam, &ev, sizeof ev);
        if (ev->what == updateEvt) {
            BeginUpdate(w);
            draw(m, w, true);
            EndUpdate(w);
        }
    }
    HUnlock(dce->dCtlStorage);
}

long DrvrMain(long sel, ParmBlkPtr pb, DCtlPtr dce)
{
    RETRO68_RELOCATE();
    switch (sel) {
    case selOpen:
        return doOpen(dce);
    case selControl:
        doControl((CntrlParam *)pb, dce);
        return noErr;
    case selClose:
        doClose(dce);
        return noErr;
    }
    return noErr;
}
