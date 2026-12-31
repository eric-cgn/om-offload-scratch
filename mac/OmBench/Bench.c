/*
 * OmBench times SHA-256 three ways and plain copies two ways, for inputs of 64 bytes to 64K.
 * It hashes on the 68000 itself in C. It hashes through Om, where each hash copies the input
 * to the device, launches hash.sha256.init, update and final, and copies the digest back. It
 * copies data to the device and from it with no computing. Each timed run queues its steps
 * and waits once at the end. It uses only the library in OffloadManager.h.
 *
 * It starts when it opens. Each case repeats for at least two seconds by TickCount, and each
 * digest is checked against the one the 68000 computed, which the FIPS 180-4 test vectors
 * checked first. For a device case it also notes the device's compute time, the bus time and
 * the number of SCSI commands. It writes the results as CSV to a file on the disk it runs from.
 */

#include <Devices.h>
#include <Dialogs.h>
#include <Events.h>
#include <Files.h>
#include <Fonts.h>
#include <Memory.h>
#include <Menus.h>
#include <OSUtils.h>
#include <Quickdraw.h>
#include <Resources.h>
#include <SegLoad.h>
#include <TextEdit.h>
#include <Windows.h>
#include "OffloadManager.h"
#include "OMBuiltins.h"
#include "Sha256.h"
#include "Text.h"

#define STRINGS 128
enum {
    strTitle = 1,
    strDevice,
    strCheck,
    strRunning,
    strRow,
    strMethodC,
    strMethodHash,
    strMethodTo,
    strMethodFrom,
    strSaved,
    strNotSaved,
    strNoManager,
    strNoDevice,
    strNoContext,
    strCallFailed,
    strWrongDigest,
    strVectorFailed
};

/* Multiversal has no GetKeys. */
pascal void GetKeys(unsigned char *keys) M68K_INLINE(0xA976);

enum { menuApple = 128, menuFile };
enum { aboutAlert = 128 };

#define MIN_TICKS 120   /* Each case runs at least two seconds. */
#define MAX_INPUT 65536L
#define MAX_BATCH 32    /* Operations queued before one wait */
#define MAX_ROWS 30
#define SHOWN_ROWS 20
#define LINE_HEIGHT 11
#define CSV_NAME "\pOmBench.csv"
#define WAIT_TICKS 3600

enum { methodC, methodHash, methodTo, methodFrom, methodCount };
#define SIZE_COUNT 6
static long inputSize(short i)
{
    static const long sizes[] = {64, 256, 1024, 4096, 16384, 65536L};
    return sizes[i];
}

typedef struct {
    short method;
    long bytes;
    unsigned long repeats;
    unsigned long ticks;
    unsigned long micros;    /* Per operation */
    unsigned long perSecond; /* Bytes */
    unsigned long computeMicros; /* The device's kernels, per operation */
    unsigned long busMicros;     /* SCSI commands, selection to status, per operation */
    unsigned long commands;      /* SCSI commands in the whole case */
    Boolean haveDevice;
} Row;

static WindowPtr win;
static OMContextRef ctx;
static OMStreamRef stream;
static OMFunctionRef fInit, fUpdate, fFinal;
static OMMem devBuf, devOut;
static unsigned char digests[MAX_BATCH][32];
static unsigned char *output;
static OMStatus snapshot;
static OMDeviceInfo info;
static short device;
static Boolean ready;
static Boolean quit;
static Boolean finished;
static Boolean streamingOnly; /* Option was held down while OmBench opened. */
static Boolean failed;
static short nextCase; /* Index over methods and sizes */
static Row rows[MAX_ROWS];
static short rowCount;
static Str255 status, deviceLine;
static unsigned char *input;
static unsigned char reference[32];
static const char hex[] = "0123456789abcdef";

static void say(short index, long n)
{
    Str15 num;
    GetStr(STRINGS, index, status);
    NumStr(n, num);
    Fill(status, num, NULL, NULL, NULL);
}

static void methodName(short m, StringPtr out)
{
    GetStr(STRINGS, strMethodC + m, out);
}

static void rowText(const Row *r, StringPtr out)
{
    Str255 name;
    Str15 a, b, c;
    methodName(r->method, name);
    NumStr(r->bytes, a);
    NumStr(r->micros, b);
    NumStr(r->perSecond, c);
    GetStr(STRINGS, strRow, out);
    Fill(out, name, a, b, c);
}

static void drawWindow(void)
{
    GrafPtr port;
    short i, y = 14;
    Str255 s;
    Rect r;
    GetPort(&port);
    SetPort(win);
    r = win->portRect;
    EraseRect(&r);
    TextFont(3);
    TextSize(9);
    MoveTo(8, y);
    DrawString(deviceLine);
    y += LINE_HEIGHT + 2;
    MoveTo(8, y);
    DrawString(status);
    y += LINE_HEIGHT + 4;
    TextFont(4);
    for (i = rowCount > SHOWN_ROWS ? rowCount - SHOWN_ROWS : 0; i < rowCount; i++, y += LINE_HEIGHT) {
        rowText(&rows[i], s);
        MoveTo(8, y);
        DrawString(s);
    }
    TextFont(0);
    TextSize(12);
    SetPort(port);
}

static void digestHex(const unsigned char *d, char *out)
{
    short i;
    for (i = 0; i < 32; i++) {
        out[2 * i] = hex[d[i] >> 4];
        out[2 * i + 1] = hex[d[i] & 15];
    }
    out[64] = 0;
}

static Boolean sameString(const char *a, const char *b)
{
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

/* The FIPS 180-4 vectors that the C hash must pass before anything is timed */
static Boolean checkVectors(void)
{
    static const char abc[] = "abc";
    static const char fifty6[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const char abcWant[] =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    static const char fifty6Want[] =
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
    unsigned char d[32];
    char text[65];
    Sha256((const unsigned char *)abc, 3, d);
    digestHex(d, text);
    if (!sameString(text, abcWant))
        return false;
    Sha256((const unsigned char *)fifty6, 56, d);
    digestHex(d, text);
    return sameString(text, fifty6Want);
}

static Boolean sameDigest(const unsigned char *a, const unsigned char *b)
{
    short i;
    for (i = 0; i < 32; i++)
        if (a[i] != b[i])
            return false;
    return true;
}

/* Queues one operation of a case. Nothing waits for the device. */
static OSErr queueOne(short method, long bytes, short slot)
{
    OMSha256UpdateArgs update;
    OMSha256FinalArgs final;
    OMMem state;
    OSErr err;
    if (method == methodFrom)
        return OMCopyFromDevice(stream, output, devBuf, 0, bytes);
    err = OMCopyToDevice(stream, devBuf, 0, input, bytes);
    if (err || method == methodTo)
        return err;
    err = OMLaunch(stream, fInit, NULL, 0, &state);
    if (err)
        return err;
    update.state = state;
    update.data = devBuf;
    update.offset = 0;
    update.length = bytes;
    err = OMLaunch(stream, fUpdate, &update, sizeof update, NULL);
    if (err)
        return err;
    final.state = state;
    final.out = devOut;
    final.offset = 0;
    err = OMLaunch(stream, fFinal, &final, sizeof final, NULL);
    if (err)
        return err;
    return OMCopyFromDevice(stream, digests[slot], devOut, 0, 32);
}

/* Queues count operations and waits once */
static OSErr runBatch(short method, long bytes, short count)
{
    short i;
    OSErr err = noErr, err2;
    for (i = 0; i < count && err == noErr; i++)
        err = queueOne(method, bytes, i);
    err2 = OMStreamWait(stream, WAIT_TICKS);
    return err ? err : err2;
}

static OSErr checkBatch(short method, long bytes, short count)
{
    short i;
    long k;
    if (method == methodHash) {
        for (i = 0; i < count; i++)
            if (!sameDigest(digests[i], reference))
                return omErrBadParam + 1000;
    } else if (method == methodFrom) {
        for (k = 0; k < bytes; k++)
            if (output[k] != input[k])
                return omErrBadParam + 1000;
    }
    return noErr;
}

/* The device's compute cycles for the program's context, or false when it keeps no count */
static Boolean deviceCycles(unsigned long *high, unsigned long *low)
{
    OMContextStatistics st;
    if (info.clockHz == 0 || OMGetStatistics(ctx, &st) != noErr)
        return false;
    *high = st.cyclesHigh;
    *low = st.cyclesLow;
    return true;
}

static double cycleDiff(unsigned long h1, unsigned long l1, unsigned long h0, unsigned long l0)
{
    return (double)(h1 - h0) * 4294967296.0 + (double)l1 - (double)l0;
}

/* Runs one case. */
static OSErr runCase(short method, long bytes, Row *r)
{
    unsigned char out[32];
    unsigned long start, ticks = 0, repeats = 0, h0, l0, h1, l1;
    unsigned long bus0h = 0, bus0l = 0, cmds0 = 0;
    short batch = 1;
    Boolean timed = false;
    OSErr err = noErr;

    Sha256(input, bytes, reference); /* The 68000's digest, which the others must match */
    if (method == methodC) {
        start = TickCount();
        do {
            Sha256(input, bytes, out);
            if (!sameDigest(out, reference))
                return omErrBadParam + 1000;
            repeats++;
            ticks = TickCount() - start;
        } while (ticks < MIN_TICKS);
        r->haveDevice = false;
    } else {
        /* A pilot run sets how many operations share a wait. Copy from needs the data first. */
        if (method == methodFrom)
            err = OMCopyToDevice(stream, devBuf, 0, input, bytes);
        start = TickCount();
        if (!err)
            err = runBatch(method, bytes, 1);
        ticks = TickCount() - start;
        if (err)
            return err;
        err = checkBatch(method, bytes, 1);
        if (err)
            return err;
        batch = ticks == 0 ? MAX_BATCH : (short)(MIN_TICKS / 4 / ticks);
        if (batch < 1)
            batch = 1;
        if (batch > MAX_BATCH)
            batch = MAX_BATCH;
        if (info.clockHz) {
            OMRefreshDevice(device);
            OMGetStatus(&snapshot);
            cmds0 = snapshot.devices[device - 1].commands;
            bus0h = snapshot.devices[device - 1].busHigh;
            bus0l = snapshot.devices[device - 1].busLow;
        }
        timed = deviceCycles(&h0, &l0);
        ticks = 0;
        while (ticks < MIN_TICKS) {
            unsigned long t = TickCount();
            err = runBatch(method, bytes, batch);
            ticks += TickCount() - t;
            if (err)
                return err;
            err = checkBatch(method, bytes, batch);
            if (err)
                return err;
            repeats += batch;
        }
        r->haveDevice = false;
        if (info.clockHz) {
            OMGetStatus(&snapshot);
            r->commands = snapshot.devices[device - 1].commands - cmds0;
            if (timed && deviceCycles(&h1, &l1) && OMRefreshDevice(device) == noErr) {
                OMGetStatus(&snapshot);
                r->computeMicros = (unsigned long)(cycleDiff(h1, l1, h0, l0) * 1000000.0 /
                                                       info.clockHz / repeats + 0.5);
                r->busMicros = (unsigned long)(cycleDiff(snapshot.devices[device - 1].busHigh,
                                                         snapshot.devices[device - 1].busLow,
                                                         bus0h, bus0l) *
                                                   1000000.0 / info.clockHz / repeats + 0.5);
                r->haveDevice = true;
            }
        }
    }
    r->method = method;
    r->bytes = bytes;
    r->repeats = repeats;
    r->ticks = ticks;
    r->micros = (unsigned long)(((double)ticks * 1000000.0 / 60.0) / repeats + 0.5);
    r->perSecond = (unsigned long)((double)bytes * repeats * 60.0 / ticks + 0.5);
    return noErr;
}

static void appendNum(Handle h, unsigned long n)
{
    Str15 s;
    NumStr(n, s);
    PtrAndHand(s + 1, h, s[0]);
}

static void appendText(Handle h, const char *s)
{
    short n = 0;
    while (s[n])
        n++;
    PtrAndHand(s, h, n);
}

static OSErr saveCsv(void)
{
    static const char *const names[] = {"c-68000", "om-hash", "om-copy-to", "om-copy-from"};
    Handle h = NewHandle(0);
    short vref, ref, i;
    long count;
    OSErr err;
    if (!h)
        return memFullErr;
    appendText(h, "method,bytes,repeats,total ticks (1/60 s),microseconds per operation,"
                  "bytes per second,device compute microseconds per operation,"
                  "bus microseconds per operation,scsi commands in the case\r");
    for (i = 0; i < rowCount; i++) {
        const Row *r = &rows[i];
        appendText(h, names[r->method]);
        appendText(h, ",");
        appendNum(h, r->bytes);
        appendText(h, ",");
        appendNum(h, r->repeats);
        appendText(h, ",");
        appendNum(h, r->ticks);
        appendText(h, ",");
        appendNum(h, r->micros);
        appendText(h, ",");
        appendNum(h, r->perSecond);
        appendText(h, ",");
        if (r->haveDevice) {
            appendNum(h, r->computeMicros);
            appendText(h, ",");
            appendNum(h, r->busMicros);
            appendText(h, ",");
            appendNum(h, r->commands);
        } else {
            appendText(h, ",,");
        }
        appendText(h, "\r");
    }
    err = GetVol(NULL, &vref);
    if (err == noErr) {
        FSDelete(CSV_NAME, vref);
        err = Create(CSV_NAME, vref, 'ttxt', 'TEXT');
    }
    if (err == noErr)
        err = FSOpen(CSV_NAME, vref, &ref);
    if (err == noErr) {
        HLock(h);
        count = GetHandleSize(h);
        err = FSWrite(ref, &count, *h);
        FSClose(ref);
        FlushVol(NULL, vref);
    }
    DisposeHandle(h);
    return err;
}

static void start(void)
{
    long version;
    Str255 id;
    OSErr err;
    long i;
    GetStr(STRINGS, strCheck, status);
    deviceLine[0] = 0;
    if (!checkVectors()) {
        GetStr(STRINGS, strVectorFailed, status);
        return;
    }
    input = (unsigned char *)NewPtr(MAX_INPUT);
    output = (unsigned char *)NewPtr(MAX_INPUT);
    if (!input || !output) {
        say(strCallFailed, memFullErr);
        return;
    }
    for (i = 0; i < MAX_INPUT; i++)
        input[i] = (unsigned char)(i * 31 + 7);
    if (OMGetManagerVersion(&version) != noErr) {
        GetStr(STRINGS, strNoManager, status);
        return;
    }
    if (OMGetPreferredDevice(&device) != noErr || OMGetDeviceInfo(device, &info) != noErr) {
        GetStr(STRINGS, strNoDevice, status);
        return;
    }
    err = OMOpenContext(device, &ctx);
    if (!err)
        err = OMCreateStream(ctx, &stream);
    if (!err)
        err = OMGetBuiltin(ctx, "\phash.sha256.init", 1, &fInit);
    if (!err)
        err = OMGetBuiltin(ctx, "\phash.sha256.update", 1, &fUpdate);
    if (!err)
        err = OMGetBuiltin(ctx, "\phash.sha256.final", 1, &fFinal);
    if (!err)
        err = OMMemAlloc(stream, MAX_INPUT, &devBuf);
    if (!err)
        err = OMMemAlloc(stream, 32, &devOut);
    if (!err)
        err = OMStreamWait(stream, WAIT_TICKS);
    if (err) {
        say(strNoContext, err);
        return;
    }
    GetStr(STRINGS, strDevice, deviceLine);
    NumStr(info.scsiID, id);
    Fill(deviceLine, info.name, id, NULL, NULL);
    ready = true;
}

/* Runs the next case, which takes a few seconds */
static void step(void)
{
    short method = nextCase / SIZE_COUNT, size = nextCase % SIZE_COUNT;
    long bytes = inputSize(size);
    Row row;
    Str255 name, num;
    OSErr err;

    if (method >= methodCount) {
        Str255 file;
        finished = true;
        err = saveCsv();
        if (err) {
            say(strNotSaved, err);
        } else {
            GetStr(STRINGS, strSaved, status);
            file[0] = 0;
            Append(file, CSV_NAME);
            Fill(status, file, NULL, NULL, NULL);
        }
        drawWindow();
        return;
    }
    nextCase++;
    if (streamingOnly && method == methodC)
        return;
    if (rowCount >= MAX_ROWS)
        return;
    methodName(method, name);
    NumStr(bytes, num);
    GetStr(STRINGS, strRunning, status);
    Fill(status, name, num, NULL, NULL);
    drawWindow();
    err = runCase(method, bytes, &row);
    if (err == omErrBadParam + 1000) {
        GetStr(STRINGS, strWrongDigest, status);
        failed = finished = true;
    } else if (err) {
        say(strCallFailed, err);
        failed = finished = true;
    } else {
        rows[rowCount++] = row;
    }
    drawWindow();
}

static void menu(long choice)
{
    short id = choice >> 16, item = choice & 0xFFFF;
    Str255 name;
    if (id == menuApple) {
        if (item == 1) {
            Alert(aboutAlert, NULL);
        } else {
            GetMenuItemText(GetMenuHandle(menuApple), item, name);
            OpenDeskAcc(name);
            SetPort(win);
        }
    } else if (id == menuFile && item == 1) {
        quit = true;
    }
    HiliteMenu(0);
}

static void mouse(EventRecord *ev)
{
    WindowPtr w;
    switch (FindWindow(ev->where, &w)) {
    case inMenuBar:
        menu(MenuSelect(ev->where));
        break;
    case inSysWindow:
        SystemClick(ev, w);
        break;
    case inDrag: {
        Rect bounds = qd.screenBits.bounds;
        DragWindow(w, ev->where, &bounds);
        break;
    }
    }
}

int main(void)
{
    EventRecord ev;
    Rect r;
    Str255 s;
    Handle bar;

    InitGraf(&qd.thePort);
    InitFonts();
    InitWindows();
    InitMenus();
    TEInit();
    InitDialogs(NULL);
    InitCursor();
    FlushEvents(everyEvent, 0);
    {
        unsigned char keys[16];
        GetKeys(keys);
        streamingOnly = (keys[7] & 4) != 0; /* Key code 58, Option */
    }
    bar = GetNewMBar(128);
    SetMenuBar(bar);
    AppendResMenu(GetMenuHandle(menuApple), 'DRVR');
    DrawMenuBar();
    SetRect(&r, 16, 40, 496, 330);
    GetStr(STRINGS, strTitle, s);
    win = NewWindow(NULL, &r, s, true, noGrowDocProc, (WindowPtr)-1, false, 0);
    SetPort(win);
    drawWindow();
    start();
    drawWindow();
    finished = !ready;

    while (!quit) {
        if (!GetNextEvent(everyEvent, &ev)) {
            SystemTask();
            if (!finished)
                step();
            continue;
        }
        switch (ev.what) {
        case mouseDown:
            mouse(&ev);
            break;
        case keyDown:
            if (ev.modifiers & cmdKey)
                menu(MenuKey(ev.message & charCodeMask));
            break;
        case updateEvt:
            if ((WindowPtr)ev.message == win) {
                BeginUpdate(win);
                drawWindow();
                EndUpdate(win);
            }
            break;
        }
    }
    return 0;
}
