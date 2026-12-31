/*
 * SHA-256 Demo hashes the text the user types, or a file the user chooses, on an Offload
 * device. It uses only the library in OffloadManager.h, and it is the example for programs that
 * use it. It shows the digest, the device the work ran on and the time it took.
 *
 * Each hash follows docs/interface.md. The demo allocates device memory for the data and the
 * digest, launches hash.sha256.init, and then copies each piece of the input to the device and
 * launches hash.sha256.update. It launches hash.sha256.final, copies the digest back, records an
 * event and asks OMEventQuery whether the event has happened. Between the queries it handles
 * events, so the window redraws and desk accessories run while the device works.
 *
 * It opens its context at startup and doesn't close it. The Offload Manager closes a
 * program's contexts when the program quits, as a CUDA driver does when a process exits.
 */

#include <Dialogs.h>
#include <Events.h>
#include <Files.h>
#include <Fonts.h>
#include <Memory.h>
#include <Menus.h>
#include <OSUtils.h>
#include <Quickdraw.h>
#include <Resources.h>
#include <StandardFile.h>
#include <TextEdit.h>
#include <Windows.h>
#include <Devices.h>
#include <SegLoad.h>
#include "OffloadManager.h"
#include "OMBuiltins.h"
#include "Text.h"

#define STRINGS 128
enum {
    strPrompt = 1,
    strHashText,
    strHashFile,
    strOfText,
    strOfFile,
    strDevice,
    strTime,
    strTimeShort,
    strNoManager,
    strNoDevice,
    strNoContext,
    strHashFailed,
    strReadFailed,
    strTitle
};

enum { menuApple = 128, menuFile, menuEdit };
enum { aboutAlert = 128 };

#define MAX_TEXT 4096

static WindowPtr win;
static TEHandle te;
static ControlHandle textButton, fileButton;
static Rect textRect, resultRect;
static OMContextRef ctx;
static OMStreamRef stream;
static OMFunctionRef sha256Init, sha256Update, sha256Final;
static short device;
static OMDeviceInfo info;
static Boolean ready;
static Boolean quit;

/* What the results area shows */
static Str255 what, digest, deviceLine, timeLine, status;

static const unsigned char hexDigits[] = "0123456789abcdef";

static void drawResults(void)
{
    GrafPtr port;
    GetPort(&port);
    SetPort(win);
    EraseRect(&resultRect);
    TextFont(3);
    TextSize(9);
    MoveTo(resultRect.left, resultRect.top + 12);
    DrawString(what);
    TextFont(4); /* Monaco, so the digest lines up */
    MoveTo(resultRect.left, resultRect.top + 25);
    DrawString(digest);
    TextFont(3);
    MoveTo(resultRect.left, resultRect.top + 38);
    DrawString(deviceLine);
    MoveTo(resultRect.left, resultRect.top + 51);
    DrawString(timeLine);
    MoveTo(resultRect.left, resultRect.top + 64);
    DrawString(status);
    TextFont(0);
    TextSize(12);
    SetPort(port);
}

static void drawWindow(void)
{
    Str255 s;
    Rect frame = textRect;
    SetPort(win);
    TextFont(3);
    TextSize(9);
    GetStr(STRINGS, strPrompt, s);
    MoveTo(12, 15);
    DrawString(s);
    InsetRect(&frame, -3, -3);
    FrameRect(&frame);
    TEUpdate(&textRect, te);
    TextFont(0);
    TextSize(12);
    DrawControls(win);
    drawResults();
}

static void say(short index, long n)
{
    Str15 num;
    GetStr(STRINGS, index, status);
    NumStr(n, num);
    Fill(status, num, NULL, NULL, NULL);
}

/* Finds the device and opens this program's context on it */
static void start(void)
{
    long version;
    Str255 id;
    OSErr err;
    ready = false;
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
        err = OMGetBuiltin(ctx, "\phash.sha256.init", 1, &sha256Init);
    if (!err)
        err = OMGetBuiltin(ctx, "\phash.sha256.update", 1, &sha256Update);
    if (!err)
        err = OMGetBuiltin(ctx, "\phash.sha256.final", 1, &sha256Final);
    if (err) {
        say(strNoContext, err);
        return;
    }
    GetStr(STRINGS, strDevice, deviceLine);
    NumStr(info.scsiID, id);
    Fill(deviceLine, info.name, id, NULL, NULL);
    ready = true;
}

static void showDigest(const unsigned char *result, unsigned long ticks)
{
    long i, ms;
    Str15 num;
    for (i = 0; i < 32; i++) {
        AppendChar(digest, hexDigits[result[i] >> 4]);
        AppendChar(digest, hexDigits[result[i] & 15]);
    }
    if (ticks == 0) {
        GetStr(STRINGS, strTimeShort, timeLine);
    } else {
        ms = (ticks * 1000 + 30) / 60;
        GetStr(STRINGS, strTime, timeLine);
        NumStr(ms, num);
        Fill(timeLine, num, NULL, NULL, NULL);
    }
}

/* How long a hash may take, in ticks, before the demo gives up on the device */
#define HASH_TICKS (60L * 600)

/* Handles the events that matter while the device works. The window redraws, desk accessories
 * such as Offload Monitor run, and the window can move. */
static void idle(void)
{
    EventRecord ev;
    WindowPtr w;
    if (!GetNextEvent(everyEvent, &ev)) {
        SystemTask();
        return;
    }
    switch (ev.what) {
    case updateEvt:
        w = (WindowPtr)ev.message;
        BeginUpdate(w);
        if (w == win)
            drawWindow();
        EndUpdate(w);
        break;
    case mouseDown:
        switch (FindWindow(ev.where, &w)) {
        case inMenuBar: {
            long choice = MenuSelect(ev.where);
            Str255 name;
            /* Quit works at any time, and the manager frees the program's context. */
            if ((choice >> 16) == menuFile && (choice & 0xFFFF) == 2)
                ExitToShell();
            /* Otherwise only the Apple menu works while the device is busy. */
            if ((choice >> 16) == menuApple && (choice & 0xFFFF) > 1) {
                GetMenuItemText(GetMenuHandle(menuApple), choice & 0xFFFF, name);
                OpenDeskAcc(name);
                SetPort(win);
            }
            HiliteMenu(0);
            break;
        }
        case inSysWindow:
            SystemClick(&ev, w);
            break;
        case inDrag: {
            Rect bounds = qd.screenBits.bounds;
            DragWindow(w, ev.where, &bounds);
            break;
        }
        }
        break;
    }
}

/* A piece of a file is as long as the program's memory suggests. */
static long pieceSize(void)
{
    long piece = MaxBlock() / 8;
    if (piece > 16384)
        piece = 16384;
    if (piece < 512)
        piece = 512;
    return piece & ~511L;
}

/* Hashes the bytes of a file, or the text when ref is negative. It gives the first error. */
static OSErr hashData(short ref, const void *text, long textLength, unsigned char *result,
                      unsigned long *ticks)
{
    Ptr piece = NULL;
    long size = ref < 0 ? (textLength > 0 ? textLength : 1) : pieceSize();
    OMSha256UpdateArgs update;
    OMSha256FinalArgs final;
    OMMem data, out, state;
    OMEvent done;
    Boolean happened = false;
    unsigned long last = 0;
    OSErr err;

    *ticks = TickCount();
    if (ref >= 0) {
        piece = NewPtr(size);
        if (!piece)
            return memFullErr;
    }
    err = OMMemAlloc(stream, size, &data);
    if (!err)
        err = OMMemAlloc(stream, 32, &out);
    if (!err)
        err = OMLaunch(stream, sha256Init, NULL, 0, &state);
    update.state = state;
    update.data = data;
    update.offset = 0;
    if (ref < 0 && !err && textLength > 0) {
        err = OMCopyToDevice(stream, data, 0, text, textLength);
        update.length = textLength;
        if (!err)
            err = OMLaunch(stream, sha256Update, &update, sizeof update, NULL);
    }
    while (ref >= 0 && !err) {
        long length = size;
        idle();
        err = FSRead(ref, &length, piece);
        if (err == eofErr)
            err = noErr;
        if (err || length == 0)
            break;
        err = OMCopyToDevice(stream, data, 0, piece, length);
        update.length = length;
        if (!err)
            err = OMLaunch(stream, sha256Update, &update, sizeof update, NULL);
    }
    final.state = state;
    final.out = out;
    final.offset = 0;
    if (!err)
        err = OMLaunch(stream, sha256Final, &final, sizeof final, NULL);
    if (!err)
        err = OMCopyFromDevice(stream, result, out, 0, 32);
    if (!err)
        err = OMMemFree(stream, data);
    if (!err)
        err = OMMemFree(stream, out);
    if (!err)
        err = OMEventRecord(stream, &done);
    while (!err && !happened) {
        idle();
        if (TickCount() - last >= 3) {
            last = TickCount();
            err = OMEventQuery(done, &happened);
            if (!err && !happened && TickCount() - *ticks > HASH_TICKS)
                err = omErrNoReply;
        }
    }
    if (!err)
        err = OMEventFree(done);
    if (err) /* Let the device finish before the buffers go away. */
        OMStreamWait(stream, 60);
    *ticks = TickCount() - *ticks;
    if (piece)
        DisposePtr(piece);
    return err;
}

static void hashText(void)
{
    CharsHandle text = TEGetText(te);
    unsigned char result[32];
    unsigned long ticks;
    OSErr err;
    GetStr(STRINGS, strOfText, what);
    digest[0] = timeLine[0] = status[0] = 0;
    HLock((Handle)text);
    err = hashData(-1, *text, (*te)->teLength, result, &ticks);
    HUnlock((Handle)text);
    if (err)
        say(strHashFailed, err);
    else
        showDigest(result, ticks);
    drawResults();
}

static void hashFile(void)
{
    SFReply reply;
    Point where = {60, 80};
    short ref;
    unsigned char result[32];
    unsigned long ticks = 0;
    OSErr err;

    SFGetFile(where, "\p", NULL, -1, NULL, NULL, &reply);
    if (!reply.good)
        return;
    GetStr(STRINGS, strOfFile, what);
    Fill(what, reply.fName, NULL, NULL, NULL);
    digest[0] = timeLine[0] = status[0] = 0;
    err = FSOpen(reply.fName, reply.vRefNum, &ref);
    if (err) {
        say(strReadFailed, err);
    } else {
        SetPort(win);
        drawWindow();
        err = hashData(ref, NULL, 0, result, &ticks);
        FSClose(ref);
        if (err)
            say(strHashFailed, err);
        else
            showDigest(result, ticks);
    }
    drawResults();
}

static void setButtons(void)
{
    HiliteControl(textButton, ready ? 0 : 255);
    HiliteControl(fileButton, ready ? 0 : 255);
    if (ready)
        EnableItem(GetMenuHandle(menuFile), 1);
    else
        DisableItem(GetMenuHandle(menuFile), 1);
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
    } else if (id == menuFile) {
        if (item == 1 && ready)
            hashFile();
        else if (item == 2)
            quit = true;
    } else if (id == menuEdit) {
        if (!SystemEdit(item - 1)) {
            switch (item) {
            case 3:
                TECut(te);
                break;
            case 4:
                TECopy(te);
                break;
            case 5:
                if ((*te)->teLength + *(short *)0xAB0 <= MAX_TEXT) /* TEScrpLength */
                    TEPaste(te);
                break;
            case 6:
                TEDelete(te);
                break;
            }
        }
    }
    HiliteMenu(0);
}

static void mouse(EventRecord *ev)
{
    WindowPtr w;
    ControlHandle c;
    Point pt;
    short part = FindWindow(ev->where, &w);
    switch (part) {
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
    case inContent:
        if (w != FrontWindow()) {
            SelectWindow(w);
            break;
        }
        pt = ev->where;
        SetPort(win);
        GlobalToLocal(&pt);
        if (FindControl(pt, win, &c) && TrackControl(c, pt, NULL)) {
            if (c == textButton)
                hashText();
            else if (c == fileButton)
                hashFile();
        } else if (PtInRect(pt, &textRect)) {
            TEClick(pt, (ev->modifiers & shiftKey) != 0, te);
        }
        break;
    }
}

static void setUp(void)
{
    Rect r;
    Str255 s;
    Handle bar = GetNewMBar(128);
    SetMenuBar(bar);
    AppendResMenu(GetMenuHandle(menuApple), 'DRVR');
    DrawMenuBar();

    SetRect(&r, 16, 40, 496, 206);
    GetStr(STRINGS, strTitle, s);
    win = NewWindow(NULL, &r, s, true, noGrowDocProc, (WindowPtr)-1, false, 0);
    SetPort(win);
    SetRect(&textRect, 15, 24, 465, 60);
    TextFont(3);
    TextSize(9);
    te = TENew(&textRect, &textRect);
    TextFont(0);
    TextSize(12);
    GetStr(STRINGS, strHashText, s);
    SetRect(&r, 12, 70, 112, 90);
    textButton = NewControl(win, &r, s, true, 0, 0, 1, pushButProc, 0);
    GetStr(STRINGS, strHashFile, s);
    SetRect(&r, 124, 70, 224, 90);
    fileButton = NewControl(win, &r, s, true, 0, 0, 1, pushButProc, 0);
    SetRect(&resultRect, 12, 94, 470, 166);
}

int main(void)
{
    EventRecord ev;
    char c;

    MaxApplZone(); /* The heap starts small, and pieceSize needs its full size. */
    InitGraf(&qd.thePort);
    InitFonts();
    InitWindows();
    InitMenus();
    TEInit();
    InitDialogs(NULL);
    InitCursor();
    FlushEvents(everyEvent, 0);

    setUp();
    start();
    setButtons();
    drawResults();

    while (!quit) {
        if (!GetNextEvent(everyEvent, &ev)) {
            SystemTask();
            TEIdle(te);
            continue;
        }
        switch (ev.what) {
        case mouseDown:
            mouse(&ev);
            break;
        case keyDown:
        case autoKey:
            c = ev.message & charCodeMask;
            if (ev.modifiers & cmdKey)
                menu(MenuKey(c));
            else if (FrontWindow() == win &&
                     ((*te)->teLength < MAX_TEXT || c == 8))
                TEKey(c, te);
            break;
        case updateEvt:
            if ((WindowPtr)ev.message == win) {
                BeginUpdate(win);
                drawWindow();
                EndUpdate(win);
            }
            break;
        case activateEvt:
            if ((WindowPtr)ev.message == win) {
                if (ev.modifiers & activeFlag)
                    TEActivate(te);
                else
                    TEDeactivate(te);
            }
            break;
        }
    }
    return 0;
}
