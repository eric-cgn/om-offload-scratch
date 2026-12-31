/*
 * HTTPS Demo gets a page over TLS 1.3 from a Mac Plus. The protocol code is in TlsCore.c, X509.c
 * and Hs.c. All the cryptography goes through Om. This file is the window, the event loop and
 * the order of the stages. Networking is MacTCP with asynchronous calls, so the Mac stays
 * responsive. Every word in the window comes from a resource. The lines of the connection log
 * are written by the code, because they name library calls and built-ins.
 */
#include <Multiverse.h>
#include <string.h>

#include "Hs.h"
#include "Log.h"
#include "Net.h"
#include "OmSteps.h"
#include "Pane.h"
#include "Text.h"

#define STRINGS 128
#define FAILS 129
enum {
    sTitle = 1, sLogTitle, sAddress, sGet, sStage1, sStage2, sStage3, sStage4, sStage5, sMs,
    sWorking, sFailed, sAgreed, sSignedBy, sCertFor, sDone, sNoManager, sNoDevice, sNoMacTcp,
    sNoLookup, sNoConnect, sNetError, sTooLong, sLogSaved, sLogNotSaved, sDefaultAddress,
    sResponseLong, sStarting, sOneOf, sShort, sNoClose, sOpening
};

enum { menuApple = 128, menuFile };
enum { aboutAlert = 128 };
enum { PH_IDLE, PH_RESOLVE, PH_CONNECT, PH_SHAKE, PH_CLOSING };
enum { ST_ADDRESS, ST_CONNECT, ST_HANDSHAKE, ST_SEND, ST_RECEIVE, ST_COUNT };

#define PORT 443
#define RX_CAP (TLS_MAX_CIPHERTEXT + 5 + 4096 + 64)
#define RESP_CAP 30000
#define OUT_CAP 3900
#define PATH "/"

static WindowPtr win, logWin;
static Pane respPane, logPane;
static TEHandle addrTE;
static ControlHandle getButton;
static Boolean quit;

static short phase;
static unsigned char rx[RX_CAP];
static long rxLen;
static unsigned char out[OUT_CAP];
static long outLen;
static char respText[RESP_CAP + 1];
static long respLen;
static Boolean respFull;
static char rawHead[2048];
static long rawTotal;
static Boolean gotCloseNotify;

static short stageState[ST_COUNT]; /* 0 waiting, 1 running, 2 done, 3 failed */
static unsigned long stageStart[ST_COUNT], stageMs[ST_COUNT];
static Str255 messageLine, agreedLine;
static char factGroup_[24], factCipher_[24], factVersion_[12], signer[64], subject[64];
static unsigned long addr;
static char hostName[256];
static unsigned long runStart;
static Boolean sentFinal, failed, finishedRun;
static Handle anchorHandle;
static unsigned long lastIdle;
static Boolean busy;
static unsigned long lastDraw, drawUs, openUs, deviceMsSaved;
static Boolean dirty, serverClosed, closeHandled;
static short deviceNo;
static OMDeviceInfo devInfo;
static Boolean omOpen;

/* ------------------------------------------------------------------ strings */

static void say(StringPtr to, short table, short index)
{
    GetStr(table, index, to);
}

static void toPascal(const char *c, StringPtr p, short max)
{
    short n = 0;
    while (c && c[n] && n < max) {
        p[n + 1] = (unsigned char)c[n];
        n++;
    }
    p[0] = (unsigned char)n;
}

static unsigned long nowMs(void)
{
    return TickCount() * 50UL / 3;
}

static unsigned long clockMicros(void)
{
    return OsNow();
}

/* ------------------------------------------------------------------ drawing */

static void stageText(short i, Str255 s)
{
    Str255 num;
    s[0] = 0;
    if (stageState[i] == 2) {
        NumStr((long)stageMs[i], num);
        say(s, STRINGS, sMs);
        Fill(s, num, NULL, NULL, NULL);
    } else if (stageState[i] == 1) {
        say(s, STRINGS, sWorking);
    } else if (stageState[i] == 3) {
        say(s, STRINGS, sFailed);
    }
}

static void drawMain(void)
{
    Str255 s, t;
    Rect r;
    short i;
    PenNormal();
    TextFont(1);
    TextSize(9);
    EraseRect(&win->portRect);
    MoveTo(8, 22);
    say(s, STRINGS, sAddress);
    DrawString(s);
    SetRect(&r, 62, 7, 330, 29);
    FrameRect(&r);
    TEUpdate(&r, addrTE);
    DrawControls(win);
    for (i = 0; i < ST_COUNT; i++) {
        say(s, STRINGS, sStage1 + i);
        MoveTo(8, 52 + i * 13);
        DrawString(s);
        stageText(i, t);
        MoveTo(150 - StringWidth(t), 52 + i * 13);
        DrawString(t);
    }
    MoveTo(190, 52);
    if (agreedLine[0])
        DrawString(agreedLine);
    if (signer[0]) {
        Str255 name;
        say(s, STRINGS, sSignedBy);
        toPascal(signer, name, 60);
        Fill(s, name, NULL, NULL, NULL);
        MoveTo(190, 65);
        DrawString(s);
    }
    if (subject[0]) {
        Str255 name;
        say(s, STRINGS, sCertFor);
        toPascal(subject, name, 60);
        Fill(s, name, NULL, NULL, NULL);
        MoveTo(190, 78);
        DrawString(s);
    }
    SetRect(&r, 8, 120, 472, 146);
    if (messageLine[0])
        TETextBox(messageLine + 1, messageLine[0], &r, teFlushLeft);
    PaneDraw(&respPane);
    SetRect(&r, respPane.box.left - 1, respPane.box.top - 1, respPane.box.right + 1, respPane.box.bottom + 1);
    FrameRect(&r);
}

static void redraw(void)
{
    GrafPtr save;
    GetPort(&save);
    SetPort(win);
    drawMain();
    SetPort(save);
}

/* While the connection runs, the pane shows only the end of the log, because laying out all
 * of it takes the 68000 a long time. The whole log is shown at the end and saved. */
static void showLog(Boolean whole)
{
    size_t n, i, from = 0;
    const char *text = LogText(&n);
    static char shown[LOG_BYTES];
    if (!whole && n > 4000) {
        from = n - 4000;
        while (from < n && text[from] != '\n')
            from++;
    }
    for (i = from; i < n; i++)
        shown[i - from] = text[i] == '\n' ? '\r' : text[i];
    PaneSet(&logPane, shown, (long)(n - from), true);
}

/* ------------------------------------------------------------------ the log file */

static void saveLog(Boolean report)
{
    short vref, ref;
    size_t n;
    long count;
    const char *text;
    Str255 s, name;
    OSErr err;
    static const unsigned char file[] = "\pHttpsDemo Log";
    LogFinish();
    text = LogText(&n);
    count = (long)n;
    GetVol(NULL, &vref);
    FSDelete(file, vref);
    err = Create(file, vref, 'ttxt', 'TEXT');
    if (err == noErr)
        err = FSOpen(file, vref, &ref);
    if (err == noErr) {
        long i;
        /* Lines end with a carriage return in a Mac text file. */
        static char fixed[LOG_BYTES];
        for (i = 0; i < count; i++)
            fixed[i] = text[i] == '\n' ? '\r' : text[i];
        err = FSWrite(ref, &count, fixed);
        FSClose(ref);
        FlushVol(NULL, vref);
    }
    CopyStr(name, file);
    if (!report)
        return;
    if (err == noErr) {
        say(s, STRINGS, sLogSaved);
        Fill(s, name, NULL, NULL, NULL);
    } else {
        Str255 num;
        say(s, STRINGS, sLogNotSaved);
        NumStr(err, num);
        Fill(s, num, NULL, NULL, NULL);
    }
    CopyStr(messageLine, s);
}

/* ------------------------------------------------------------------ stages */

static void stageBegin(short i)
{
    dirty = true;
    stageState[i] = 1;
    stageStart[i] = nowMs();
}

static void stageEnd(short i)
{
    dirty = true;
    if (stageState[i] == 1) {
        stageMs[i] = nowMs() - stageStart[i];
        stageState[i] = 2;
    }
}

static void failStage(void)
{
    short i;
    for (i = 0; i < ST_COUNT; i++)
        if (stageState[i] == 1)
            stageState[i] = 3;
}

/* ------------------------------------------------------------------ the end of a run */

static void summary(void)
{
    unsigned long total = (OsNow() - runStart) / 1000, own;
    unsigned long dev = deviceMsSaved;
    unsigned long om = omTotals.callUs / 1000, wd = omTotals.deviceUs / 1000, wn = omTotals.networkUs / 1000,
                  wb = omTotals.bothUs / 1000;
    unsigned long draw = drawUs / 1000, open = openUs / 1000;
    own = total > om + wd + wn + wb + draw + open ? total - om - wd - wn - wb - draw - open : 0;
    LogPlain("");
    LogPlain("Summary (times come from the 60 Hz tick, so each is good to about 17 ms)");
    LogPlain("  Steps queued: %lu. Waits for the device: %lu.", omTotals.steps, omTotals.waits);
    LogPlain("  Bytes copied to the device: %lu. Bytes copied back: %lu.", omTotals.toDevice, omTotals.fromDevice);
    LogPlain("  Whole run: %lu ms.", total);
    LogPlain("  In Om calls: %lu ms.", om);
    LogPlain("  Waiting for the device with nothing else to do: %lu ms.", wd);
    LogPlain("  Waiting for the network with nothing else to do: %lu ms.", wn);
    LogPlain("  Waiting for both at once: %lu ms.", wb);
    LogPlain("  Opening MacTCP, the first time the program uses it: %lu ms.", open);
    LogPlain("  Drawing the window and the log, done while waiting for the network: %lu ms.", draw);
    LogPlain("  The program's own work, which is the rest: %lu ms.", own);
    if (dev || OsClockHz())
        LogPlain("  The device's own computing time, from OMGetStatistics: %lu ms at %lu MHz.", dev,
                 OsClockHz() / 1000000UL);
    else
        LogPlain("  The device has no timing model, so OMGetStatistics gave no computing time.");
}

static void finishRun(Boolean ok)
{
    if (finishedRun)
        return;
    finishedRun = true;
    if (!ok) {
        failStage();
        NetClose(true);
    }
    HsEnd();
    if (omOpen) {
        OsWait("the frees and the end of the run");
        deviceMsSaved = OsDeviceMicros() / 1000;
        OsClose();
        omOpen = false;
    }
    if (ok) {
        char buf[64];
        LogFormat(buf, sizeof buf, "finished");
        LogDo("%s: the page was received", buf);
    }
    summary();
    saveLog(false);
    showLog(true);
    phase = PH_IDLE;
    HiliteControl(getButton, 0);
    redraw();
}

/* ------------------------------------------------------------------ the engine's hooks */

static void hkSend(const uint8_t *p, size_t n)
{
    if (outLen + (long)n > OUT_CAP)
        return;
    memcpy(out + outLen, p, n);
    outLen += (long)n;
}

static void hkFail(int message, const char *a0, const char *a1)
{
    Str255 s, p0, p1;
    GetStr(FAILS, message, s);
    toPascal(a0, p0, 60);
    toPascal(a1, p1, 60);
    Fill(s, p0, p1, NULL, NULL);
    CopyStr(messageLine, s);
    failed = true;
    finishRun(false);
}

static void hkConnected(void)
{
    stageEnd(ST_HANDSHAKE);
    stageBegin(ST_SEND);
    sentFinal = true;
}

static void hkResponse(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++, rawTotal++)
        if (rawTotal < (long)sizeof rawHead)
            rawHead[rawTotal] = (char)p[i];
    for (i = 0; i < n; i++) {
        char c = (char)p[i];
        if (c == '\r')
            continue;
        if (c == '\n')
            c = '\r';
        if (respLen < RESP_CAP)
            respText[respLen++] = c;
        else
            respFull = true;
    }
}

/* Gives 1 when the page is as long as the server said, 0 when it is shorter, and -1 when the
 * server gave no length or the headers didn't fit the program's look. */
static short lengthCheck(void)
{
    long end = -1, i, want = -1, have, n = rawTotal < (long)sizeof rawHead ? rawTotal : (long)sizeof rawHead;
    for (i = 0; i + 3 < n; i++)
        if (rawHead[i] == '\r' && rawHead[i + 1] == '\n' && rawHead[i + 2] == '\r' && rawHead[i + 3] == '\n') {
            end = i + 4;
            break;
        }
    if (end < 0)
        return -1;
    for (i = 0; i + 16 < end; i++) {
        static const char key[] = "content-length:";
        short k = 0;
        while (key[k] && (rawHead[i + k] | 0x20) == key[k])
            k++;
        if (!key[k] && (i == 0 || rawHead[i - 1] == '\n')) {
            long j = i + k;
            want = 0;
            while (rawHead[j] == ' ')
                j++;
            while (rawHead[j] >= '0' && rawHead[j] <= '9')
                want = want * 10 + (rawHead[j++] - '0');
            break;
        }
    }
    if (want < 0)
        return -1;
    have = rawTotal - end;
    LogDo("the server said Content-Length %ld and %ld bytes of page arrived", want, have);
    return have >= want ? 1 : 0;
}

static void hkDone(void)
{
    stageEnd(ST_RECEIVE);
    phase = PH_CLOSING;
}

static void hkFact(int which, const char *text)
{
    dirty = true;
    switch (which) {
    case factVersion: strncpy(factVersion_, text, 11); break;
    case factGroup: strncpy(factGroup_, text, 23); break;
    case factCipher: strncpy(factCipher_, text, 23); break;
    case factSigner: strncpy(signer, text, 63); break;
    case factSubject: strncpy(subject, text, 63); break;
    case factCloseNotify: gotCloseNotify = true; return;
    }
    if (factVersion_[0] && factGroup_[0] && factCipher_[0]) {
        Str255 s, a, b, c;
        say(s, STRINGS, sAgreed);
        toPascal(factVersion_, a, 40);
        toPascal(factGroup_, b, 40);
        toPascal(factCipher_, c, 40);
        Fill(s, a, b, c, NULL);
        CopyStr(agreedLine, s);
    }
}

static uint32_t hkNow(void)
{
    unsigned long secs;
    GetDateTime(&secs);
    return (uint32_t)(secs - 2082844800UL);
}

static const HsHooks hooks = {hkSend, hkFail, hkConnected, hkResponse, hkDone, hkFact, hkNow};

/* ------------------------------------------------------------------ starting a run */

static void netFail(short message, OSErr err)
{
    Str255 s, num;
    say(s, STRINGS, message);
    NumStr(err, num);
    Fill(s, num, NULL, NULL, NULL);
    CopyStr(messageLine, s);
    LogDo("%s: error %d", "network", (int)err);
    failed = true;
    finishRun(false);
}

static void startRun(void)
{
    Str255 s;
    short i;
    OSErr err;
    long len;
    const char *want;
    if (phase != PH_IDLE)
        return;
    HLock((Handle)addrTE);
    len = (**addrTE).teLength;
    if (len < 1 || len > 250) {
        HUnlock((Handle)addrTE);
        return;
    }
    HLock((**addrTE).hText);
    memcpy(hostName, *(**addrTE).hText, (size_t)len);
    HUnlock((**addrTE).hText);
    HUnlock((Handle)addrTE);
    hostName[len] = 0;
    for (i = 0; i < ST_COUNT; i++)
        stageState[i] = 0, stageMs[i] = 0;
    messageLine[0] = agreedLine[0] = 0;
    factGroup_[0] = factCipher_[0] = factVersion_[0] = signer[0] = subject[0] = 0;
    rxLen = outLen = respLen = 0;
    respFull = false;
    rawTotal = 0;
    gotCloseNotify = false;
    failed = finishedRun = sentFinal = false;
    memset(&omTotals, 0, sizeof omTotals);
    drawUs = openUs = deviceMsSaved = 0;
    serverClosed = closeHandled = false;
    LogStart(clockMicros);
    runStart = OsNow();
    lastIdle = OsNow();
    PaneSet(&respPane, "", 0, false);
    HiliteControl(getButton, 255);
    say(s, STRINGS, sStarting);
    CopyStr(messageLine, s);
    LogDo("start: fetch https://%s%s", hostName, PATH);
    redraw();

    if (anchorHandle) {
        want = (const char *)*anchorHandle;
        (void)want;
    }
    {
        unsigned long t0 = OsNow();
        say(s, STRINGS, sOpening);
    CopyStr(messageLine, s);
    redraw();
    LogDo("MacTCP: open the driver and the resolver");
        err = NetOpen();
        openUs = OsNow() - t0;
        LogDo("MacTCP: open took %lu ms. OpenDriver .IPP took %lu ms, finding the resolver file %lu ms and opening the resolver %lu ms",
              openUs / 1000, openDriverTicks * 50 / 3, findTicks * 50 / 3, resolverTicks * 50 / 3);
    }
    if (err) {
        say(s, STRINGS, sNoMacTcp);
        CopyStr(messageLine, s);
        failed = true;
        finishRun(false);
        return;
    }
    err = OsOpen(&devInfo, &deviceNo);
    if (err == omErrNoManager) {
        say(s, STRINGS, sNoManager);
        CopyStr(messageLine, s);
        failed = true;
        finishRun(false);
        return;
    }
    if (err) {
        say(s, STRINGS, sNoDevice);
        CopyStr(messageLine, s);
        failed = true;
        omOpen = true;
        finishRun(false);
        return;
    }
    omOpen = true;
    lastIdle = OsNow();
    stageBegin(ST_ADDRESS);
    LogDo("MacTCP: look up %s with the resolver", hostName);
    err = NetResolveStart(hostName);
    if (err) {
        netFail(sNoLookup, err);
        return;
    }
    phase = PH_RESOLVE;
}

/* ------------------------------------------------------------------ the loop's work */

static void processRecords(void)
{
    while (rxLen >= 5 && !HsFinished()) {
        RecHdr h;
        int r = tls_record_header(rx, (size_t)rxLen, &h);
        if (r == TLS_BAD_RECORD) {
            hkFail(fmRecord, NULL, NULL);
            return;
        }
        if (r != TLS_OK || rxLen < 5 + (long)h.len)
            return;
        if (!HsCanTake())
            return;
        busy = true;
        HsRecord(h.type, rx + 5, h.len);
        if (finishedRun)
            return;
        rxLen -= 5 + (long)h.len;
        memmove(rx, rx + 5 + h.len, (size_t)rxLen);
    }
}

static Boolean networkPending(void)
{
    return phase == PH_RESOLVE || phase == PH_CONNECT || NetRecvBusy() || NetSendBusy();
}

static void step(void)
{
    OSErr err;
    unsigned long now = OsNow();
    short before = phase;
    busy = false;
    switch (phase) {
    case PH_RESOLVE:
        if (NetResolvePoll(&addr, &err)) {
            busy = true;
            if (err) {
                netFail(sNoLookup, err);
                return;
            }
            stageEnd(ST_ADDRESS);
            LogDo("MacTCP: the resolver found %lu.%lu.%lu.%lu", (addr >> 24) & 255, (addr >> 16) & 255,
                  (addr >> 8) & 255, addr & 255);
            stageBegin(ST_CONNECT);
            LogDo("MacTCP: TCPActiveOpen to port %d", PORT);
            err = NetConnectStart(addr, PORT);
            if (err) {
                netFail(sNoConnect, err);
                return;
            }
            phase = PH_CONNECT;
        }
        break;
    case PH_CONNECT:
        if (NetConnectPoll(&err)) {
            busy = true;
            if (err) {
                netFail(sNoConnect, err);
                return;
            }
            stageEnd(ST_CONNECT);
            LogDo("MacTCP: connected");
            stageBegin(ST_HANDSHAKE);
            NetRecvStart();
            if (HsBegin(hostName, strlen(hostName), PATH, (const uint8_t *)*anchorHandle,
                        (size_t)GetHandleSize(anchorHandle), &hooks) != 0 && !finishedRun) {
                netFail(sNetError, -1);
                return;
            }
            phase = PH_SHAKE;
        }
        break;
    case PH_SHAKE:
    case PH_CLOSING:
        if (HsWaiting()) {
            HsPoll();
            if (!HsWaiting())
                busy = true;
        }
        if (finishedRun)
            return;
        if (NetRecvBusy()) {
            const unsigned char *p;
            long n;
            if (NetRecvPoll(&p, &n, &err)) {
                busy = true;
                if (err) {
                    netFail(sNetError, err);
                    return;
                }
                if (n == 0) {
                    LogDo("MacTCP: the server closed the connection");
                    serverClosed = true;
                } else {
                    LogDo("MacTCP: received %ld bytes", n);
                    if (rxLen + n <= RX_CAP) {
                        memcpy(rx + rxLen, p, (size_t)n);
                        rxLen += n;
                    }
                    NetRecvStart();
                }
            }
        }
        if (phase == PH_SHAKE || phase == PH_CLOSING)
            processRecords();
        if (finishedRun)
            return;
        /* The close comes after the last record, so the program ends the response only when it
         * has read the records that came before it. */
        if (serverClosed && !closeHandled && !HsWaiting()) {
            {
                closeHandled = true;
                HsServerClosed();
                if (finishedRun)
                    return;
                if (phase == PH_SHAKE)
                    phase = PH_CLOSING;
                stageEnd(ST_RECEIVE);
            }
        }
        if (NetSendBusy()) {
            if (NetSendPoll(&err)) {
                busy = true;
                LogDo("MacTCP: the send finished");
                if (err) {
                    netFail(sNetError, err);
                    return;
                }
                if (sentFinal && stageState[ST_SEND] == 1 && outLen == 0) {
                    stageEnd(ST_SEND);
                    stageBegin(ST_RECEIVE);
                }
            }
        } else if (outLen > 0) {
            busy = true;
            LogDo("MacTCP: TCPSend, %ld bytes", outLen);
            NetSendStart(out, outLen);
            outLen = 0;
        }
        if (phase == PH_CLOSING && !NetSendBusy() && outLen == 0) {
            if (!failed) {
                static Boolean sent;
                if (!sent && !serverClosed) {
                    sent = true;
                    HsSendCloseNotify();
                    return;
                }
                sent = false;
                if (serverClosed)
                    LogDo("the server closed first, so no close_notify is needed");
                LogDo("MacTCP: TCPClose");
                NetClose(false);
                {
                    Str255 s;
                    long show = respLen;
                    if (show > 0)
                        PaneSet(&respPane, respText, show, false);
                    short ok = lengthCheck();
                    say(s, STRINGS, ok == 0 ? sShort : respFull ? sResponseLong : (ok < 0 && !gotCloseNotify) ? sNoClose : sDone);
                    CopyStr(messageLine, s);
                }
                finishRun(true);
                return;
            }
        }
        break;
    default:
        break;
    }
    /* Time with nothing to do goes to the waiting that holds the program up. */
    if (phase != PH_IDLE && !busy && before == phase) {
        Boolean d = HsWaiting(), n = networkPending();
        unsigned long dt = now - lastIdle;
        if (d && n)
            omTotals.bothUs += dt;
        else if (d)
            omTotals.deviceUs += dt;
        else if (n)
            omTotals.networkUs += dt;
    }
    lastIdle = OsNow();
}

/* ------------------------------------------------------------------ events */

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
        }
    } else if (id == menuFile) {
        if (item == 1) {
            ShowWindow(logWin);
            SelectWindow(logWin);
        } else if (item == 2) {
            saveLog(true);
            redraw();
        } else if (item == 4) {
            quit = true;
        }
    }
    HiliteMenu(0);
}

static void click(EventRecord *ev)
{
    WindowPtr w;
    short part = FindWindow(ev->where, &w);
    Point p;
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
    case inGoAway:
        if (TrackGoAway(w, ev->where) && w == logWin)
            HideWindow(logWin);
        break;
    case inContent:
        if (w != FrontWindow()) {
            SelectWindow(w);
            break;
        }
        SetPort(w);
        p = ev->where;
        GlobalToLocal(&p);
        if (w == win) {
            Rect r;
            ControlHandle c;
            SetRect(&r, 62, 7, 330, 29);
            if (PtInRect(p, &r)) {
                TEClick(p, (ev->modifiers & shiftKey) != 0, addrTE);
            } else if (FindControl(p, w, &c) == inButton && c == getButton) {
                if (TrackControl(c, p, NULL))
                    startRun();
            } else {
                PaneClick(&respPane, p);
            }
        } else if (w == logWin) {
            PaneClick(&logPane, p);
        }
        break;
    }
}

static void key(EventRecord *ev)
{
    char c = (char)(ev->message & charCodeMask);
    if (ev->modifiers & cmdKey) {
        menu(MenuKey(c));
        return;
    }
    if (FrontWindow() != win)
        return;
    if (c == '\r' || c == 3) {
        startRun();
        return;
    }
    if (phase != PH_IDLE)
        return;
    SetPort(win);
    TEKey(c, addrTE);
}

static void update(WindowPtr w)
{
    GrafPtr save;
    GetPort(&save);
    SetPort(w);
    BeginUpdate(w);
    if (w == win) {
        drawMain();
    } else {
        EraseRect(&w->portRect);
        PaneDraw(&logPane);
    }
    EndUpdate(w);
    SetPort(save);
}

static void setup(void)
{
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
    bar = GetNewMBar(128);
    SetMenuBar(bar);
    AppendResMenu(GetMenuHandle(menuApple), 'DRVR');
    DrawMenuBar();

    SetRect(&r, 8, 44, 500, 336);
    say(s, STRINGS, sTitle);
    win = NewWindow(NULL, &r, s, true, noGrowDocProc, (WindowPtr)-1, false, 0);
    SetPort(win);
    TextFont(1);
    TextSize(9);
    SetRect(&r, 66, 10, 326, 26);
    addrTE = TENew(&r, &r);
    say(s, STRINGS, sDefaultAddress);
    TESetText((Ptr)s + 1, s[0], addrTE);
    TEActivate(addrTE);
    TESetSelect(0, 32000, addrTE);
    SetRect(&r, 340, 7, 400, 29);
    say(s, STRINGS, sGet);
    getButton = NewControl(win, &r, s, true, 0, 0, 1, pushButProc, 0);
    SetRect(&r, 8, 152, 462, 282);
    PaneNew(&respPane, win, &r, 22, 9);

    SetRect(&r, 236, 176, 508, 338);
    say(s, STRINGS, sLogTitle);
    logWin = NewWindow(NULL, &r, s, true, documentProc, (WindowPtr)-1, true, 0);
    SetPort(logWin);
    SetRect(&r, 4, 4, 296, 164);
    OffsetRect(&r, 0, 0);
    SetRect(&r, 4, 4, 252, 146);
    PaneNew(&logPane, logWin, &r, 22, 9);

    anchorHandle = GetResource('CERT', 128);
    if (anchorHandle)
        HLock(anchorHandle);
    SelectWindow(logWin);
    redraw();
}

int main(void)
{
    EventRecord ev;
    setup();
    LogStart(clockMicros);
    while (!quit) {
        Boolean got = GetNextEvent(everyEvent, &ev);
        if (phase == PH_IDLE)
            TEIdle(addrTE);
        if (!got) {
            SystemTask();
            if (phase != PH_IDLE) {
                step();
                /* Draw only while the program waits for the network, and the log at most every 3 seconds. */
                if (!busy && !HsWaiting() && networkPending()) {
                    unsigned long t0 = OsNow();
                    if (dirty) {
                        dirty = false;
                        redraw();
                    }
                    if (TickCount() - lastDraw > 180) {
                        lastDraw = TickCount();
                        SetPort(logWin);
                        showLog(false);
                    }
                    drawUs += OsNow() - t0;
                    lastIdle = OsNow();
                }
            }
            continue;
        }
        switch (ev.what) {
        case mouseDown:
            click(&ev);
            break;
        case keyDown:
        case autoKey:
            key(&ev);
            break;
        case updateEvt:
            update((WindowPtr)ev.message);
            break;
        case activateEvt: {
            WindowPtr w = (WindowPtr)ev.message;
            Boolean on = (ev.modifiers & activeFlag) != 0;
            if (w == win) {
                if (on)
                    TEActivate(addrTE);
                else
                    TEDeactivate(addrTE);
                PaneActivate(&respPane, on);
            } else if (w == logWin) {
                PaneActivate(&logPane, on);
            }
            break;
        }
        }
    }
    NetShutdown();
    return 0;
}
