/*
 * CopyTest checks the copies between the Mac and a device through the Offload Manager. It queues
 * 200 small copies from the device before one wait, so the manager has to hold the later calls
 * until earlier copies finish. Then it copies 60000 bytes to the device and back, which takes
 * several messages, and checks every byte. It shows each result in a window.
 */

#include <Quickdraw.h>
#include <Fonts.h>
#include <Windows.h>
#include <Menus.h>
#include <TextEdit.h>
#include <Dialogs.h>
#include <Events.h>
#include <OSUtils.h>
#include <Memory.h>
#include "OffloadManager.h"

#define SMALL 200
#define BIG 60000L

static char text[8][100];
static short lineCount;
static WindowPtr win;
static unsigned char small[SMALL][4];
static unsigned char *big, *back;

static short length(const char *s)
{
    short n = 0;
    while (s[n])
        n++;
    return n;
}

static void draw(void)
{
    short i;
    SetPort(win);
    EraseRect(&win->portRect);
    for (i = 0; i < lineCount; i++) {
        MoveTo(8, 14 + i * 12);
        DrawText(text[i], 0, length(text[i]));
    }
}

static void say(const char *a, long n, const char *b)
{
    char *p = text[lineCount];
    char digits[12];
    short d = 0;
    unsigned long u = n < 0 ? -(unsigned long)n : (unsigned long)n;
    while (*a)
        *p++ = *a++;
    if (n != -1000000) {
        if (n < 0)
            *p++ = '-';
        do {
            digits[d++] = '0' + u % 10;
            u /= 10;
        } while (u);
        while (d)
            *p++ = digits[--d];
    }
    while (*b)
        *p++ = *b++;
    *p = 0;
    if (lineCount < 7)
        lineCount++;
    draw();
}

static unsigned char pat(long i)
{
    return (unsigned char)(i * 31 + 7);
}

static void run(void)
{
    short device, i, bad = 0;
    OMContextRef ctx;
    OMStreamRef st;
    OMMem mem, bigMem;
    OSErr err;
    long k;
    unsigned char fill[SMALL * 4];

    err = OMGetPreferredDevice(&device);
    if (err) {
        say("No device. The error was ", err, ".");
        return;
    }
    err = OMOpenContext(device, &ctx);
    if (err == noErr)
        err = OMCreateStream(ctx, &st);
    if (err) {
        say("Setting up failed with error ", err, ".");
        return;
    }
    for (i = 0; i < SMALL * 4; i++)
        fill[i] = pat(i);
    OMMemAlloc(st, SMALL * 4, &mem);
    OMCopyToDevice(st, mem, 0, fill, SMALL * 4);
    for (i = 0; i < SMALL && err == noErr; i++)
        err = OMCopyFromDevice(st, small[i], mem, i * 4L, 4);
    say("Queued 200 small copies out. The result was ", err, ".");
    if (err == noErr)
        err = OMStreamWait(st, 1800);
    say("The wait gave ", err, ".");
    for (i = 0; i < SMALL; i++)
        for (k = 0; k < 4; k++)
            if (small[i][k] != fill[i * 4 + k])
                bad++;
    say("Wrong bytes among the small copies: ", bad, ".");

    big = (unsigned char *)NewPtr(BIG);
    back = (unsigned char *)NewPtr(BIG);
    if (!big || !back) {
        say("Not enough memory.", -1000000, "");
        return;
    }
    for (k = 0; k < BIG; k++)
        big[k] = pat(k * 3);
    err = OMMemAlloc(st, BIG, &bigMem);
    if (err == noErr)
        err = OMCopyToDevice(st, bigMem, 0, big, BIG);
    if (err == noErr)
        err = OMCopyFromDevice(st, back, bigMem, 0, BIG);
    if (err == noErr)
        err = OMStreamWait(st, 1800);
    bad = 0;
    for (k = 0; k < BIG; k++)
        if (back[k] != big[k])
            bad++;
    say("A copy of 60000 bytes each way gave ", err, "");
    say("Wrong bytes in it: ", bad, ".");
    /* A rectangle of 100 rows of 150 bytes, 200 apart on the device and 333 apart here */
    for (k = 0; k < BIG; k++)
        back[k] = 0xAA;
    err = OMCopyFromDevice2D(st, back, 333, bigMem, 7, 200, 150, 100);
    if (err == noErr)
        err = OMStreamWait(st, 1800);
    bad = 0;
    for (k = 0; k < BIG; k++) {
        long row = k / 333, column = k % 333;
        unsigned char right = row < 100 && column < 150 ? big[7 + row * 200 + column] : 0xAA;
        if (back[k] != right)
            bad++;
    }
    say("A copy of a rectangle gave ", err, ".");
    say("Wrong bytes in it or around it: ", bad, ".");
    OMCloseContext(ctx);
    say("Click or press a key to quit.", -1000000, "");
}

int main(void)
{
    Rect r;
    EventRecord ev;

    InitGraf(&qd.thePort);
    InitFonts();
    InitWindows();
    InitMenus();
    TEInit();
    InitDialogs(NULL);
    InitCursor();
    FlushEvents(everyEvent, 0);
    SetRect(&r, 6, 40, 506, 336);
    win = NewWindow(NULL, &r, (ConstStringPtr) "\pCopyTest", true, noGrowDocProc, (WindowPtr)-1,
                    false, 0);
    SetPort(win);
    TextFont(3);
    TextSize(9);
    run();
    for (;;) {
        if (!GetNextEvent(everyEvent, &ev))
            continue;
        if (ev.what == mouseDown || ev.what == keyDown)
            break;
        if (ev.what == updateEvt) {
            BeginUpdate(win);
            draw();
            EndUpdate(win);
        }
    }
    return 0;
}
