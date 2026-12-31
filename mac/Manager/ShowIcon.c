/*
 * Shows the manager's icon along the bottom of the screen at startup, the way ShowINIT does.
 * Extensions share two words of low memory to find the next free place. 0x92C holds the
 * horizontal position, and 0x92E holds a check value made from it.
 */

#include <Quickdraw.h>
#include <Memory.h>
#include "Manager.h"

#define LMIconH (*(short *)0x92C)
#define LMIconCheck (*(short *)0x92E)

static short check(short h)
{
    unsigned short u = h;
    return (short)(((u << 1) | (u >> 15)) ^ 0x1021);
}

/* QuickDraw keeps its globals below the address in A5, so the icon is drawn in a small A5
 * world of its own while the system's is put aside. */
typedef struct {
    QDGlobals qd;
    long a5;
} World;

void ShowIcon(Handle icn)
{
    World w;
    GrafPort port;
    BitMap bits;
    Rect src, dst;
    long saved;
    short h;

    HLock(icn);
    __asm__ volatile("move.l %%a5,%0\n\tmove.l %1,%%a5" : "=&d"(saved) : "a"(&w.a5) : "memory");
    InitGraf(&w.qd.thePort);
    OpenPort(&port);

    h = LMIconH;
    if (LMIconCheck != check(h))
        h = 8;
    SetRect(&src, 0, 0, 32, 32);
    dst.left = h;
    dst.top = port.portRect.bottom - 40;
    dst.right = dst.left + 32;
    dst.bottom = dst.top + 32;
    bits.rowBytes = 4;
    bits.bounds = src;
    bits.baseAddr = *icn + 128;
    CopyBits(&bits, &port.portBits, &src, &dst, srcBic, NULL);
    bits.baseAddr = *icn;
    CopyBits(&bits, &port.portBits, &src, &dst, srcOr, NULL);
    h += 40;
    LMIconH = h;
    LMIconCheck = check(h);

    ClosePort(&port);
    __asm__ volatile("move.l %0,%%a5" : : "d"(saved) : "memory");
    HUnlock(icn);
}
