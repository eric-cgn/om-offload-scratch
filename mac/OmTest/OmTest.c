/*
 * OmTest finds an Offload device on the SCSI bus and checks what the interface promises. It
 * hashes with device memory, checks that a failed step drops the steps behind it, that streams
 * meet at an event, that contexts stay apart and that the driver sends again what a full device
 * refused. Then it times a 1 MB hash and plain copies, polled and blind, and counts the SCSI
 * commands that a 64K hash takes. It shows each result in a window.
 *
 * The program takes the blind size from INQUIRY and the SEND and RECEIVE limits from device
 * info, so the same program runs against any device setting.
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
#include "Om.h"
#include "OMBuiltins.h"
#include "FaultKernel.h"

#define MAX_LINES 31
#define LINE_LEN 100
#define MB (1024L * 1024)
#define BUF 16384L
#define WAIT_TICKS 3600

static char lines[MAX_LINES][LINE_LEN];
static short line_count;
static char *cur = lines[0];
static WindowPtr win;
static short checks, passed;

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
    for (i = 0; i <= line_count; i++) {
        MoveTo(8, 10 + i * 9);
        DrawText(lines[i], 0, length(lines[i]));
    }
}

static void put(const char *s)
{
    while (*s && cur < lines[line_count] + LINE_LEN - 1)
        *cur++ = *s++;
    *cur = 0;
}

static void put_num(long n)
{
    char buf[12];
    char *p = buf + sizeof buf;
    unsigned long u = n < 0 ? -(unsigned long)n : (unsigned long)n;
    *--p = 0;
    do {
        *--p = '0' + u % 10;
        u /= 10;
    } while (u);
    if (n < 0)
        *--p = '-';
    put(p);
}

static void put_text(const unsigned char *s, short len)
{
    char buf[2] = {0, 0};
    while (len-- > 0) {
        buf[0] = (*s >= 32 && *s < 127) ? *s : '?';
        put(buf);
        s++;
    }
}

static void end_line(void)
{
    if (line_count < MAX_LINES - 1)
        line_count++;
    cur = lines[line_count];
    *cur = 0;
    draw();
}

static void say(const char *s)
{
    put(s);
    end_line();
}

/* Counts one check and gives its result back */
static Boolean check(Boolean ok)
{
    checks++;
    if (ok)
        passed++;
    return ok;
}

/* Counts a check and says how it went in one line */
static void verdict(const char *what, Boolean ok, OSErr err)
{
    put(what);
    if (check(ok))
        say(": ok");
    else {
        put(": FAILED, error ");
        put_num(err);
        end_line();
    }
}

static Boolean same(const unsigned char *a, const unsigned char *b, long len)
{
    while (len-- > 0)
        if (*a++ != *b++)
            return false;
    return true;
}

static const unsigned char abc_digest[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
static const char two_block[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
static const unsigned char two_block_digest[32] = {
    0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
    0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1};
/* The digests of the messages whose byte i is (i * 31 + 7) mod 256, from Python's hashlib */
static const unsigned char mb_digest[32] = {
    0x06, 0xb7, 0xbb, 0xfb, 0x78, 0x24, 0xaa, 0x03, 0x38, 0x20, 0x51, 0x69, 0x16, 0x30, 0xeb, 0x26,
    0xde, 0x85, 0x10, 0x2d, 0x1b, 0x08, 0xa8, 0x1e, 0x90, 0x7e, 0xc0, 0x74, 0x4c, 0xd8, 0xa2, 0x86};
static const unsigned char k64_digest[32] = {
    0xef, 0x46, 0x36, 0x92, 0x81, 0x61, 0x80, 0x8e, 0x87, 0x03, 0x5f, 0xa5, 0x19, 0x83, 0x82, 0x16,
    0x77, 0x52, 0x7c, 0xcd, 0x96, 0x61, 0x99, 0x1c, 0x5d, 0x01, 0x26, 0xa7, 0x78, 0xb2, 0x26, 0x8a};

static unsigned char chunk[BUF];
static unsigned char back[BUF];

/* Queues the steps that hash `len` bytes of `data` through a device buffer of `bufSize`, and
 * the read of the digest into `digest`. It doesn't wait. */
static OSErr hash_steps(OMContext *ctx, unsigned long s, const unsigned char *data, long len,
                        long total, long bufSize, unsigned char *digest)
{
    OMMem buf, out, state;
    OMSha256UpdateArgs update;
    OMSha256FinalArgs final;
    long done = 0, n;
    OSErr err;

    err = OMMemAlloc(ctx, s, bufSize, &buf);
    if (!err)
        err = OMMemAlloc(ctx, s, 32, &out);
    if (!err)
        err = OMLaunchBuiltin(ctx, s, "hash.sha256.init", NULL, 0, &state);
    update.state = state;
    update.data = buf;
    update.offset = 0;
    while (!err && done < total) {
        n = total - done > bufSize ? bufSize : total - done;
        err = OMCopyToDevice(ctx, s, buf, 0, data, n);
        update.length = n;
        if (!err)
            err = OMLaunchBuiltin(ctx, s, "hash.sha256.update", &update, sizeof update, NULL);
        done += n;
        (void)len;
    }
    final.state = state;
    final.out = out;
    final.offset = 0;
    if (!err)
        err = OMLaunchBuiltin(ctx, s, "hash.sha256.final", &final, sizeof final, NULL);
    if (!err)
        err = OMCopyFromDevice(ctx, s, digest, out, 0, 32);
    return err;
}

/* Waits for a stream and gives the error of the first step that failed, or the wait's own */
static OSErr settle(OMContext *ctx, unsigned long s, unsigned long *step)
{
    OSErr stepError;
    unsigned long st;
    OSErr err = OMStreamWait(ctx, s, WAIT_TICKS, &stepError, &st);
    if (step)
        *step = st;
    return err ? err : stepError;
}

static OSErr hash_bytes(OMContext *ctx, unsigned long s, const void *data, long len,
                        unsigned char *digest)
{
    OSErr err = hash_steps(ctx, s, data, len, len, len, digest);
    OSErr w = settle(ctx, s, NULL);
    return err ? err : w;
}

/* Reads from device memory and waits */
static OSErr read_back(OMContext *ctx, unsigned long s, void *dst, OMMem m, long offset, long len)
{
    OSErr err = OMCopyFromDevice(ctx, s, dst, m, offset, len);
    OSErr w = settle(ctx, s, NULL);
    return err ? err : w;
}

static void fill_pattern(unsigned char *p, long len)
{
    long i;
    for (i = 0; i < len; i++)
        p[i] = (unsigned char)(i * 31 + 7);
}

static void hash_vectors(OMContext *ctx, unsigned long s)
{
    unsigned char d[32];
    OSErr err = hash_bytes(ctx, s, "abc", 3, d);
    verdict("SHA-256 of abc", err == noErr && same(d, abc_digest, 32), err);
    err = hash_bytes(ctx, s, two_block, 56, d);
    verdict("SHA-256 of the 56-byte FIPS message", err == noErr && same(d, two_block_digest, 32),
            err);
}

/* A step that fails drops the steps behind it, and the stream works again after the wait */
static void failed_step(OMContext *ctx, unsigned long s)
{
    OMMem a, b, c;
    unsigned long bad, keep, step = 0;
    unsigned char x = 7, back1 = 0;
    OSErr err, e1;

    OMMemAlloc(ctx, s, 16, &a);
    /* Memory 9999 is not bound, so this write fails. */
    OMCopyToDevice(ctx, s, 9999, 0, &x, 1);
    bad = OMLastRequest;
    OMMemAlloc(ctx, s, 16, &b);
    err = settle(ctx, s, &step);
    verdict("A write to unbound memory fails its step", err == omErrBadMem && step == bad, err);
    /* The alloc behind the failure never ran, so memory b is still unbound. */
    e1 = read_back(ctx, s, &back1, b, 0, 1);
    verdict("The step after it was dropped", e1 == omErrBadMem, e1);
    OMMemAlloc(ctx, s, 16, &c);
    err = settle(ctx, s, NULL);
    verdict("The stream works again after the wait", err == noErr, err);
    /* A handle that is in use can't be named again. */
    keep = ctx->nextMem;
    ctx->nextMem = a;
    OMMemAlloc(ctx, s, 16, &c);
    ctx->nextMem = keep;
    err = settle(ctx, s, NULL);
    verdict("A handle that is in use is refused", err == omErrBadMem, err);
}

/* Two streams meet at an event: b can't start its step until a's work is done. */
static void events(OMContext *ctx, unsigned long a, unsigned long b)
{
    unsigned char d[32];
    unsigned long ev, hi, lo, step;
    Boolean happened = false;
    OMMem m;
    OSErr err;

    err = hash_steps(ctx, a, chunk, BUF, BUF, BUF, d);
    if (!err)
        err = OMEventRecord(ctx, a, &ev);
    if (!err)
        err = OMStreamWaitEvent(ctx, b, ev);
    if (!err)
        err = OMMemAlloc(ctx, b, 64, &m);
    if (!err)
        err = settle(ctx, b, &step);
    if (!err)
        err = settle(ctx, a, &step);
    if (!err)
        err = OMEventQuery(ctx, ev, &happened, &hi, &lo);
    verdict("A stream waits for another stream's event", err == noErr && happened && (hi || lo),
            err);
    if (!err)
        err = OMEventFree(ctx, ev);
    if (!err)
        err = OMEventQuery(ctx, ev, &happened, &hi, &lo);
    verdict("A freed event is gone for the program", err == omErrBadEvent, err);
    err = noErr;
    /* The memory b allocated after the wait is bound. */
    if (!err)
        err = read_back(ctx, b, back, m, 0, 4);
    verdict("The step after the wait ran", err == noErr, err);
}

static void two_contexts(OMDevice *dev, OMContext *c1, unsigned long s1)
{
    OMContext c2;
    unsigned long s2;
    OMMem m1, m2, extra;
    unsigned char r[4];
    OSErr err = OMOpenContext(dev, &c2);
    if (!err)
        err = OMCreateStream(&c2, &s2);
    if (err) {
        verdict("A second context", false, err);
        return;
    }
    /* Both name the same handle number. */
    c2.nextMem = c1->nextMem;
    OMMemAlloc(c1, s1, 8, &m1);
    OMMemAlloc(&c2, s2, 8, &m2);
    OMCopyToDevice(c1, s1, m1, 0, "one!", 4);
    OMCopyToDevice(&c2, s2, m2, 0, "two!", 4);
    OMMemAlloc(c1, s1, 8, &extra);
    err = read_back(c1, s1, r, m1, 0, 4);
    verdict("Two contexts name the same handle", err == noErr && m1 == m2 && same(r, (const unsigned char *)"one!", 4), err);
    err = read_back(&c2, s2, r, m2, 0, 4);
    verdict("Each keeps its own memory", err == noErr && same(r, (const unsigned char *)"two!", 4), err);
    err = read_back(&c2, s2, r, extra, 0, 1);
    verdict("A handle only the first has is no memory in the second", err == omErrBadMem, err);
    OMCloseContext(&c2);
    err = read_back(c1, s1, r, m1, 0, 4);
    verdict("Closing one leaves the other's memory", err == noErr && same(r, (const unsigned char *)"one!", 4), err);
}

/* The device runs out of room in the middle of a SEND, and the driver sends the rest again. */
static void out_of_room(OMDevice *dev, OMContext *ctx, unsigned long s)
{
    OMDeviceInfo info;
    OMMem big;
    unsigned char w[400];
    long i, bad = 0;
    short stage = 1;
    OSErr err = OMGetDeviceInfo(dev, &info);
    if (!err)
        err = OMMemAlloc(ctx, s, info.memoryFree - 4000, &big);
    if (!err)
        err = settle(ctx, s, NULL);
    stage = 2;
    for (i = 0; i < 12 && !err; i++) {
        long j;
        for (j = 0; j < 400; j++)
            w[j] = (unsigned char)(i + 1);
        err = OMCopyToDevice(ctx, s, big, i * 400, w, 400);
    }
    stage = 3;
    if (!err)
        err = settle(ctx, s, NULL);
    stage = 4;
    for (i = 0; i < 12 && !err; i++) {
        err = read_back(ctx, s, w, big, i * 400, 400);
        if (!err && (w[0] != i + 1 || w[399] != i + 1))
            bad++;
    }
    put("Writes after the device ran full (stage ");
    put_num(stage);
    put(")");
    verdict(" all landed once", err == noErr && bad == 0, err);
    if (!err)
        OMMemFree(ctx, s, big);
    settle(ctx, s, NULL);
}

/* A module loads in pieces of any size */
static void pieces(OMContext *ctx)
{
    unsigned long module, fn;
    OSErr err;
    OMLoadPiece = 50;
    err = OMLoadModule(ctx, faultKernel, sizeof faultKernel, &module);
    OMLoadPiece = 4000;
    if (!err)
        err = OMGetFunction(ctx, module, (ConstStringPtr) "\pfault", &fn);
    verdict("A module loads in 50-byte pieces", err == noErr && fn != 0, err);
}

static void fault(OMContext *ctx, unsigned long s)
{
    unsigned long module, fn, step, req;
    OSErr err = OMLoadModule(ctx, faultKernel, sizeof faultKernel, &module);
    if (!err)
        err = OMGetFunction(ctx, module, (ConstStringPtr) "\pfault", &fn);
    if (!err)
        err = OMLaunch(ctx, s, fn, NULL, 0, NULL);
    req = OMLastRequest;
    if (!err)
        err = settle(ctx, s, &step);
    verdict("A kernel that faults fails its step", err == omErrKernelFault && step == req, err);
}

static void refusals(OMContext *ctx, unsigned long s)
{
    unsigned char big[OM_MAX_ARGS + 1];
    OSErr err = OMLaunchBuiltin(ctx, s, "hash.sha512", NULL, 0, NULL);
    verdict("An unknown built-in is not found", err == omErrNotFound, err);
    err = OMLaunchBuiltin(ctx, s, "mem.copy", big, OM_MAX_ARGS + 1, NULL);
    verdict("A launch of 4097 bytes of arguments is too big", err == omErrTooBig, err);
}

/* Hashes 1 MB with a device buffer and one wait at the end, and says how long it took. */
static void time_hash(OMContext *ctx, unsigned long s, const char *how)
{
    unsigned char d[32];
    unsigned long start, ticks;
    unsigned long commands = OMScsiCommands;
    OSErr err;

    fill_pattern(chunk, BUF);
    start = TickCount();
    err = hash_steps(ctx, s, chunk, BUF, MB, BUF, d);
    if (!err)
        err = settle(ctx, s, NULL);
    ticks = TickCount() - start;
    put("1 MB hash, ");
    put(how);
    put(": ");
    if (err == noErr && same(d, mb_digest, 32)) {
        checks++;
        passed++;
        put_num(ticks * 100 / 60);
        put(" cs, ");
        put_num(MB * 60 / (ticks ? ticks : 1));
        put(" B/s, ");
        put_num(OMScsiCommands - commands);
        say(" cmds");
    } else {
        checks++;
        put("FAILED, error ");
        put_num(err);
        end_line();
    }
}

/* Plain copies with no computing, 256K each way through one device buffer */
static void time_copy(OMContext *ctx, unsigned long s, const char *how)
{
    OMMem m;
    unsigned long start, ticks;
    long i, bad = 0;
    OSErr err;

    fill_pattern(chunk, BUF);
    err = OMMemAlloc(ctx, s, BUF, &m);
    if (!err)
        err = settle(ctx, s, NULL);
    start = TickCount();
    for (i = 0; i < 16 && !err; i++)
        err = OMCopyToDevice(ctx, s, m, 0, chunk, BUF);
    if (!err)
        err = settle(ctx, s, NULL);
    ticks = TickCount() - start;
    put("256K to device, ");
    put(how);
    put(": ");
    checks++;
    if (!err) {
        passed++;
        put_num(262144L * 60 / (ticks ? ticks : 1));
        say(" B/s");
    } else {
        put("FAILED ");
        put_num(err);
        end_line();
    }
    start = TickCount();
    for (i = 0; i < 16 && !err; i++) {
        err = read_back(ctx, s, back, m, 0, BUF);
        if (!err && !same(back, chunk, BUF))
            bad++;
    }
    ticks = TickCount() - start;
    put("256K from device, ");
    put(how);
    put(": ");
    checks++;
    if (!err && !bad) {
        passed++;
        put_num(262144L * 60 / (ticks ? ticks : 1));
        say(" B/s");
    } else {
        put("FAILED ");
        put_num(err);
        end_line();
    }
    OMMemFree(ctx, s, m);
    settle(ctx, s, NULL);
}

/* How many SCSI commands a 64K hash takes with this device's sizes */
static void count_commands(OMContext *ctx, unsigned long s)
{
    unsigned char d[32];
    unsigned long before;
    OSErr err;
    fill_pattern(chunk, BUF);
    before = OMScsiCommands;
    err = hash_steps(ctx, s, chunk, BUF, 65536L, BUF, d);
    if (!err)
        err = settle(ctx, s, NULL);
    checks++;
    put("64K hash: ");
    if (!err && same(d, k64_digest, 32)) {
        passed++;
        put_num(OMScsiCommands - before);
        say(" SCSI commands");
    } else {
        put("FAILED ");
        put_num(err);
        end_line();
    }
}

static void run(OMDevice *dev, unsigned short blind)
{
    OMDeviceInfo info;
    OMContext ctx;
    unsigned long count = 0, version, s, s2;
    unsigned char name[256], schema[256];
    long i;
    Boolean listed = false;
    OSErr err;

    err = OMGetDeviceInfo(dev, &info);
    if (!check(err == noErr)) {
        put("Device info failed with error ");
        put_num(err);
        say(".");
        return;
    }
    put("Runtime ");
    put_num(info.runtimeVersion >> 8);
    put(".");
    put_num(info.runtimeVersion & 0xFF);
    put(", ");
    put_text(info.name + 1, info.name[0]);
    put(", ");
    put_num(info.memoryTotal / 1024);
    say("K");
    put("SEND ");
    put_num(info.maxSend);
    put(", RECEIVE ");
    put_num(info.maxReceive);
    put(", blind block ");
    put_num(blind);
    say(blind ? "" : " (polled only)");

    for (i = 0; OMGetBuiltin(dev, i, &count, name, &version, schema) == noErr; i++)
        if (name[0] == 18 && same(name + 1, (const unsigned char *)"hash.sha256.update", 18)) {
            listed = true;
            break;
        }
    put("It lists ");
    put_num(count);
    put(" built-ins");
    verdict(", including hash.sha256.update", listed && count >= 6, 0);

    err = OMOpenContext(dev, &ctx);
    if (err == noErr)
        err = OMCreateStream(&ctx, &s);
    if (err == noErr)
        err = OMCreateStream(&ctx, &s2);
    if (!check(err == noErr)) {
        put("Opening a context failed with error ");
        put_num(err);
        say(".");
        return;
    }
    hash_vectors(&ctx, s);
    refusals(&ctx, s);
    failed_step(&ctx, s);
    fill_pattern(chunk, BUF);
    events(&ctx, s, s2);
    two_contexts(dev, &ctx, s);
    pieces(&ctx);
    fault(&ctx, s);
    out_of_room(dev, &ctx, s);

    OMBlockSize = 0;
    time_copy(&ctx, s, "polled");
    time_hash(&ctx, s, "polled");
    if (blind) {
        OMBlockSize = blind;
        time_copy(&ctx, s, "blind");
        time_hash(&ctx, s, "blind");
    }
    count_commands(&ctx, s);
    OMCloseContext(&ctx);
}

static void scan(void)
{
    static unsigned char inq[44];
    OMDevice dev;
    short id, got;
    unsigned short blind = 0;
    OSErr err;

    for (id = 0; id <= 6; id++) {
        got = OMScsiInquiry(id, inq, sizeof inq);
        if (got >= 0 && OMScsiIsOffload(inq, got))
            break;
    }
    if (id > 6) {
        say("OmTest found no Offload device.");
    } else {
        blind = (inq[42] << 8) | inq[43];
        put("OmTest found an Offload device at ID ");
        put_num(id);
        say(".");
        err = OMOpenDevice(&dev, id, blind);
        if (err) {
            put("Opening the device failed with error ");
            put_num(err);
            say(".");
        } else {
            run(&dev, blind);
            OMCloseDevice(&dev);
        }
        put_num(passed);
        put(" of ");
        put_num(checks);
        say(" checks passed.");
    }
    put("Click or press a key to quit.");
    draw();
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
    win = NewWindow(NULL, &r, (ConstStringPtr)"\pOmTest", true, noGrowDocProc, (WindowPtr)-1,
                    false, 0);
    SetPort(win);
    TextFont(3); /* Geneva */
    TextSize(9);

    scan();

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
