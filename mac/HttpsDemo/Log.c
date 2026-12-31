/* The connection log. Log.h describes it. */
#include "Log.h"

#include <stdarg.h>
#include <string.h>

static char buf[LOG_BYTES];
static size_t used;
static unsigned long dropped;
static int finished;
static LogClock clockFn;
static unsigned long startMicros;

#define RESERVE 100 /* Room kept for the note about dropped lines */

typedef struct {
    char *p;
    size_t cap, n;
} Out;

static void ch(Out *o, char c)
{
    if (o->n + 1 < o->cap)
        o->p[o->n] = c;
    o->n++;
}

static void str(Out *o, const char *s)
{
    if (!s)
        s = "(none)";
    while (*s)
        ch(o, *s++);
}

static void num(Out *o, unsigned long v, unsigned base, int minDigits)
{
    char t[12];
    int n = 0;
    do {
        t[n++] = "0123456789abcdef"[v % base];
        v /= base;
    } while (v);
    while (n < minDigits)
        t[n++] = '0';
    while (n)
        ch(o, t[--n]);
}

static void format(Out *o, const char *f, va_list ap)
{
    for (; *f; f++) {
        int lng = 0;
        if (*f != '%') {
            ch(o, *f);
            continue;
        }
        f++;
        if (*f == 'l') {
            lng = 1;
            f++;
        }
        switch (*f) {
        case 's':
            str(o, va_arg(ap, const char *));
            break;
        case 'd': {
            long v = lng ? va_arg(ap, long) : va_arg(ap, int);
            if (v < 0) {
                ch(o, '-');
                num(o, (unsigned long)-v, 10, 1);
            } else {
                num(o, (unsigned long)v, 10, 1);
            }
            break;
        }
        case 'u':
            num(o, lng ? va_arg(ap, unsigned long) : va_arg(ap, unsigned), 10, 1);
            break;
        case 'x':
            num(o, lng ? va_arg(ap, unsigned long) : va_arg(ap, unsigned), 16, 1);
            break;
        case 'c':
            ch(o, (char)va_arg(ap, int));
            break;
        case '%':
            ch(o, '%');
            break;
        case 0:
            return;
        default:
            ch(o, *f);
        }
    }
}

size_t LogFormat(char *out, size_t cap, const char *fmt, ...)
{
    Out o;
    va_list ap;
    o.p = out;
    o.cap = cap;
    o.n = 0;
    va_start(ap, fmt);
    format(&o, fmt, ap);
    va_end(ap);
    if (cap)
        out[o.n < cap ? o.n : cap - 1] = 0;
    return o.n < cap ? o.n : cap - 1;
}

void LogStart(LogClock clock)
{
    clockFn = clock;
    used = 0;
    dropped = 0;
    finished = 0;
    buf[0] = 0;
    startMicros = clock ? clock() : 0;
}

static void line(int stamp, const char *indent, const char *fmt, va_list ap)
{
    char text[400];
    Out o;
    size_t n;
    o.p = text;
    o.cap = sizeof text - 2;
    o.n = 0;
    if (stamp) {
        unsigned long us = clockFn ? clockFn() - startMicros : 0;
        unsigned long ms = us / 1000;
        unsigned long s = ms / 1000;
        if (s < 10)
            ch(&o, ' ');
        if (s < 100)
            ch(&o, ' ');
        num(&o, s, 10, 1);
        ch(&o, '.');
        num(&o, ms % 1000, 10, 3);
        ch(&o, ' ');
    }
    str(&o, indent);
    format(&o, fmt, ap);
    n = o.n < o.cap ? o.n : o.cap - 1;
    text[n++] = '\n';
    if (finished || used + n + RESERVE > LOG_BYTES) {
        dropped++;
        return;
    }
    memcpy(buf + used, text, n);
    used += n;
    buf[used] = 0;
}

void LogCall(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    line(1, "", fmt, ap);
    va_end(ap);
}

void LogDo(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    line(1, "    ", fmt, ap);
    va_end(ap);
}

void LogPlain(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    line(0, "", fmt, ap);
    va_end(ap);
}

void LogFinish(void)
{
    if (dropped && !finished) {
        char text[100];
        size_t n = LogFormat(text, sizeof text, "The log was full, so %lu lines were left out.\n", dropped);
        memcpy(buf + used, text, n);
        used += n;
        buf[used] = 0;
    }
    finished = 1;
}

const char *LogText(size_t *length)
{
    *length = used;
    return buf;
}

unsigned long LogDropped(void)
{
    return dropped;
}
