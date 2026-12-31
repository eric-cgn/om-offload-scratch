#include <Resources.h>
#include "Text.h"

void CopyStr(StringPtr to, ConstStringPtr from)
{
    short i;
    for (i = 0; i <= from[0]; i++)
        to[i] = from[i];
}

void GetStr(short id, short index, StringPtr out)
{
    Handle h = GetResource('STR#', id);
    unsigned char *p;
    short n, i;
    out[0] = 0;
    if (!h || !*h)
        return;
    p = (unsigned char *)*h;
    n = (p[0] << 8) | p[1];
    if (index < 1 || index > n)
        return;
    p += 2;
    for (i = 1; i < index; i++)
        p += 1 + p[0];
    CopyStr(out, p);
}

void Append(StringPtr s, ConstStringPtr t)
{
    short i;
    for (i = 1; i <= t[0] && s[0] < 255; i++)
        s[++s[0]] = t[i];
}

void AppendChar(StringPtr s, char c)
{
    if (s[0] < 255)
        s[++s[0]] = c;
}

void Fill(StringPtr s, ConstStringPtr a0, ConstStringPtr a1, ConstStringPtr a2,
          ConstStringPtr a3)
{
    Str255 out;
    ConstStringPtr args[4];
    short i;
    args[0] = a0;
    args[1] = a1;
    args[2] = a2;
    args[3] = a3;
    out[0] = 0;
    for (i = 1; i <= s[0]; i++) {
        if (s[i] == '^' && i < s[0] && s[i + 1] >= '0' && s[i + 1] <= '3') {
            ConstStringPtr a = args[s[i + 1] - '0'];
            if (a)
                Append(out, a);
            i++;
        } else {
            AppendChar(out, s[i]);
        }
    }
    CopyStr(s, out);
}

void NumStr(long n, StringPtr out)
{
    char buf[12];
    char *p = buf + sizeof buf;
    unsigned long u = n < 0 ? -(unsigned long)n : (unsigned long)n;
    short len = 0;
    do {
        *--p = '0' + u % 10;
        u /= 10;
        len++;
    } while (u);
    if (n < 0) {
        *--p = '-';
        len++;
    }
    out[0] = len;
    for (n = 0; n < len; n++)
        out[1 + n] = p[n];
}

void KStr(unsigned long bytes, StringPtr out)
{
    NumStr((bytes + 1023) / 1024, out);
}

void CodeStr(unsigned long code, StringPtr out)
{
    out[0] = 4;
    out[1] = code >> 24;
    out[2] = code >> 16;
    out[3] = code >> 8;
    out[4] = code;
}

void VersionStr(unsigned long v, StringPtr out)
{
    Str15 minor;
    NumStr((v >> 8) & 0xFF, out);
    AppendChar(out, '.');
    NumStr(v & 0xFF, minor);
    Append(out, minor);
}
