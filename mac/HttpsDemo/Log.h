/*
 * The connection log. The program collects lines in a block of memory of fixed size while the
 * handshake runs, and draws and saves them when it waits for the network or when it is done.
 * Nothing in the log is a secret. This file is portable C, so the host tests can use it.
 */
#ifndef LOG_H
#define LOG_H

#include <stddef.h>

#define LOG_BYTES 28000

/* The program gives the log a clock that counts microseconds. */
typedef unsigned long (*LogClock)(void);

void LogStart(LogClock clock);
/* A line for an Om call. It starts at the left. */
void LogCall(const char *fmt, ...);
/* A line for what the program does in between. It is indented. */
void LogDo(const char *fmt, ...);
/* A line with no time, such as the summary */
void LogPlain(const char *fmt, ...);
/* The log's text so far, and its length */
const char *LogText(size_t *length);
/* How many lines didn't fit */
unsigned long LogDropped(void);
/* Writes the note about dropped lines, once, at the end */
void LogFinish(void);
/* Formats into a buffer, with %s %d %u %x and the l prefix. It gives the length. */
size_t LogFormat(char *out, size_t cap, const char *fmt, ...);

#endif
