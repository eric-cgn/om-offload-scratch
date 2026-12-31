/* TlsBench times the cryptography of two TLS handshakes on a 68000 Mac, with no Offload device.
 * It checks each operation against a known answer, times it with TickCount, shows the progress
 * in a window and writes the results to TlsBench.csv in the folder it runs from.
 *
 * The 68000 gets its best fair showing. fetch.sh applies patches/bearssl-mul16.sh to BearSSL,
 * which turns the 16-bit by 16-bit products into one mulu.w each instead of a call to the
 * 32-bit routine __mulsi3. It changes no algorithm. SHA-256 is Sha256.c from OmBench, the same
 * code that OmBench times. Each library has the optimization flags that were fastest in a trial
 * of -O2, -O3 and -O3 -funroll-loops, and CMakeLists.txt records them. */

#include <stdio.h>
#include <string.h>

#include <Dialogs.h>
#include <Events.h>
#include <Files.h>
#include <Fonts.h>
#include <Memory.h>
#include <Menus.h>
#include <OSUtils.h>
#include <Quickdraw.h>
#include <TextEdit.h>
#include <Windows.h>

#include "Ops.h"

/* A tick of the Mac Plus's clock is 1/60.147 s, which is 16626 microseconds */
#define TICK_US 16626L
/* The stack the operations need. ML-KEM-768 is the hungry one. */
#define STACK_EXTRA (96L * 1024)

#define MAX_LINES 24
static char gLines[MAX_LINES][80];
static int gLineCount;
static char gStatus[80];
static WindowPtr gWin;

/* The results, for the CSV */
typedef struct {
	int checked;      /* 1 when the known answer came out */
	long runs;
	long ticks;
	long us;          /* microseconds for one run */
} Result;

static Result gResults[64];
static char gCsv[12000];
#include <stdlib.h>

static void draw(void) {
	int i;
	Rect r;
	SetPort(gWin);
	r = gWin->portRect;
	EraseRect(&r);
	TextFont(4); /* Monaco */
	TextSize(9);
	for (i = 0; i < gLineCount; i++) {
		MoveTo(6, 12 + 11 * i);
		DrawText(gLines[i], 0, (short)strlen(gLines[i]));
	}
	MoveTo(6, 12 + 11 * MAX_LINES + 6);
	DrawText(gStatus, 0, (short)strlen(gStatus));
}

static void addLine(const char *s) {
	int i;
	if (gLineCount == MAX_LINES) {
		for (i = 1; i < MAX_LINES; i++) {
			strcpy(gLines[i - 1], gLines[i]);
		}
		gLineCount--;
	}
	strncpy(gLines[gLineCount], s, 79);
	gLines[gLineCount][79] = 0;
	gLineCount++;
}

static void status(const char *s) {
	strncpy(gStatus, s, 79);
	gStatus[79] = 0;
	draw();
}

/* Lets other things run, such as a mouse click on the window, between two runs */
static void pump(void) {
	EventRecord e;
	if (GetNextEvent(updateMask | activMask, &e) && e.what == updateEvt) {
		BeginUpdate(gWin);
		draw();
		EndUpdate(gWin);
	}
}

/* Writes the CSV text to TlsBench.csv in the current folder */
static void writeCsv(const char *text) {
	short ref;
	long n = (long)strlen(text);
	Create("\pTlsBench.csv", 0, 'ttxt', 'TEXT');
	if (FSOpen("\pTlsBench.csv", 0, &ref) != noErr) {
		return;
	}
	SetEOF(ref, 0);
	FSWrite(ref, &n, text);
	FSClose(ref);
}

/* Runs an operation once to see how long it takes, then enough times to get a stable figure.
 * An operation that takes two seconds or more is timed from that one run. */
static void measure(const Op *op, Result *r) {
	long n = 1, ticks, i;
	unsigned long start;
	char buf[80];

	sprintf(buf, "%s: run 1", op->name);
	status(buf);
	start = TickCount();
	op->run();
	ticks = (long)(TickCount() - start);
	if (ticks < 120) {
		/* Aim for about four seconds in all */
		n = ticks == 0 ? 64 : 240 / ticks + 1;
		for (;;) {
			sprintf(buf, "%s: %ld runs", op->name, n);
			status(buf);
			start = TickCount();
			for (i = 0; i < n; i++) {
				op->run();
			}
			ticks = (long)(TickCount() - start);
			pump();
			if (ticks >= 120 || n >= 1000000L) {
				break;
			}
			n = ticks == 0 ? n * 16 : n * (240 / ticks + 1);
		}
	}
	r->runs = n;
	r->ticks = ticks;
	r->us = ticks * TICK_US / n;
}

static void fmtTime(char *out, long us) {
	if (us >= 1000000L) {
		sprintf(out, "%ld.%03ld s", us / 1000000L, (us % 1000000L) / 1000);
	} else if (us >= 1000) {
		sprintf(out, "%ld.%01ld ms", us / 1000, (us % 1000) / 100);
	} else {
		sprintf(out, "%ld us", us);
	}
}

/* The time of an operation, or the faster of two ways to do it. Names that end in (m15) and
 * (ctmul32) have a twin that ends in (i15). */
static long timeOf(const char *name, const char **used) {
	char twin[80];
	char *p;
	int i, best = -1, other = -1;
	for (i = 0; i < gOpCount; i++) {
		if (strcmp(gOps[i].name, name) == 0) {
			best = i;
		}
	}
	strncpy(twin, name, 79);
	twin[79] = 0;
	p = strstr(twin, "(m15)");
	if (!p) {
		p = strstr(twin, "(ctmul32)");
	}
	if (p) {
		strcpy(p, "(i15)");
		for (i = 0; i < gOpCount; i++) {
			if (strcmp(gOps[i].name, twin) == 0) {
				other = i;
			}
		}
	}
	if (best < 0) {
		*used = name;
		return -1;
	}
	if (other >= 0 && gResults[other].checked && gResults[other].us < gResults[best].us) {
		best = other;
	}
	*used = gOps[best].name;
	return gResults[best].checked ? gResults[best].us : -1;
}

static void buildCsv(int upTo) {
	int i;
	char line[240], t[40];
	long total[2], us;
	const char *used;
	const char *names[2] = { "tls13", "tls10" };
	int h;

	strcpy(gCsv, "section,name,group,source,checked,runs,ticks,microseconds_per_run\r");
	for (i = 0; i < upTo && i < gOpCount; i++) {
		if (!gOps[i].run) {
			continue;
		}
		sprintf(line, "op,\"%s\",%s,\"%s\",%s,%ld,%ld,%ld\r", gOps[i].name, gOps[i].group, gOps[i].source,
			gResults[i].checked ? "ok" : "FAIL", gResults[i].runs, gResults[i].ticks, gResults[i].us);
		strcat(gCsv, line);
	}
	if (upTo < gOpCount) {
		return;
	}
	strcat(gCsv, "section,handshake,operation,count,bytes,microseconds,note\r");
	for (h = 0; h < 2; h++) {
		total[h] = 0;
		for (i = 0; i < gTermCount; i++) {
			if (strcmp(gTerms[i].handshake, names[h]) != 0) {
				continue;
			}
			us = timeOf(gTerms[i].op, &used);
			if (us < 0) {
				sprintf(line, "term,%s,\"%s\",%d,%ld,,\"no result\"\r", names[h], gTerms[i].op,
					gTerms[i].count, gTerms[i].bytes);
			} else {
				/* An operation with a size is charged by the byte from its 1K time, which is a
				 * little high because it includes the setup and the last block */
				long cost = gTerms[i].count * us;
				if (gTerms[i].bytes > 0) {
					cost += us * gTerms[i].bytes / 1024;
				}
				total[h] += cost;
				sprintf(line, "term,%s,\"%s\",%d,%ld,%ld,\"%s\"\r", names[h], used, gTerms[i].count,
					gTerms[i].bytes, cost, gTerms[i].note);
			}
			strcat(gCsv, line);
		}
		sprintf(line, "total,%s,,,,%ld,\"the crypto of one full handshake\"\r", names[h], total[h]);
		strcat(gCsv, line);
		fmtTime(t, total[h]);
	}
}

static void showTotals(void) {
	char line[80], t[40];
	const char *names[2] = { "TLS 1.3 handshake", "TLS 1.0 handshake" };
	const char *keys[2] = { "total,tls13", "total,tls10" };
	int h;
	char *p;
	long us;
	for (h = 0; h < 2; h++) {
		p = strstr(gCsv, keys[h]);
		if (!p) {
			continue;
		}
		p = strstr(p, ",,,,");
		us = p ? atol(p + 4) : 0;
		fmtTime(t, us);
		sprintf(line, "%s: %s", names[h], t);
		addLine(line);
	}
}

int main(void) {
	Rect r;
	int i;
	char line[80], t[40];
	EventRecord e;

	SetApplLimit(*(Ptr *)0x0130 - STACK_EXTRA); /* ApplLimit is a low-memory global */
	MaxApplZone();
	InitGraf(&qd.thePort);
	InitFonts();
	InitWindows();
	InitMenus();
	TEInit();
	InitDialogs(0);
	InitCursor();

	SetRect(&r, 4, 40, 508, 338);
	gWin = NewWindow(0, &r, "\pTlsBench", true, noGrowDocProc, (WindowPtr)-1, false, 0);
	SetPort(gWin);
	addLine("TlsBench: the crypto of two TLS handshakes on a 68000, with no Offload device");
	status("Starting");

	for (i = 0; i < gOpCount; i++) {
		const Op *op = &gOps[i];
		Result *res = &gResults[i];
		res->checked = op->check();
		if (!op->run) {
			continue;
		}
		if (!res->checked) {
			sprintf(line, "%s: WRONG ANSWER, not timed", op->name);
			addLine(line);
			buildCsv(i + 1);
			writeCsv(gCsv);
			continue;
		}
		measure(op, res);
		fmtTime(t, res->us);
		sprintf(line, "%-34s %s", op->name, t);
		addLine(line);
		buildCsv(i + 1);
		writeCsv(gCsv);
	}
	buildCsv(gOpCount);
	writeCsv(gCsv);
	showTotals();
	addLine("Done. The results are in TlsBench.csv. Click to quit.");
	status("Done");
	for (;;) {
		if (GetNextEvent(everyEvent, &e)) {
			if (e.what == mouseDown) {
				break;
			}
			if (e.what == updateEvt) {
				BeginUpdate(gWin);
				draw();
				EndUpdate(gWin);
			}
		}
	}
	return 0;
}
