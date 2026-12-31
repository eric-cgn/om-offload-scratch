/* The operations TlsBench times, each with a check against a known answer. */
#ifndef OPS_H
#define OPS_H

typedef struct {
	const char *name;     /* what the CSV and the window call it */
	const char *group;    /* "modern", "period" or "both" */
	const char *source;   /* the code that does the work */
	int (*check)(void);   /* 1 when the known answer comes out */
	void (*run)(void);    /* one run of the operation */
} Op;

extern const Op gOps[];
extern const int gOpCount;

/* One term of a handshake's cost: an operation, how many times it runs, and the bytes it works
 * on in all. A term with bytes is charged by the byte from the operation's timing. */
typedef struct {
	const char *handshake;
	const char *op;
	int count;
	long bytes;
	const char *note;
} Term;

extern const Term gTerms[];
extern const int gTermCount;

#endif
