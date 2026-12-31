/*
 * MacTCP for the HTTPS demo, with asynchronous calls. Each Start function begins a call and
 * returns at once. Each Poll function says whether the call has ended. The program calls them
 * from its event loop, so the Mac stays responsive.
 */
#ifndef NET_H
#define NET_H

#include <MacTypes.h>

/* Opens the MacTCP driver and its resolver. It gives an error when MacTCP isn't there. */
OSErr NetOpen(void);
/* How long its parts took, in ticks: OpenDriver, finding the resolver file, the resolver's open */
extern unsigned long openDriverTicks, findTicks, resolverTicks;
OSErr NetResolveStart(const char *host);
/* 0 while the lookup goes on, 1 when it has ended. The error is noErr and addr is set. */
int NetResolvePoll(unsigned long *addr, OSErr *err);
OSErr NetConnectStart(unsigned long addr, unsigned short port);
int NetConnectPoll(OSErr *err);
/* Sends bytes. The call copies them, and up to 4000 bytes fit. */
OSErr NetSendStart(const unsigned char *p, long n);
int NetSendPoll(OSErr *err);
Boolean NetSendBusy(void);
/* Starts a receive. NetRecvPoll gives the bytes, which stay valid until the next start. A
 * length of 0 with noErr means the server closed the connection. */
OSErr NetRecvStart(void);
int NetRecvPoll(const unsigned char **p, long *n, OSErr *err);
Boolean NetRecvBusy(void);
/* Ends the connection. abort says to reset it and not to say goodbye. */
void NetClose(Boolean abort);
void NetShutdown(void);

#endif
