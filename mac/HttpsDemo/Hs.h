/*
 * The TLS 1.3 handshake and record layer of the HTTPS demo, with every cryptographic step done
 * through Om. The program feeds it the records that arrive. It queues the device's steps, and
 * it waits only where the protocol forces it. The protocol code is in TlsCore.c and X509.c.
 */
#ifndef HS_H
#define HS_H

#include <stddef.h>
#include <stdint.h>

#include "TlsCore.h"

/* Index of the message in the 'STR#' 129 resource. The text says what failed. */
enum {
    fmRecord = 1, fmMessage, fmUnexpected, fmAlert, fmNotTls13, fmCipher, fmGroup, fmSession,
    fmRetry, fmTooBig, fmDecrypt, fmChainEmpty, fmChainBad, fmNoNames, fmHost, fmLeafKey,
    fmExpired, fmNotYet, fmNotCa, fmPathLen, fmUntrusted, fmBadAlg, fmBadKey, fmSigChain,
    fmSigVerify, fmFinished, fmDevice, fmKeyUpdate, fmCertReq, fmCertAlg, fmEarlyClose,
    fmNoSpace
};

typedef struct {
    /* Sends bytes to the server. The callee copies them. */
    void (*send)(const uint8_t *p, size_t n);
    /* The handshake stopped. a0 and a1 fill the message's ^0 and ^1. */
    void (*fail)(int message, const char *a0, const char *a1);
    /* The handshake is done and the client's Finished and the request have gone out. */
    void (*connected)(void);
    /* Plain bytes of the response */
    void (*response)(const uint8_t *p, size_t n);
    /* The server ended the response with close_notify. */
    void (*done)(void);
    /* A fact about the connection for the window */
    void (*fact)(int which, const char *text);
    /* The time in seconds since 1970 */
    uint32_t (*now)(void);
} HsHooks;

/* What fact() tells */
enum { factVersion = 1, factGroup, factCipher, factSigner, factSubject, factCertNames, factCloseNotify };

/* Starts a handshake with host. anchor is the trusted root's certificate. It queues the first
 * steps. The request is sent after the handshake. It gives an error number or 0. */
int HsBegin(const char *host, size_t hostLen, const char *path, const uint8_t *anchorDer,
            size_t anchorLen, const HsHooks *hooks);
/* Checks whether the device has finished what the engine waits for, and goes on */
void HsPoll(void);
/* Whether the engine waits for the device, so the program should poll */
int HsWaiting(void);
/* Whether the engine can take the next record now */
int HsCanTake(void);
/* A whole record from the network */
void HsRecord(uint8_t type, const uint8_t *frag, size_t len);
/* The server closed the TCP connection */
void HsServerClosed(void);
/* Gives up the device memory and ends the engine. The log's summary is written elsewhere. */
void HsEnd(void);
/* Whether the engine has finished, by success or failure */
int HsFinished(void);
/* The bytes of the close_notify record that goes out at the end, after the response */
void HsSendCloseNotify(void);

#endif
