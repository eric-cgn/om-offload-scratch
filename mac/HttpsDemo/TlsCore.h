/*
 * The protocol side of the HTTPS demo's TLS 1.3 client: records, handshake messages and the
 * check of a certificate chain. It is portable C that makes no Mac or Om calls, so the host
 * tests build it with the address and undefined-behavior sanitizers. It does no cryptography.
 * Every read checks the end of its buffer first, and every pointer in a result points into the
 * bytes that were parsed.
 */
#ifndef TLSCORE_H
#define TLSCORE_H

#include <stddef.h>
#include <stdint.h>

#include "X509.h"

/* Results. Zero is success. */
enum {
    TLS_OK = 0,
    TLS_NEED_MORE,     /* The bytes so far are a good start. */
    TLS_BAD_RECORD,    /* A record header that no server sends */
    TLS_BAD_MSG,       /* A handshake message that is damaged or cut short */
    TLS_NOT_TLS13,     /* The server chose another version. */
    TLS_BAD_CIPHER,    /* The server chose a suite that wasn't offered. */
    TLS_BAD_GROUP,     /* The server chose a group that wasn't offered. */
    TLS_BAD_SESSION,   /* The server didn't echo the session ID. */
    TLS_HELLO_RETRY,   /* The server asked for a new ClientHello. */
    TLS_TOO_BIG        /* The message is larger than the program takes. */
};

/* Record types */
enum { REC_CCS = 20, REC_ALERT = 21, REC_HANDSHAKE = 22, REC_APPDATA = 23 };
/* Handshake message types */
enum {
    HS_CLIENT_HELLO = 1, HS_SERVER_HELLO = 2, HS_NEW_SESSION_TICKET = 4, HS_ENCRYPTED_EXT = 8,
    HS_CERTIFICATE = 11, HS_CERT_REQUEST = 13, HS_CERT_VERIFY = 15, HS_FINISHED = 20,
    HS_KEY_UPDATE = 24
};

#define TLS_MAX_RECORD 16384
#define TLS_MAX_CIPHERTEXT (16384 + 256)
#define TLS_MAX_HS 20000 /* The largest handshake message the program takes */
#define TLS_SHARE_LEN 1216 /* The client's X25519MLKEM768 share: 1184 + 32 */
#define TLS_SERVER_SHARE_LEN 1120 /* The server's: 1088 + 32 */
#define TLS_GROUP_X25519MLKEM768 0x11ec
#define TLS_SUITE_CHACHA 0x1303
#define TLS_SIG_ECDSA_P256 0x0403

typedef struct {
    uint8_t type;
    size_t len; /* The fragment's length */
} RecHdr;

/* Reads a record header. It needs 5 bytes. */
int tls_record_header(const uint8_t *p, size_t n, RecHdr *h);

/* Makes the ClientHello message, with its 4-byte header. It gives the length, or 0 when the
 * host name is empty or too long, or when cap is too small. */
size_t tls_build_client_hello(uint8_t *out, size_t cap, const uint8_t random[32],
                              const uint8_t sid[32], const uint8_t *share, const char *host,
                              size_t hostLen);

typedef struct {
    const uint8_t *random;
    const uint8_t *share; /* TLS_SERVER_SHARE_LEN bytes */
} ServerHello;

/* Reads a ServerHello message with its header. sid is what the ClientHello sent. */
int tls_parse_server_hello(const uint8_t *msg, size_t n, const uint8_t sid[32], ServerHello *sh);

typedef struct {
    uint8_t type;
    Span body;
    size_t total; /* With the 4-byte header */
} HsMsg;

/* Reads the message at buf[pos]. TLS_NEED_MORE when the buffer ends inside it. */
int tls_hs_next(const uint8_t *buf, size_t n, size_t pos, HsMsg *m);

int tls_check_encrypted_extensions(Span body);

#define TLS_MAX_CHAIN 6
typedef struct {
    Span der[TLS_MAX_CHAIN];
    int count;
} CertList;

int tls_parse_certificate(Span body, CertList *out);
int tls_parse_cert_verify(Span body, int *alg, Span *sig);

/* Takes the padding and the content type off the end of a decrypted record. The content type
 * is the last byte that isn't zero. */
int tls_inner(const uint8_t *p, size_t n, size_t *contentLen, uint8_t *type);

/* A name for an alert description, such as "bad_certificate" */
const char *tls_alert_name(int code);

/* Compares two buffers in time that doesn't depend on where they differ. It gives 1 when they
 * are equal. */
int ct_equal(const uint8_t *a, const uint8_t *b, size_t n);

/* ------------------------------------------------------------------ chains */

enum {
    CH_OK = 0,
    CH_EMPTY,      /* The server sent no certificate. */
    CH_BAD_CERT,   /* A certificate that doesn't parse. The index is in badIndex. */
    CH_NO_NAMES,   /* The leaf has no subject alternative name. */
    CH_HOST,       /* The leaf doesn't name the host. */
    CH_LEAF_KEY,   /* The leaf's key isn't an EC P-256 key. */
    CH_EXPIRED,    /* A certificate in the path has expired. */
    CH_NOT_YET,    /* A certificate in the path isn't valid yet. */
    CH_NOT_CA,     /* A certificate that signs another isn't marked as a CA. */
    CH_PATHLEN,    /* A CA's path length limit is exceeded. */
    CH_UNTRUSTED,  /* The path doesn't end at the trusted root. */
    CH_BAD_ALG,    /* A signature algorithm the program can't check */
    CH_BAD_KEY     /* An issuer's key that can't check the signature */
};

/* One signature to check. key is the issuer's RSA key as PKCS#1, from a certificate in the
 * chain, or from the anchor when issuerIndex is -1. */
typedef struct {
    int cert;        /* The certificate whose signature it is */
    int issuerIndex; /* The certificate that signed it, or -1 for the trusted root */
} SigStep;

typedef struct {
    Cert certs[TLS_MAX_CHAIN];
    int count;
    SigStep steps[TLS_MAX_CHAIN];
    int stepCount;
    int badIndex;   /* The certificate a failure is about */
    Span topIssuer; /* The common name of the issuer where the path ended, for CH_UNTRUSTED */
} Chain;

/* Checks everything about a chain except the signatures. It makes the list of signatures
 * that the device has to check. now is in seconds since 1970. */
int chain_check(Chain *ch, const CertList *list, const Cert *anchor, const char *host,
                size_t hostLen, uint32_t now);

#endif
