/*
 * X.509 certificates for the HTTPS demo. This file and X509.c are portable C. They use no Mac
 * or Om calls, so the host tests build them with the address and undefined-behavior
 * sanitizers. Every pointer in a result points into the bytes that were parsed, and every read
 * checks the end of its buffer first.
 */
#ifndef X509_H
#define X509_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *p;
    size_t n;
} Span;

/* Results of the parsing and the checks. Zero means all is well. */
enum {
    X509_OK = 0,
    X509_BAD_DER,          /* The bytes aren't a certificate. */
    X509_BAD_TIME,         /* A date is malformed. */
    X509_BAD_KEY,          /* The public key is malformed. */
    X509_UNKNOWN_CRITICAL, /* A critical extension that the program doesn't know. */
    X509_BAD_NAME          /* A host name is empty or too long. */
};

enum { KEY_OTHER = 0, KEY_EC_P256 = 1, KEY_RSA = 2 };
enum { SIG_OTHER = 0, SIG_RSA_SHA256 = 1, SIG_ECDSA_SHA256 = 2, SIG_ECDSA_SHA384 = 3,
       SIG_RSA_SHA384 = 4, SIG_RSA_SHA1 = 5 };

#define X509_PATH_UNLIMITED (-1)

typedef struct {
    Span der;       /* The whole certificate */
    Span tbs;       /* The part that the signature covers, with its header */
    Span issuer;    /* The issuer name as DER, for comparing */
    Span subject;   /* The subject name as DER, for comparing */
    Span issuerCn;  /* The issuer's common name, or the organization when it has none */
    Span subjectCn; /* The subject's common name, or the organization when it has none */
    Span sig;       /* The signature bytes */
    Span key;       /* An EC point of 65 bytes, or an RSA PKCS#1 RSAPublicKey */
    Span san;       /* The contents of the subject alternative name sequence */
    uint32_t notBefore; /* Seconds since 1970-01-01 */
    uint32_t notAfter;
    int sigAlg;     /* SIG_... */
    int keyType;    /* KEY_... */
    int rsaBits;    /* The modulus's size in bits, for an RSA key */
    int hasBasic;   /* The certificate has a basicConstraints extension. */
    int isCa;       /* ... and it says cA. */
    int pathLen;    /* ... and its pathLenConstraint, or X509_PATH_UNLIMITED */
    int hasKeyUsage;
    int keyCertSign;/* The key usage has keyCertSign. */
} Cert;

/* Parses a certificate. It reads only inside der[0..n). */
int x509_parse(const uint8_t *der, size_t n, Cert *out);

/* Whether the certificate is valid at the time, in seconds since 1970 */
int x509_valid_at(const Cert *c, uint32_t now);

/* Whether the certificate names the host. A name in the subject alternative name matches
 * when it is the host, or when it is "*." and a suffix and the host has exactly one more label
 * in front of that suffix. The match ignores case. */
int x509_name_matches(const Cert *c, const char *host, size_t hostLen);

/* The number of names in the subject alternative name */
int x509_name_count(const Cert *c);

/* The days since 1970-01-01 of a civil date, and the seconds of a date and time */
uint32_t x509_seconds(int year, int month, int day, int hour, int minute, int second);

/* Writes a date such as 2026-12-29 into out, which has room for 11 bytes */
void x509_date_string(uint32_t seconds, char *out);

#endif
