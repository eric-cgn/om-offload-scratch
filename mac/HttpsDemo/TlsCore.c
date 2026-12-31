/* The protocol side of the HTTPS demo's TLS 1.3 client. TlsCore.h describes it. */
#include "TlsCore.h"

#include <string.h>

/* ------------------------------------------------------------------ writing */

typedef struct {
    uint8_t *p;
    size_t cap, n;
    int over;
} Wr;

static void put8(Wr *w, unsigned v)
{
    if (w->n < w->cap)
        w->p[w->n] = (uint8_t)v;
    else
        w->over = 1;
    w->n++;
}

static void put16(Wr *w, unsigned v)
{
    put8(w, v >> 8);
    put8(w, v);
}

static void put_bytes(Wr *w, const uint8_t *s, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        put8(w, s[i]);
}

/* ------------------------------------------------------------------ reading */

typedef struct {
    const uint8_t *p;
    size_t n, i;
    int bad;
} Rd;

static size_t left(const Rd *r)
{
    return r->n - r->i;
}

static unsigned get8(Rd *r)
{
    if (r->i >= r->n) {
        r->bad = 1;
        return 0;
    }
    return r->p[r->i++];
}

static unsigned get16(Rd *r)
{
    unsigned hi = get8(r);
    return hi << 8 | get8(r);
}

static unsigned long get24(Rd *r)
{
    unsigned long hi = get8(r);
    hi = hi << 8 | get8(r);
    return hi << 8 | get8(r);
}

/* Takes n bytes. It gives NULL and marks the reader bad when there aren't n left. */
static const uint8_t *take(Rd *r, size_t n)
{
    const uint8_t *p;
    if (n > left(r)) {
        r->bad = 1;
        return NULL;
    }
    p = r->p + r->i;
    r->i += n;
    return p;
}

static Rd rd(const uint8_t *p, size_t n)
{
    Rd r;
    r.p = p;
    r.n = n;
    r.i = 0;
    r.bad = 0;
    return r;
}

/* ------------------------------------------------------------------ records */

int tls_record_header(const uint8_t *p, size_t n, RecHdr *h)
{
    size_t len;
    if (n < 5)
        return TLS_NEED_MORE;
    if (p[0] < REC_CCS || p[0] > REC_APPDATA || p[1] != 3 || p[2] > 4)
        return TLS_BAD_RECORD;
    len = (size_t)p[3] << 8 | p[4];
    if (len > TLS_MAX_CIPHERTEXT)
        return TLS_BAD_RECORD;
    h->type = p[0];
    h->len = len;
    return TLS_OK;
}

int tls_inner(const uint8_t *p, size_t n, size_t *contentLen, uint8_t *type)
{
    while (n > 0 && p[n - 1] == 0)
        n--;
    if (n == 0)
        return TLS_BAD_RECORD;
    *type = p[n - 1];
    *contentLen = n - 1;
    return TLS_OK;
}

/* ------------------------------------------------------------------ ClientHello */

size_t tls_build_client_hello(uint8_t *out, size_t cap, const uint8_t random[32],
                              const uint8_t sid[32], const uint8_t *share, const char *host,
                              size_t hostLen)
{
    Wr w;
    size_t lenAt, extAt, ext;
    static const uint8_t sigAlgs[] = {0x04, 0x03};
    static const uint8_t certSigAlgs[] = {0x04, 0x01, 0x04, 0x03};
    if (hostLen == 0 || hostLen > 253)
        return 0;
    w.p = out;
    w.cap = cap;
    w.n = 0;
    w.over = 0;
    put8(&w, HS_CLIENT_HELLO);
    put8(&w, 0);
    lenAt = w.n;
    put16(&w, 0);
    put16(&w, 0x0303);
    put_bytes(&w, random, 32);
    put8(&w, 32);
    put_bytes(&w, sid, 32);
    put16(&w, 2);
    put16(&w, TLS_SUITE_CHACHA);
    put8(&w, 1);
    put8(&w, 0);
    extAt = w.n;
    put16(&w, 0);
    ext = w.n;
    /* server_name */
    put16(&w, 0x0000);
    put16(&w, (unsigned)(hostLen + 5));
    put16(&w, (unsigned)(hostLen + 3));
    put8(&w, 0);
    put16(&w, (unsigned)hostLen);
    put_bytes(&w, (const uint8_t *)host, hostLen);
    /* supported_groups */
    put16(&w, 0x000a);
    put16(&w, 4);
    put16(&w, 2);
    put16(&w, TLS_GROUP_X25519MLKEM768);
    /* signature_algorithms */
    put16(&w, 0x000d);
    put16(&w, 4);
    put16(&w, 2);
    put_bytes(&w, sigAlgs, 2);
    /* signature_algorithms_cert */
    put16(&w, 0x0032);
    put16(&w, 6);
    put16(&w, 4);
    put_bytes(&w, certSigAlgs, 4);
    /* supported_versions */
    put16(&w, 0x002b);
    put16(&w, 3);
    put8(&w, 2);
    put16(&w, 0x0304);
    /* key_share */
    put16(&w, 0x0033);
    put16(&w, TLS_SHARE_LEN + 6);
    put16(&w, TLS_SHARE_LEN + 4);
    put16(&w, TLS_GROUP_X25519MLKEM768);
    put16(&w, TLS_SHARE_LEN);
    put_bytes(&w, share, TLS_SHARE_LEN);
    if (w.over)
        return 0;
    {
        size_t extLen = w.n - ext, bodyLen = w.n - 4;
        out[extAt] = (uint8_t)(extLen >> 8);
        out[extAt + 1] = (uint8_t)extLen;
        out[lenAt - 1] = (uint8_t)(bodyLen >> 16);
        out[lenAt] = (uint8_t)(bodyLen >> 8);
        out[lenAt + 1] = (uint8_t)bodyLen;
    }
    return w.n;
}

/* ------------------------------------------------------------------ ServerHello */

static const uint8_t helloRetryRandom[32] = {
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

int tls_parse_server_hello(const uint8_t *msg, size_t n, const uint8_t sid[32], ServerHello *sh)
{
    Rd r = rd(msg, n), x;
    unsigned long len;
    unsigned cipher, extLen;
    const uint8_t *echo;
    int sawVersion = 0, sawShare = 0;
    sh->random = NULL;
    sh->share = NULL;
    if (get8(&r) != HS_SERVER_HELLO)
        return TLS_BAD_MSG;
    len = get24(&r);
    if (r.bad || len != left(&r))
        return TLS_BAD_MSG;
    if (get16(&r) != 0x0303)
        return TLS_NOT_TLS13;
    sh->random = take(&r, 32);
    if (get8(&r) != 32)
        return r.bad ? TLS_BAD_MSG : TLS_BAD_SESSION;
    echo = take(&r, 32);
    cipher = get16(&r);
    if (get8(&r) != 0 && !r.bad)
        return TLS_BAD_MSG;
    extLen = get16(&r);
    if (r.bad || extLen != left(&r))
        return TLS_BAD_MSG;
    if (memcmp(echo, sid, 32) != 0)
        return TLS_BAD_SESSION;
    x = rd(take(&r, extLen), extLen);
    if (x.bad)
        return TLS_BAD_MSG;
    {
        int retry = memcmp(sh->random, helloRetryRandom, 32) == 0;
        if (cipher != TLS_SUITE_CHACHA)
            return TLS_BAD_CIPHER;
        while (left(&x)) {
            unsigned type = get16(&x), elen = get16(&x);
            const uint8_t *d = take(&x, elen);
            if (x.bad)
                return TLS_BAD_MSG;
            if (type == 0x002b) {
                if (sawVersion || elen != 2)
                    return TLS_BAD_MSG;
                if (d[0] != 3 || d[1] != 4)
                    return TLS_NOT_TLS13;
                sawVersion = 1;
            } else if (type == 0x0033) {
                if (sawShare)
                    return TLS_BAD_MSG;
                sawShare = 1;
                if (retry) {
                    continue;
                }
                if (elen < 4)
                    return TLS_BAD_MSG;
                if ((unsigned)(d[0] << 8 | d[1]) != TLS_GROUP_X25519MLKEM768)
                    return TLS_BAD_GROUP;
                if ((unsigned)(d[2] << 8 | d[3]) != TLS_SERVER_SHARE_LEN ||
                    elen != 4 + TLS_SERVER_SHARE_LEN)
                    return TLS_BAD_MSG;
                sh->share = d + 4;
            } else if (retry && type == 0x002c) {
                continue; /* A cookie */
            } else {
                return TLS_BAD_MSG;
            }
        }
        if (!sawVersion)
            return TLS_NOT_TLS13;
        if (retry)
            return TLS_HELLO_RETRY;
        if (!sawShare)
            return TLS_BAD_MSG;
    }
    return TLS_OK;
}

/* ------------------------------------------------------------------ handshake messages */

int tls_hs_next(const uint8_t *buf, size_t n, size_t pos, HsMsg *m)
{
    unsigned long len;
    if (pos > n || n - pos < 4)
        return TLS_NEED_MORE;
    len = (unsigned long)buf[pos + 1] << 16 | (unsigned long)buf[pos + 2] << 8 | buf[pos + 3];
    if (len > TLS_MAX_HS)
        return TLS_TOO_BIG;
    if (n - pos - 4 < len)
        return TLS_NEED_MORE;
    m->type = buf[pos];
    m->body.p = buf + pos + 4;
    m->body.n = len;
    m->total = len + 4;
    return TLS_OK;
}

int tls_check_encrypted_extensions(Span body)
{
    Rd r = rd(body.p, body.n), x;
    unsigned len = get16(&r);
    if (r.bad || len != left(&r))
        return TLS_BAD_MSG;
    x = rd(take(&r, len), len);
    while (left(&x)) {
        unsigned elen;
        get16(&x);
        elen = get16(&x);
        take(&x, elen);
        if (x.bad)
            return TLS_BAD_MSG;
    }
    return TLS_OK;
}

int tls_parse_certificate(Span body, CertList *out)
{
    Rd r = rd(body.p, body.n), x;
    unsigned long total;
    out->count = 0;
    if (get8(&r) != 0) /* The request context is empty in a server's message. */
        return TLS_BAD_MSG;
    total = get24(&r);
    if (r.bad || total != left(&r))
        return TLS_BAD_MSG;
    x = rd(take(&r, total), total);
    while (left(&x)) {
        unsigned long clen = get24(&x);
        const uint8_t *d = take(&x, clen);
        unsigned elen;
        if (x.bad || clen == 0)
            return TLS_BAD_MSG;
        elen = get16(&x);
        take(&x, elen);
        if (x.bad)
            return TLS_BAD_MSG;
        if (out->count >= TLS_MAX_CHAIN)
            return TLS_TOO_BIG;
        out->der[out->count].p = d;
        out->der[out->count].n = clen;
        out->count++;
    }
    return TLS_OK;
}

int tls_parse_cert_verify(Span body, int *alg, Span *sig)
{
    Rd r = rd(body.p, body.n);
    unsigned len;
    *alg = (int)get16(&r);
    len = get16(&r);
    sig->p = take(&r, len);
    sig->n = len;
    if (r.bad || left(&r) != 0)
        return TLS_BAD_MSG;
    return TLS_OK;
}

const char *tls_alert_name(int code)
{
    switch (code) {
    case 0: return "close_notify";
    case 10: return "unexpected_message";
    case 20: return "bad_record_mac";
    case 22: return "record_overflow";
    case 40: return "handshake_failure";
    case 42: return "bad_certificate";
    case 43: return "unsupported_certificate";
    case 44: return "certificate_revoked";
    case 45: return "certificate_expired";
    case 46: return "certificate_unknown";
    case 47: return "illegal_parameter";
    case 48: return "unknown_ca";
    case 49: return "access_denied";
    case 50: return "decode_error";
    case 51: return "decrypt_error";
    case 70: return "protocol_version";
    case 71: return "insufficient_security";
    case 80: return "internal_error";
    case 86: return "inappropriate_fallback";
    case 90: return "user_canceled";
    case 109: return "missing_extension";
    case 110: return "unsupported_extension";
    case 112: return "unrecognized_name";
    case 116: return "certificate_required";
    case 120: return "no_application_protocol";
    default: return "unknown";
    }
}

int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < n; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

/* ------------------------------------------------------------------ chains */

static int same(Span a, Span b)
{
    return a.n == b.n && memcmp(a.p, b.p, a.n) == 0;
}

int chain_check(Chain *ch, const CertList *list, const Cert *anchor, const char *host,
                size_t hostLen, uint32_t now)
{
    int i, end = -1;
    memset(ch, 0, sizeof *ch);
    ch->topIssuer.p = (const uint8_t *)"";
    if (list->count <= 0)
        return CH_EMPTY;
    ch->count = list->count;
    for (i = 0; i < list->count; i++) {
        if (x509_parse(list->der[i].p, list->der[i].n, &ch->certs[i]) != X509_OK) {
            ch->badIndex = i;
            return CH_BAD_CERT;
        }
    }
    if (x509_name_count(&ch->certs[0]) == 0) {
        ch->badIndex = 0;
        return CH_NO_NAMES;
    }
    if (!x509_name_matches(&ch->certs[0], host, hostLen)) {
        ch->badIndex = 0;
        return CH_HOST;
    }
    if (ch->certs[0].keyType != KEY_EC_P256) {
        ch->badIndex = 0;
        return CH_LEAF_KEY;
    }
    /* Follow the issuers from the leaf to the trusted root. */
    i = 0;
    for (;;) {
        const Cert *c = &ch->certs[i];
        if (same(c->issuer, anchor->subject)) {
            ch->steps[ch->stepCount].cert = i;
            ch->steps[ch->stepCount].issuerIndex = -1;
            ch->stepCount++;
            end = i;
            break;
        }
        if (i + 1 < ch->count && same(c->issuer, ch->certs[i + 1].subject)) {
            ch->steps[ch->stepCount].cert = i;
            ch->steps[ch->stepCount].issuerIndex = i + 1;
            ch->stepCount++;
            i++;
            continue;
        }
        ch->badIndex = i;
        ch->topIssuer = c->issuerCn;
        return CH_UNTRUSTED;
    }
    /* Dates, and the CA marks of the certificates that sign */
    for (i = 0; i <= end; i++) {
        const Cert *c = &ch->certs[i];
        if (now < c->notBefore) {
            ch->badIndex = i;
            return CH_NOT_YET;
        }
        if (now > c->notAfter) {
            ch->badIndex = i;
            return CH_EXPIRED;
        }
        if (i >= 1) {
            if (!c->hasBasic || !c->isCa || (c->hasKeyUsage && !c->keyCertSign)) {
                ch->badIndex = i;
                return CH_NOT_CA;
            }
            if (c->pathLen != X509_PATH_UNLIMITED && c->pathLen < i - 1) {
                ch->badIndex = i;
                return CH_PATHLEN;
            }
        }
    }
    /* The signatures that the device can check */
    for (i = 0; i < ch->stepCount; i++) {
        const Cert *c = &ch->certs[ch->steps[i].cert];
        const Cert *issuer = ch->steps[i].issuerIndex < 0 ? anchor : &ch->certs[ch->steps[i].issuerIndex];
        if (c->sigAlg != SIG_RSA_SHA256) {
            ch->badIndex = ch->steps[i].cert;
            return CH_BAD_ALG;
        }
        if (issuer->keyType != KEY_RSA || issuer->rsaBits < 2048 || issuer->rsaBits > 4096) {
            ch->badIndex = ch->steps[i].cert;
            return CH_BAD_KEY;
        }
    }
    return CH_OK;
}
