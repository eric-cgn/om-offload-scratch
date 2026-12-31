/* X.509 certificates for the HTTPS demo. X509.h describes them. */
#include "X509.h"

#include <string.h>

/* ------------------------------------------------------------------ DER */

/* Reads one element from the front of *in. It gives the tag, the contents and the whole
 * element with its header. It moves *in past the element. Only one-byte tags and definite
 * lengths of up to three bytes are accepted. */
static int der_next(Span *in, uint8_t *tag, Span *content, Span *whole)
{
    const uint8_t *p = in->p;
    size_t n = in->n, len, hdr;
    if (n < 2)
        return 0;
    if ((p[0] & 0x1f) == 0x1f)
        return 0;
    if (p[1] < 0x80) {
        len = p[1];
        hdr = 2;
    } else {
        size_t k = p[1] & 0x7f, i;
        if (k == 0 || k > 3 || n < 2 + k)
            return 0;
        len = 0;
        for (i = 0; i < k; i++)
            len = (len << 8) | p[2 + i];
        if (len < 0x80)
            return 0; /* The short form was required. */
        hdr = 2 + k;
    }
    if (len > n - hdr)
        return 0;
    if (tag)
        *tag = p[0];
    if (content) {
        content->p = p + hdr;
        content->n = len;
    }
    if (whole) {
        whole->p = p;
        whole->n = hdr + len;
    }
    in->p = p + hdr + len;
    in->n = n - hdr - len;
    return 1;
}

/* Reads an element that must have the given tag */
static int der_expect(Span *in, uint8_t want, Span *content, Span *whole)
{
    uint8_t tag;
    Span c, w;
    if (!der_next(in, &tag, &c, &w) || tag != want)
        return 0;
    if (content)
        *content = c;
    if (whole)
        *whole = w;
    return 1;
}

static int oid_is(Span oid, const uint8_t *want, size_t n)
{
    return oid.n == n && memcmp(oid.p, want, n) == 0;
}

static const uint8_t oidRsaEncryption[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
static const uint8_t oidRsaSha256[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b};
static const uint8_t oidRsaSha384[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c};
static const uint8_t oidRsaSha1[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05};
static const uint8_t oidEcdsaSha256[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
static const uint8_t oidEcdsaSha384[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03};
static const uint8_t oidEcPublicKey[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
static const uint8_t oidP256[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
static const uint8_t oidBasic[] = {0x55, 0x1d, 0x13};
static const uint8_t oidKeyUsage[] = {0x55, 0x1d, 0x0f};
static const uint8_t oidSan[] = {0x55, 0x1d, 0x11};
static const uint8_t oidExtKeyUsage[] = {0x55, 0x1d, 0x25};
static const uint8_t oidCn[] = {0x55, 0x04, 0x03};
static const uint8_t oidOrg[] = {0x55, 0x04, 0x0a};

/* Reads an AlgorithmIdentifier. It gives the OID and the bytes that follow it, which are the
 * parameters with their headers. */
static int der_algorithm(Span *in, Span *oid, Span *params, Span *whole)
{
    Span seq;
    if (!der_expect(in, 0x30, &seq, whole))
        return 0;
    if (!der_expect(&seq, 0x06, oid, NULL))
        return 0;
    *params = seq;
    return 1;
}

static int sig_alg_of(Span oid)
{
    if (oid_is(oid, oidRsaSha256, sizeof oidRsaSha256))
        return SIG_RSA_SHA256;
    if (oid_is(oid, oidRsaSha384, sizeof oidRsaSha384))
        return SIG_RSA_SHA384;
    if (oid_is(oid, oidRsaSha1, sizeof oidRsaSha1))
        return SIG_RSA_SHA1;
    if (oid_is(oid, oidEcdsaSha256, sizeof oidEcdsaSha256))
        return SIG_ECDSA_SHA256;
    if (oid_is(oid, oidEcdsaSha384, sizeof oidEcdsaSha384))
        return SIG_ECDSA_SHA384;
    return SIG_OTHER;
}

/* ------------------------------------------------------------------ times */

static int is_leap(int y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

uint32_t x509_seconds(int year, int month, int day, int hour, int minute, int second)
{
    static const int cum[12] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    long days;
    int y;
    if (year < 1970)
        return 0;
    if (year > 2105)
        return 0xffffffffu;
    days = 0;
    for (y = 1970; y < year; y++)
        days += is_leap(y) ? 366 : 365;
    days += cum[month - 1] + (day - 1);
    if (month > 2 && is_leap(year))
        days++;
    return (uint32_t)(days * 86400L + hour * 3600L + minute * 60L + second);
}

void x509_date_string(uint32_t seconds, char *out)
{
    long days = (long)(seconds / 86400u);
    int y = 1970, m, d;
    static const int len[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    for (;;) {
        long yl = is_leap(y) ? 366 : 365;
        if (days < yl)
            break;
        days -= yl;
        y++;
    }
    for (m = 0; m < 12; m++) {
        long ml = len[m] + (m == 1 && is_leap(y) ? 1 : 0);
        if (days < ml)
            break;
        days -= ml;
    }
    d = (int)days + 1;
    m++;
    out[0] = (char)('0' + y / 1000 % 10);
    out[1] = (char)('0' + y / 100 % 10);
    out[2] = (char)('0' + y / 10 % 10);
    out[3] = (char)('0' + y % 10);
    out[4] = '-';
    out[5] = (char)('0' + m / 10);
    out[6] = (char)('0' + m % 10);
    out[7] = '-';
    out[8] = (char)('0' + d / 10);
    out[9] = (char)('0' + d % 10);
    out[10] = 0;
}

static int digits(const uint8_t *p, int n, int *v)
{
    int i, r = 0;
    for (i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9')
            return 0;
        r = r * 10 + (p[i] - '0');
    }
    *v = r;
    return 1;
}

/* A UTCTime or GeneralizedTime, which must be in Zulu time with seconds */
static int parse_time(Span *in, uint32_t *out)
{
    uint8_t tag;
    Span c;
    int year, mo, d, h, mi, s, off;
    static const int len[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (!der_next(in, &tag, &c, NULL))
        return 0;
    if (tag == 0x17 && c.n == 13) {
        int yy;
        if (!digits(c.p, 2, &yy))
            return 0;
        year = yy >= 50 ? 1900 + yy : 2000 + yy;
        off = 2;
    } else if (tag == 0x18 && c.n == 15) {
        if (!digits(c.p, 4, &year))
            return 0;
        off = 4;
    } else {
        return 0;
    }
    if (!digits(c.p + off, 2, &mo) || !digits(c.p + off + 2, 2, &d) ||
        !digits(c.p + off + 4, 2, &h) || !digits(c.p + off + 6, 2, &mi) ||
        !digits(c.p + off + 8, 2, &s) || c.p[off + 10] != 'Z')
        return 0;
    if (mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || s > 60)
        return 0;
    if (d > len[mo - 1] + (mo == 2 && is_leap(year) ? 1 : 0))
        return 0;
    *out = x509_seconds(year, mo, d, h, mi, s > 59 ? 59 : s);
    return 1;
}

/* ------------------------------------------------------------------ names */

/* Finds the common name in a Name, or the organization when there is no common name */
static void name_text(Span name, Span *out)
{
    Span seq = name, set, org;
    uint8_t tag;
    Span c;
    out->p = name.p;
    out->n = 0;
    org = *out;
    if (!der_expect(&seq, 0x30, &c, NULL))
        return;
    seq = c;
    while (seq.n) {
        Span atv, oid, val;
        if (!der_expect(&seq, 0x31, &set, NULL))
            return;
        while (set.n) {
            if (!der_expect(&set, 0x30, &atv, NULL))
                return;
            if (!der_expect(&atv, 0x06, &oid, NULL))
                return;
            if (!der_next(&atv, &tag, &val, NULL))
                return;
            if (tag != 0x0c && tag != 0x13 && tag != 0x16 && tag != 0x14)
                continue;
            if (oid_is(oid, oidCn, sizeof oidCn)) {
                *out = val;
                return;
            }
            if (oid_is(oid, oidOrg, sizeof oidOrg))
                org = val;
        }
    }
    *out = org;
}

static int lower(int c)
{
    return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

static int equal_nocase(const uint8_t *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (lower(a[i]) != lower((unsigned char)b[i]))
            return 0;
    return 1;
}

/* Whether a name from the certificate covers the host */
static int one_name_matches(const uint8_t *name, size_t n, const char *host, size_t hostLen)
{
    size_t i, dots = 0, suffix;
    if (n == 0 || hostLen == 0)
        return 0;
    if (n == hostLen)
        return equal_nocase(name, host, n);
    if (n < 4 || name[0] != '*' || name[1] != '.')
        return 0;
    for (i = 2; i < n; i++) {
        if (name[i] == '*')
            return 0;
        if (name[i] == '.')
            dots++;
    }
    if (dots == 0)
        return 0; /* "*.com" covers too much. */
    suffix = n - 1; /* The name from its dot on */
    if (hostLen <= suffix + 0)
        return 0;
    if (!equal_nocase(name + 1, host + (hostLen - suffix), suffix))
        return 0;
    /* One label in front of the suffix: not empty and with no dot */
    if (hostLen - suffix == 0)
        return 0;
    for (i = 0; i < hostLen - suffix; i++)
        if (host[i] == '.')
            return 0;
    return 1;
}

int x509_name_matches(const Cert *c, const char *host, size_t hostLen)
{
    Span san = c->san;
    while (san.n) {
        uint8_t tag;
        Span v;
        if (!der_next(&san, &tag, &v, NULL))
            return 0;
        if (tag == 0x82 && one_name_matches(v.p, v.n, host, hostLen))
            return 1;
    }
    return 0;
}

int x509_name_count(const Cert *c)
{
    Span san = c->san;
    int n = 0;
    while (san.n) {
        uint8_t tag;
        if (!der_next(&san, &tag, NULL, NULL))
            break;
        if (tag == 0x82)
            n++;
    }
    return n;
}

/* ------------------------------------------------------------------ the certificate */

static int parse_spki(Span spki, Cert *c)
{
    Span oid, params, bits, key;
    Span whole;
    uint8_t unused;
    c->keyType = KEY_OTHER;
    c->key.p = spki.p;
    c->key.n = 0;
    if (!der_algorithm(&spki, &oid, &params, &whole))
        return X509_BAD_KEY;
    if (!der_expect(&spki, 0x03, &bits, NULL) || spki.n != 0 || bits.n < 1)
        return X509_BAD_KEY;
    unused = bits.p[0];
    if (unused != 0)
        return X509_BAD_KEY;
    key.p = bits.p + 1;
    key.n = bits.n - 1;
    if (oid_is(oid, oidRsaEncryption, sizeof oidRsaEncryption)) {
        Span seq, n, e;
        size_t i = 0;
        Span k = key;
        if (!der_expect(&k, 0x30, &seq, NULL) || k.n != 0)
            return X509_BAD_KEY;
        if (!der_expect(&seq, 0x02, &n, NULL) || !der_expect(&seq, 0x02, &e, NULL) || seq.n != 0)
            return X509_BAD_KEY;
        if (n.n == 0 || (n.p[0] & 0x80))
            return X509_BAD_KEY; /* The modulus is positive. */
        while (i < n.n && n.p[i] == 0)
            i++;
        if (i == n.n)
            return X509_BAD_KEY;
        {
            int top = 0;
            uint8_t b = n.p[i];
            while (b) {
                top++;
                b >>= 1;
            }
            c->rsaBits = (int)((n.n - i - 1) * 8) + top;
        }
        c->keyType = KEY_RSA;
        c->key = key;
        return X509_OK;
    }
    if (oid_is(oid, oidEcPublicKey, sizeof oidEcPublicKey)) {
        Span p = params, curve;
        if (!der_expect(&p, 0x06, &curve, NULL) || p.n != 0)
            return X509_BAD_KEY;
        if (oid_is(curve, oidP256, sizeof oidP256) && key.n == 65 && key.p[0] == 4) {
            c->keyType = KEY_EC_P256;
            c->key = key;
        }
        return X509_OK;
    }
    return X509_OK; /* A key the program doesn't use */
}

static int parse_extensions(Span ext, Cert *c)
{
    Span list;
    if (!der_expect(&ext, 0x30, &list, NULL) || ext.n != 0)
        return X509_BAD_DER;
    c->pathLen = X509_PATH_UNLIMITED;
    while (list.n) {
        Span one, oid, value;
        uint8_t tag;
        int critical = 0;
        if (!der_expect(&list, 0x30, &one, NULL) || !der_expect(&one, 0x06, &oid, NULL))
            return X509_BAD_DER;
        if (one.n && one.p[0] == 0x01) {
            Span b;
            if (!der_expect(&one, 0x01, &b, NULL) || b.n != 1)
                return X509_BAD_DER;
            critical = b.p[0] != 0;
        }
        if (!der_expect(&one, 0x04, &value, NULL) || one.n != 0)
            return X509_BAD_DER;
        if (oid_is(oid, oidBasic, sizeof oidBasic)) {
            Span seq, b, len;
            if (!der_expect(&value, 0x30, &seq, NULL) || value.n != 0)
                return X509_BAD_DER;
            c->hasBasic = 1;
            c->isCa = 0;
            if (seq.n && seq.p[0] == 0x01) {
                if (!der_expect(&seq, 0x01, &b, NULL) || b.n != 1)
                    return X509_BAD_DER;
                c->isCa = b.p[0] != 0;
            }
            if (seq.n) {
                size_t i;
                long v = 0;
                if (!der_expect(&seq, 0x02, &len, NULL) || seq.n != 0 || len.n == 0 || len.n > 2)
                    return X509_BAD_DER;
                for (i = 0; i < len.n; i++)
                    v = (v << 8) | len.p[i];
                c->pathLen = (int)v;
            }
        } else if (oid_is(oid, oidKeyUsage, sizeof oidKeyUsage)) {
            Span bits;
            if (!der_expect(&value, 0x03, &bits, NULL) || value.n != 0 || bits.n < 2)
                return X509_BAD_DER;
            c->hasKeyUsage = 1;
            c->keyCertSign = (bits.p[1] & 0x04) != 0;
        } else if (oid_is(oid, oidSan, sizeof oidSan)) {
            Span seq;
            if (!der_expect(&value, 0x30, &seq, NULL) || value.n != 0)
                return X509_BAD_DER;
            c->san = seq;
        } else if (oid_is(oid, oidExtKeyUsage, sizeof oidExtKeyUsage)) {
            /* Not used. A server's chain carries it, and the program doesn't check it. */
        } else if (critical) {
            return X509_UNKNOWN_CRITICAL;
        }
        (void)tag;
    }
    return X509_OK;
}

int x509_parse(const uint8_t *der, size_t n, Cert *out)
{
    Span in, cert, tbs, tbsAll, sigAlgAll, sigBits, tmp, oid, params, valid, spki;
    Span outerAlg, innerAlg;
    uint8_t tag;
    int r;
    memset(out, 0, sizeof *out);
    out->pathLen = X509_PATH_UNLIMITED;
    in.p = der;
    in.n = n;
    out->der = in;
    if (!der_expect(&in, 0x30, &cert, NULL) || in.n != 0)
        return X509_BAD_DER;
    if (!der_expect(&cert, 0x30, &tbs, &tbsAll))
        return X509_BAD_DER;
    out->tbs = tbsAll;
    if (!der_algorithm(&cert, &oid, &params, &outerAlg))
        return X509_BAD_DER;
    out->sigAlg = sig_alg_of(oid);
    if (!der_expect(&cert, 0x03, &sigBits, NULL) || cert.n != 0 || sigBits.n < 1 ||
        sigBits.p[0] != 0)
        return X509_BAD_DER;
    out->sig.p = sigBits.p + 1;
    out->sig.n = sigBits.n - 1;

    /* The TBSCertificate */
    if (tbs.n && tbs.p[0] == 0xa0) {
        Span ver, v;
        if (!der_expect(&tbs, 0xa0, &ver, NULL) || !der_expect(&ver, 0x02, &v, NULL) ||
            ver.n != 0 || v.n != 1 || v.p[0] > 2)
            return X509_BAD_DER;
    }
    if (!der_expect(&tbs, 0x02, &tmp, NULL)) /* The serial number */
        return X509_BAD_DER;
    if (!der_algorithm(&tbs, &oid, &params, &innerAlg))
        return X509_BAD_DER;
    if (innerAlg.n != outerAlg.n || memcmp(innerAlg.p, outerAlg.p, innerAlg.n) != 0)
        return X509_BAD_DER;
    if (!der_expect(&tbs, 0x30, NULL, &out->issuer))
        return X509_BAD_DER;
    if (!der_expect(&tbs, 0x30, &valid, NULL))
        return X509_BAD_DER;
    if (!parse_time(&valid, &out->notBefore) || !parse_time(&valid, &out->notAfter) || valid.n != 0)
        return X509_BAD_TIME;
    if (!der_expect(&tbs, 0x30, NULL, &out->subject))
        return X509_BAD_DER;
    if (!der_expect(&tbs, 0x30, &spki, NULL))
        return X509_BAD_DER;
    name_text(out->issuer, &out->issuerCn);
    name_text(out->subject, &out->subjectCn);
    r = parse_spki(spki, out);
    if (r != X509_OK)
        return r;
    /* Optional unique IDs, then the extensions */
    while (tbs.n) {
        Span body;
        if (!der_next(&tbs, &tag, &body, NULL))
            return X509_BAD_DER;
        if (tag == 0xa3) {
            r = parse_extensions(body, out);
            if (r != X509_OK)
                return r;
            if (tbs.n != 0)
                return X509_BAD_DER;
        } else if (tag != 0xa1 && tag != 0xa2) {
            return X509_BAD_DER;
        }
    }
    (void)sigAlgAll;
    return X509_OK;
}

int x509_valid_at(const Cert *c, uint32_t now)
{
    return now >= c->notBefore && now <= c->notAfter;
}
