/*
 * Host tests for X509.c and TlsCore.c. They use the messages of a real handshake with
 * google.com, which gen-recorded.py put in recorded.h, and then damage and cut them every way.
 * Every buffer a parser sees is a heap block of exactly its size, so the address sanitizer
 * stops any read past the end. Run run-tests.sh.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../TlsCore.h"
#include "../X509.h"
#include "recorded.h"

static int failures, checks;

#define CHECK(c)                                                                         \
    do {                                                                                 \
        checks++;                                                                        \
        if (!(c)) {                                                                      \
            failures++;                                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                          \
        }                                                                                \
    } while (0)

/* A copy in a block of exactly n bytes */
static uint8_t *dup(const uint8_t *p, size_t n)
{
    uint8_t *q = malloc(n ? n : 1);
    if (n)
        memcpy(q, p, n);
    return q;
}

#define NOW x509_seconds(2026, 12, 29, 12, 0, 0)

static Cert parse(const uint8_t *der, size_t n)
{
    Cert c;
    uint8_t *e = dup(der, n);
    CHECK(x509_parse(e, n, &c) == X509_OK);
    /* The pointers in c point into e, which stays allocated on purpose. */
    return c;
}

static void test_certificates(void)
{
    Cert leaf = parse(rec_cert_leaf, sizeof rec_cert_leaf);
    Cert mid = parse(rec_cert_intermediate, sizeof rec_cert_intermediate);
    Cert root = parse(rec_cert_root, sizeof rec_cert_root);
    char d[11];

    CHECK(leaf.keyType == KEY_EC_P256 && leaf.key.n == 65);
    CHECK(leaf.sigAlg == SIG_RSA_SHA256);
    CHECK(mid.keyType == KEY_RSA && mid.rsaBits == 2048);
    CHECK(root.keyType == KEY_RSA && root.rsaBits == 4096);
    CHECK(mid.hasBasic && mid.isCa && mid.hasKeyUsage && mid.keyCertSign);
    CHECK(root.hasBasic && root.isCa);
    CHECK(!leaf.isCa);
    CHECK(leaf.issuer.n == mid.subject.n && memcmp(leaf.issuer.p, mid.subject.p, leaf.issuer.n) == 0);
    CHECK(mid.issuer.n == root.subject.n && memcmp(mid.issuer.p, root.subject.p, mid.issuer.n) == 0);
    CHECK(mid.subjectCn.n == 3 && memcmp(mid.subjectCn.p, "WR2", 3) == 0);
    CHECK(root.subjectCn.n == 11 && memcmp(root.subjectCn.p, "GTS Root R1", 11) == 0);
    CHECK(leaf.issuerCn.n == 3 && memcmp(leaf.issuerCn.p, "WR2", 3) == 0);
    CHECK(x509_valid_at(&leaf, NOW));
    CHECK(!x509_valid_at(&leaf, x509_seconds(2020, 1, 1, 0, 0, 0)));
    CHECK(!x509_valid_at(&leaf, x509_seconds(2031, 1, 1, 0, 0, 0)));
    x509_date_string(leaf.notBefore, d);
    printf("leaf valid from %s ", d);
    x509_date_string(leaf.notAfter, d);
    printf("to %s, %d names\n", d, x509_name_count(&leaf));
    CHECK(x509_name_matches(&leaf, "google.com", 10));
    CHECK(x509_name_matches(&leaf, "GOOGLE.COM", 10));
    CHECK(x509_name_matches(&leaf, "www.google.com", 14));
    CHECK(!x509_name_matches(&leaf, "google.com.evil.example", 23));
    CHECK(!x509_name_matches(&leaf, "evilgoogle.com", 14));
    CHECK(!x509_name_matches(&leaf, "", 0));
    CHECK(!x509_name_matches(&leaf, "example.com", 11));
}

static int chain_for(const uint8_t *msgBody, size_t n, Chain *ch, const Cert *anchor,
                     const char *host, uint32_t now, CertList *list)
{
    Span body;
    body.p = msgBody;
    body.n = n;
    if (tls_parse_certificate(body, list) != TLS_OK)
        return -1;
    return chain_check(ch, list, anchor, host, strlen(host), now);
}

static void test_chain(void)
{
    static Chain ch;
    CertList list;
    Cert root = parse(rec_cert_root, sizeof rec_cert_root);
    Cert other = parse(rec_cert_leaf, sizeof rec_cert_leaf);
    uint8_t *msg = dup(rec_certificate + 4, sizeof rec_certificate - 4);
    size_t n = sizeof rec_certificate - 4;

    CHECK(chain_for(msg, n, &ch, &root, "google.com", NOW, &list) == CH_OK);
    CHECK(list.count == 3 && ch.stepCount == 2);
    CHECK(ch.steps[0].cert == 0 && ch.steps[0].issuerIndex == 1);
    CHECK(ch.steps[1].cert == 1 && ch.steps[1].issuerIndex == -1);
    CHECK(chain_for(msg, n, &ch, &root, "www.google.com", NOW, &list) == CH_OK);
    CHECK(chain_for(msg, n, &ch, &root, "example.com", NOW, &list) == CH_HOST);
    CHECK(chain_for(msg, n, &ch, &root, "google.com", x509_seconds(2031, 1, 1, 0, 0, 0), &list) ==
          CH_EXPIRED);
    CHECK(chain_for(msg, n, &ch, &root, "google.com", x509_seconds(2020, 1, 1, 0, 0, 0), &list) ==
          CH_NOT_YET);
    /* Another certificate as the anchor: the path doesn't end at a trusted root. */
    CHECK(chain_for(msg, n, &ch, &other, "google.com", NOW, &list) == CH_UNTRUSTED);
    CHECK(ch.topIssuer.n > 0);
    free(msg);
}

static void test_messages(void)
{
    ServerHello sh;
    uint8_t sid[32];
    uint8_t *m = dup(rec_server_hello, sizeof rec_server_hello);
    HsMsg h;
    int alg;
    Span sig, body;
    CertList list;
    size_t i;

    memcpy(sid, rec_server_hello + 39, 32);
    CHECK(tls_parse_server_hello(m, sizeof rec_server_hello, sid, &sh) == TLS_OK);
    CHECK(sh.share > m && sh.share + TLS_SERVER_SHARE_LEN <= m + sizeof rec_server_hello);
    CHECK(memcmp(sh.share, rec_server_hello + (sh.share - m), TLS_SERVER_SHARE_LEN) == 0);
    sid[0] ^= 1;
    CHECK(tls_parse_server_hello(m, sizeof rec_server_hello, sid, &sh) == TLS_BAD_SESSION);
    sid[0] ^= 1;
    /* The cipher, the version and the group */
    m[39 + 32 + 1] ^= 1;
    CHECK(tls_parse_server_hello(m, sizeof rec_server_hello, sid, &sh) == TLS_BAD_CIPHER);
    m[39 + 32 + 1] ^= 1;
    free(m);

    CHECK(tls_hs_next(rec_server_hello, sizeof rec_server_hello, 0, &h) == TLS_OK && h.type == HS_SERVER_HELLO &&
          h.total == sizeof rec_server_hello);
    body.p = rec_encrypted_extensions + 4;
    body.n = sizeof rec_encrypted_extensions - 4;
    CHECK(tls_check_encrypted_extensions(body) == TLS_OK);
    CHECK(tls_hs_next(rec_certificate_verify, sizeof rec_certificate_verify, 0, &h) == TLS_OK);
    CHECK(tls_parse_cert_verify(h.body, &alg, &sig) == TLS_OK && alg == TLS_SIG_ECDSA_P256 &&
          sig.n > 60 && sig.n < 80);
    CHECK(tls_hs_next(rec_finished, sizeof rec_finished, 0, &h) == TLS_OK && h.type == HS_FINISHED &&
          h.body.n == 32);
    CHECK(tls_hs_next(rec_new_session_ticket, sizeof rec_new_session_ticket, 0, &h) == TLS_OK &&
          h.type == HS_NEW_SESSION_TICKET);
    body.p = rec_certificate + 4;
    body.n = sizeof rec_certificate - 4;
    CHECK(tls_parse_certificate(body, &list) == TLS_OK && list.count == 3);

    /* Several messages in one buffer */
    {
        size_t at = 0, count = 0, n = 0;
        uint8_t *all = malloc(sizeof rec_encrypted_extensions + sizeof rec_certificate +
                              sizeof rec_certificate_verify + sizeof rec_finished);
        memcpy(all + n, rec_encrypted_extensions, sizeof rec_encrypted_extensions);
        n += sizeof rec_encrypted_extensions;
        memcpy(all + n, rec_certificate, sizeof rec_certificate);
        n += sizeof rec_certificate;
        memcpy(all + n, rec_certificate_verify, sizeof rec_certificate_verify);
        n += sizeof rec_certificate_verify;
        memcpy(all + n, rec_finished, sizeof rec_finished);
        n += sizeof rec_finished;
        while (tls_hs_next(all, n, at, &h) == TLS_OK) {
            at += h.total;
            count++;
        }
        CHECK(count == 4 && at == n);
        /* A cut at every length gives only whole messages and then NEED_MORE. */
        for (i = 0; i <= n; i++) {
            uint8_t *cut = dup(all, i);
            size_t pos = 0;
            int r;
            while ((r = tls_hs_next(cut, i, pos, &h)) == TLS_OK)
                pos += h.total;
            CHECK(r == TLS_NEED_MORE);
            free(cut);
        }
        free(all);
    }
}

/* Cuts a message at every length and flips every byte, and gives the parser each result. The
 * parsers must not crash or read past the end. A cut message must not parse as good. */
typedef int (*Parse)(const uint8_t *p, size_t n);

static int p_server_hello(const uint8_t *p, size_t n)
{
    ServerHello sh;
    uint8_t sid[32];
    memcpy(sid, rec_server_hello + 39, 32);
    return tls_parse_server_hello(p, n, sid, &sh);
}

static int p_certificate(const uint8_t *p, size_t n)
{
    CertList list;
    Span b;
    b.p = p + 4;
    b.n = n - 4;
    if (n < 4)
        return TLS_BAD_MSG;
    return tls_parse_certificate(b, &list);
}

static int p_cert_verify(const uint8_t *p, size_t n)
{
    int alg;
    Span s, b;
    if (n < 4)
        return TLS_BAD_MSG;
    b.p = p + 4;
    b.n = n - 4;
    return tls_parse_cert_verify(b, &alg, &s);
}

static int p_ee(const uint8_t *p, size_t n)
{
    Span b;
    if (n < 4)
        return TLS_BAD_MSG;
    b.p = p + 4;
    b.n = n - 4;
    return tls_check_encrypted_extensions(b);
}

static int p_x509(const uint8_t *p, size_t n)
{
    Cert c;
    return x509_parse(p, n, &c);
}

static int p_chain(const uint8_t *p, size_t n)
{
    static Chain ch;
    CertList list;
    Span b;
    Cert root;
    if (n < 4)
        return TLS_BAD_MSG;
    b.p = p + 4;
    b.n = n - 4;
    if (tls_parse_certificate(b, &list) != TLS_OK)
        return TLS_BAD_MSG;
    if (x509_parse(rec_cert_root, sizeof rec_cert_root, &root) != X509_OK)
        return -2;
    return chain_check(&ch, &list, &root, "google.com", 10, NOW);
}

static void damage(const char *name, const uint8_t *msg, size_t n, Parse f, int cutIsBad)
{
    size_t i;
    int good = f(msg, n);
    int goodFlips = 0;
    for (i = 0; i < n; i++) {
        uint8_t *cut = dup(msg, i);
        int r = f(cut, i);
        if (cutIsBad && r == good) {
            failures++;
            printf("FAIL %s: a message cut to %zu of %zu bytes parsed as good\n", name, i, n);
        }
        checks++;
        free(cut);
    }
    for (i = 0; i < n; i++) {
        int bit;
        uint8_t *m = dup(msg, n);
        for (bit = 0; bit < 8; bit++) {
            m[i] ^= (uint8_t)(1 << bit);
            if (f(m, n) == good)
                goodFlips++;
            m[i] ^= (uint8_t)(1 << bit);
        }
        free(m);
    }
    /* Also 0xff and 0x00 in every position */
    for (i = 0; i < n; i++) {
        uint8_t *m = dup(msg, n);
        m[i] = 0xff;
        f(m, n);
        m[i] = 0;
        f(m, n);
        free(m);
    }
    printf("%s: %zu bytes, %d of %zu single-bit damages still parse\n", name, n, goodFlips, n * 8);
}

static void test_damage(void)
{
    uint8_t *der;
    damage("ServerHello", rec_server_hello, sizeof rec_server_hello, p_server_hello, 1);
    damage("EncryptedExtensions", rec_encrypted_extensions, sizeof rec_encrypted_extensions, p_ee, 1);
    damage("Certificate message", rec_certificate, sizeof rec_certificate, p_certificate, 1);
    damage("CertificateVerify", rec_certificate_verify, sizeof rec_certificate_verify, p_cert_verify, 1);
    damage("leaf certificate", rec_cert_leaf, sizeof rec_cert_leaf, p_x509, 1);
    damage("intermediate certificate", rec_cert_intermediate, sizeof rec_cert_intermediate, p_x509, 1);
    damage("root certificate", rec_cert_root, sizeof rec_cert_root, p_x509, 1);
    damage("chain check", rec_certificate, sizeof rec_certificate, p_chain, 0);
    der = NULL;
    (void)der;
}

static void test_builders(void)
{
    uint8_t rnd[32], sid[32], share[TLS_SHARE_LEN], out[2000];
    size_t n, i;
    int r;
    HsMsg h;
    for (i = 0; i < 32; i++) {
        rnd[i] = (uint8_t)i;
        sid[i] = (uint8_t)(100 + i);
    }
    memset(share, 7, sizeof share);
    n = tls_build_client_hello(out, sizeof out, rnd, sid, share, "google.com", 10);
    CHECK(n > 1216 && n < 1500);
    r = tls_hs_next(out, n, 0, &h);
    CHECK(r == TLS_OK && h.type == HS_CLIENT_HELLO && h.total == n);
    CHECK(memcmp(out + 6, rnd, 32) == 0 && out[38] == 32 && memcmp(out + 39, sid, 32) == 0);
    CHECK(memmem(out, n, "google.com", 10) != NULL);
    {
        /* The extension lengths add up to the message. */
        size_t at = 4 + 2 + 32 + 1 + 32;
        size_t suites = (size_t)out[at] << 8 | out[at + 1];
        size_t ext;
        at += 2 + suites + 2;
        ext = (size_t)out[at] << 8 | out[at + 1];
        CHECK(at + 2 + ext == n);
        at += 2;
        while (at < n) {
            size_t len = (size_t)out[at + 2] << 8 | out[at + 3];
            at += 4 + len;
        }
        CHECK(at == n);
    }
    CHECK(tls_build_client_hello(out, n - 1, rnd, sid, share, "google.com", 10) == 0);
    CHECK(tls_build_client_hello(out, sizeof out, rnd, sid, share, "", 0) == 0);
    CHECK(tls_build_client_hello(out, sizeof out, rnd, sid, share, "x", 300) == 0);
    /* Exact-size output buffers of every smaller size must not be overrun. */
    for (i = 0; i < n; i += 37) {
        uint8_t *small = malloc(i ? i : 1);
        CHECK(tls_build_client_hello(small, i, rnd, sid, share, "google.com", 10) == 0);
        free(small);
    }
}

static void test_records(void)
{
    RecHdr h;
    uint8_t hdr[5] = {23, 3, 3, 0x40, 0x11};
    uint8_t body[8] = {1, 2, 3, 22, 0, 0, 0, 0};
    size_t len;
    uint8_t type;
    CHECK(tls_record_header(hdr, 4, &h) == TLS_NEED_MORE);
    CHECK(tls_record_header(hdr, 5, &h) == TLS_OK && h.type == 23 && h.len == 16401);
    hdr[3] = 0x41;
    hdr[4] = 0x01;
    CHECK(tls_record_header(hdr, 5, &h) == TLS_BAD_RECORD); /* 16641 is too long */
    hdr[0] = 99;
    hdr[3] = 0;
    CHECK(tls_record_header(hdr, 5, &h) == TLS_BAD_RECORD);
    hdr[0] = 22;
    hdr[1] = 5;
    CHECK(tls_record_header(hdr, 5, &h) == TLS_BAD_RECORD);
    CHECK(tls_inner(body, 8, &len, &type) == TLS_OK && type == 22 && len == 3);
    memset(body, 0, 8);
    CHECK(tls_inner(body, 8, &len, &type) == TLS_BAD_RECORD);
    CHECK(tls_inner(body, 0, &len, &type) == TLS_BAD_RECORD);
    CHECK(ct_equal((const uint8_t *)"abcd", (const uint8_t *)"abcd", 4));
    CHECK(!ct_equal((const uint8_t *)"abcd", (const uint8_t *)"abce", 4));
    CHECK(strcmp(tls_alert_name(48), "unknown_ca") == 0);
}

int main(void)
{
    test_certificates();
    test_chain();
    test_messages();
    test_builders();
    test_records();
    test_damage();
    printf("%d checks, %d failures\n", checks, failures);
    return failures != 0;
}
