/*
 * The TLS 1.3 handshake and record layer of the HTTPS demo. Hs.h describes it.
 *
 * The order of the cryptographic steps follows runtime/tests/tls_device.rs and mac/OmTls. This
 * file adds the real server: it reads each record as it arrives, queues the steps it needs, and
 * waits only where the protocol forces it. The device keeps every secret. The program holds
 * handles to them and never sees their bytes.
 */
#include <string.h>

#include "Hs.h"
#include "Log.h"
#include "OmSteps.h"
#include "X509.h"

#define REC_DEV 16640   /* A record of the largest size, with its tag */
#define FLIGHT 20480    /* The server's handshake messages after the ServerHello */
#define CH_MAX 1500
#define SH_MAX 1400
#define REQ_MAX 700
#define CV_HOLE 98

enum { S_IDLE, S_KEYGEN, S_SH, S_ENC, S_VERIFY, S_APP, S_FAIL, S_DONE };
enum { E_EE, E_CERT, E_CV, E_FIN, E_NONE };

static HsHooks hk;
static int state;
static int expect;
static char hostName[256];
static char pathName[200];
static size_t hostLen;
static Cert anchorCert;
static const uint8_t *anchorBytes;
static size_t anchorLen;

/* Mac-side buffers */
static uint8_t rndB[64], shareB[TLS_SHARE_LEN], chB[CH_MAX], shB[SH_MAX], sid[32];
static size_t chLen, shLen;
static uint8_t hsBuf[FLIGHT];
static size_t hsLen, hsPos;
static uint8_t pt[REC_DEV];
static size_t ptLen; /* The length of the ciphertext the plaintext came from */
static int ptApp;    /* Whether the pending plaintext is from an application-keys record */
static uint8_t expectedFin[32], serverFin[32];
static uint8_t sealedFin[53], sealedReq[REQ_MAX + 17], sealedClose[19];
static size_t reqLen;
static uint8_t txAll[6 + 58 + 5 + REQ_MAX + 17 + 8];
static Chain chain;
static unsigned long hsSeq, appSeq;
static size_t leafKeyOff;
static int checksQueued, cvQueued;

/* The device's memory, by the names the log shows */
static OMMem rnd, share, labm, chm, shm, rec, flight, hsh, cvcm, anch, aadm, outm, flag, ones;
static OMMem t, ks, z, early, dE, e, hs, cHs, sHs, ck, civ, sk, siv, cfk, sfk, dH, master, cAp, sAp, cak,
    caiv, sak, saiv;

static OMEvent pendingEv;
static int pending;      /* 0 none, 1 keygen, 2 plaintext, 3 verification */
static unsigned long stageStart;

/* ------------------------------------------------------------------ labels */

typedef struct {
    short off, len, hole;
} Label;

static const unsigned char emptyHash[32] = {
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};

static unsigned char labels[320];
static short labelLen;
static Label lDerived, lChs, lShs, lCap, lSap, lKey, lIv, lFin;
static unsigned char cvc[130];

static Label makeLabel(const char *name, const unsigned char *context, short ctxLen, short len,
                       int hole)
{
    Label l;
    short n = 0, i;
    while (name[n])
        n++;
    l.off = labelLen;
    labels[labelLen++] = (unsigned char)(len >> 8);
    labels[labelLen++] = (unsigned char)len;
    labels[labelLen++] = (unsigned char)(6 + n);
    for (i = 0; i < 6; i++)
        labels[labelLen++] = (unsigned char)"tls13 "[i];
    for (i = 0; i < n; i++)
        labels[labelLen++] = (unsigned char)name[i];
    labels[labelLen++] = hole ? 32 : (unsigned char)ctxLen;
    l.hole = labelLen;
    if (hole) {
        for (i = 0; i < 32; i++)
            labels[labelLen++] = 0;
    } else {
        for (i = 0; i < ctxLen; i++)
            labels[labelLen++] = context[i];
    }
    l.len = labelLen - l.off;
    return l;
}

static void makeLabels(void)
{
    short i;
    labelLen = 0;
    lDerived = makeLabel("derived", emptyHash, 32, 32, 0);
    lChs = makeLabel("c hs traffic", NULL, 0, 32, 1);
    lShs = makeLabel("s hs traffic", NULL, 0, 32, 1);
    lCap = makeLabel("c ap traffic", NULL, 0, 32, 1);
    lSap = makeLabel("s ap traffic", NULL, 0, 32, 1);
    lKey = makeLabel("key", NULL, 0, 32, 0);
    lIv = makeLabel("iv", NULL, 0, 12, 0);
    lFin = makeLabel("finished", NULL, 0, 32, 0);
    for (i = 0; i < 64; i++)
        cvc[i] = 0x20;
    for (i = 0; i < 33; i++)
        cvc[64 + i] = (unsigned char)"TLS 1.3, server CertificateVerify"[i];
    cvc[97] = 0;
    for (i = 98; i < 130; i++)
        cvc[i] = 0;
}

/* ------------------------------------------------------------------ helpers */

static void fail(int message, const char *a0, const char *a1)
{
    if (state == S_FAIL || state == S_DONE)
        return;
    state = S_FAIL;
    pending = 0;
    LogDo("the handshake stops. Nothing more is sent.");
    hk.fail(message, a0, a1);
}

static void failDevice(OSErr err)
{
    char num[16];
    LogFormat(num, sizeof num, "%d", (int)err);
    fail(fmDevice, num, NULL);
}

static void mark(int what, const char *label)
{
    OSErr err = OsMark(&pendingEv, label);
    pending = what;
    stageStart = OsNow();
    if (err || osErr) {
        if (!err)
            err = osErr;
        osErr = noErr;
        pending = 0;
        failDevice(err);
    }
}

static void nameOfCert(int index, char *out, size_t cap)
{
    const Cert *c = &chain.certs[index];
    size_t n = c->subjectCn.n < cap - 1 ? c->subjectCn.n : cap - 1;
    memcpy(out, c->subjectCn.p, n);
    out[n] = 0;
}

static void copyText(Span s, char *out, size_t cap)
{
    size_t n = s.n < cap - 1 ? s.n : cap - 1, i;
    for (i = 0; i < n; i++)
        out[i] = s.p[i] >= 32 && s.p[i] < 127 ? (char)s.p[i] : '?';
    out[n] = 0;
}

static void hdr5(uint8_t *h, uint8_t type, size_t len)
{
    h[0] = type;
    h[1] = 3;
    h[2] = 3;
    h[3] = (uint8_t)(len >> 8);
    h[4] = (uint8_t)len;
}

static void freeAll(void)
{
    OMMem *all[] = {&rnd, &share, &labm, &chm, &shm, &rec, &flight, &hsh, &cvcm, &anch, &aadm, &outm,
                    &flag, &ones, &t, &ks, &z, &early, &dE, &e, &hs, &cHs, &sHs, &ck, &civ, &sk, &siv,
                    &cfk, &sfk, &dH, &master, &cAp, &sAp, &cak, &caiv, &sak, &saiv};
    short i;
    for (i = 0; i < (short)(sizeof all / sizeof all[0]); i++) {
        if (*all[i]) {
            OsFree(*all[i]);
            *all[i] = 0;
        }
    }
}

/* ------------------------------------------------------------------ start */

int HsBegin(const char *host, size_t len, const char *path, const uint8_t *anchorDer,
            size_t anchorSize, const HsHooks *hooks)
{
    size_t i;
    if (len == 0 || len >= sizeof hostName || strlen(path) >= sizeof pathName)
        return -1;
    memset(&chain, 0, sizeof chain);
    hk = *hooks;
    memcpy(hostName, host, len);
    hostName[len] = 0;
    hostLen = len;
    strcpy(pathName, path);
    anchorBytes = anchorDer;
    anchorLen = anchorSize;
    if (x509_parse(anchorDer, anchorSize, &anchorCert) != X509_OK)
        return -2;
    makeLabels();
    hsLen = hsPos = 0;
    hsSeq = appSeq = 0;
    checksQueued = cvQueued = 0;
    expect = E_EE;
    pending = 0;
    osErr = noErr;
    for (i = 0; i < sizeof sid; i++)
        sid[i] = 0;

    LogDo("start: the program asks the device for the secrets of the key exchange");
    rnd = OsAlloc("rnd", 64, "32 bytes for the ClientHello random and 32 for the session ID");
    share = OsAlloc("share", TLS_SHARE_LEN, "our X25519MLKEM768 key share");
    labm = OsAlloc("labm", labelLen, "the HKDF labels, with room for transcript hashes");
    chm = OsAlloc("chm", CH_MAX, "the ClientHello, for the transcript");
    shm = OsAlloc("shm", SH_MAX, "the ServerHello, for the transcript and the key exchange");
    rec = OsAlloc("rec", REC_DEV, "one record from the server, opened in place");
    flight = OsAlloc("flight", FLIGHT, "the server's handshake messages in the clear");
    hsh = OsAlloc("hsh", 512, "hashes of the transcript and of the certificates");
    cvcm = OsAlloc("cvcm", 130, "the text that the CertificateVerify signature covers");
    anch = OsAlloc("anch", (long)anchorCert.key.n, "the trusted root's RSA key");
    aadm = OsAlloc("aadm", 32, "record headers, which the cipher also checks");
    outm = OsAlloc("outm", 1024, "what we send: Finished, the request, close_notify");
    flag = OsAlloc("flag", 8, "one byte for each signature check that passed");
    ones = OsAlloc("ones", 8, "a source of 1 bytes for the flags");
    OsPut(labm, 0, labels, labelLen, "the HKDF labels");
    OsPut(cvcm, 0, cvc, 130, "the CertificateVerify context, with a hole for the transcript hash");
    OsPut(anch, 0, anchorCert.key.p, (long)anchorCert.key.n, "the root's key, from the program's resource");
    {
        uint8_t zero[8], one[8];
        for (i = 0; i < 8; i++) {
            zero[i] = 0;
            one[i] = 1;
        }
        OsPut(flag, 0, zero, 8, "clear the flags");
        OsPut(ones, 0, one, 8, "the 1 bytes");
    }
    t = OsShaInit("t", "the running hash of the handshake messages");
    OsRandom(rnd, 0, 64, "the ClientHello random and the session ID");
    ks = OsKeygen("ks", share, 0, "our key pair for X25519 and ML-KEM-768. The private keys stay on the device");
    OsGet(rndB, rnd, 0, 64, "the random bytes, which are public");
    OsGet(shareB, share, 0, TLS_SHARE_LEN, "our key share, which is public");
    state = S_KEYGEN;
    mark(1, "the random bytes and the key share are ready");
    return state == S_FAIL ? -3 : 0;
}

/* ------------------------------------------------------------------ the ServerHello */

static void keySchedule(size_t shareOff)
{
    e = OsFinish("e", ks, shm, shareOff,
                 "the shared secret from X25519 and ML-KEM-768 together");
    z = OsHkdfZero("z", "32 zero bytes, the input where a TLS 1.3 secret has no value");
    early = OsHkdfExtract("early", z, z, "the early secret");
    dE = OsHkdfExpand("dE", early, labm, lDerived.off, lDerived.len, 32, "derive the salt for the handshake secret");
    hs = OsHkdfExtract("hs", dE, e, "the handshake secret");
    {
        OMMem t1 = OsShaCopy("t1", t, "the transcript through the ServerHello");
        OsShaFinal(t1, labm, lChs.hole, "its hash goes into the client label");
    }
    OsCopy(labm, lChs.hole, labm, lShs.hole, 32, "and into the server label");
    cHs = OsHkdfExpand("cHs", hs, labm, lChs.off, lChs.len, 32, "the client's handshake traffic secret");
    sHs = OsHkdfExpand("sHs", hs, labm, lShs.off, lShs.len, 32, "the server's handshake traffic secret");
    ck = OsHkdfExpand("ck", cHs, labm, lKey.off, lKey.len, 32, "the client's handshake key");
    civ = OsHkdfExpand("civ", cHs, labm, lIv.off, lIv.len, 12, "the client's handshake IV");
    sk = OsHkdfExpand("sk", sHs, labm, lKey.off, lKey.len, 32, "the server's handshake key");
    siv = OsHkdfExpand("siv", sHs, labm, lIv.off, lIv.len, 12, "the server's handshake IV");
    cfk = OsHkdfExpand("cfk", cHs, labm, lFin.off, lFin.len, 32, "the key for the client's Finished");
    sfk = OsHkdfExpand("sfk", sHs, labm, lFin.off, lFin.len, 32, "the key for checking the server's Finished");
    dH = OsHkdfExpand("dH", hs, labm, lDerived.off, lDerived.len, 32, "derive the salt for the master secret");
    master = OsHkdfExtract("master", dH, z, "the master secret");
    OsFree(e);
    e = 0;
    OsFree(early);
    early = 0;
    OsFree(dE);
    dE = 0;
    OsFree(dH);
    dH = 0;
    OsFree(hs);
    hs = 0;
    OsFree(cHs);
    cHs = 0;
    OsFree(sHs);
    sHs = 0;
    ks = 0; /* The key exchange's state is gone: finish took it. */
}

static void onServerHello(const uint8_t *frag, size_t len)
{
    HsMsg m;
    ServerHello sh;
    int r;
    char num[8];
    r = tls_hs_next(frag, len, 0, &m);
    if (r != TLS_OK || m.total != len || m.type != HS_SERVER_HELLO) {
        if (r == TLS_OK && m.type != HS_SERVER_HELLO)
            fail(fmUnexpected, "handshake", NULL);
        else
            fail(fmMessage, "ServerHello", NULL);
        return;
    }
    if (len > SH_MAX) {
        fail(fmTooBig, NULL, NULL);
        return;
    }
    r = tls_parse_server_hello(frag, len, sid, &sh);
    LogDo("parsed the ServerHello: %s", r == TLS_OK ? "TLS 1.3, ChaCha20-Poly1305, X25519MLKEM768, key share of 1120 bytes" : "it is not acceptable");
    switch (r) {
    case TLS_OK:
        break;
    case TLS_NOT_TLS13: fail(fmNotTls13, NULL, NULL); return;
    case TLS_BAD_CIPHER: fail(fmCipher, NULL, NULL); return;
    case TLS_BAD_GROUP: fail(fmGroup, NULL, NULL); return;
    case TLS_BAD_SESSION: fail(fmSession, NULL, NULL); return;
    case TLS_HELLO_RETRY: fail(fmRetry, NULL, NULL); return;
    default:
        (void)num;
        fail(fmMessage, "ServerHello", NULL);
        return;
    }
    memcpy(shB, frag, len);
    shLen = len;
    hk.fact(factVersion, "TLS 1.3");
    hk.fact(factGroup, "X25519MLKEM768");
    hk.fact(factCipher, "ChaCha20-Poly1305");
    OsPut(shm, 0, shB, (long)shLen, "ServerHello");
    OsShaUpdate(t, shm, 0, (unsigned long)shLen, "add the ServerHello to the transcript");
    keySchedule((size_t)(sh.share - frag));
    state = S_ENC;
}

/* ------------------------------------------------------------------ the server's flight */

static void queueOpen(const uint8_t *frag, size_t len, int app)
{
    uint8_t h[5];
    OMMem key = app ? sak : sk, iv = app ? saiv : siv;
    unsigned long seq = app ? appSeq++ : hsSeq++;
    if (len < 17) {
        fail(fmRecord, NULL, NULL);
        return;
    }
    if (!app && hsLen + (len - 16) > FLIGHT) {
        fail(fmTooBig, NULL, NULL);
        return;
    }
    hdr5(h, REC_APPDATA, len);
    OsPut(aadm, 0, h, 5, "the record header, which the cipher also checks");
    OsPut(rec, 0, frag, (long)len, "a record from the server, still sealed");
    OsOpenRecord(key, iv, 0, seq, aadm, 0, 5, rec, 0, len,
                 "open the record. A bad tag stops every step behind it");
    if (!app)
        OsCopy(rec, 0, flight, hsLen, len - 16, "keep the handshake bytes together for the hashes and the checks");
    OsGet(pt, rec, 0, (long)(len - 16), "the record in the clear, so the program can read the messages");
    ptLen = len;
    ptApp = app;
    mark(2, "the record is open");
}

static void queueChain(const CertList *list)
{
    int i;
    (void)list;
    for (i = 0; i < chain.stepCount; i++) {
        const Cert *c = &chain.certs[chain.steps[i].cert];
        const Cert *issuer = chain.steps[i].issuerIndex < 0 ? &anchorCert : &chain.certs[chain.steps[i].issuerIndex];
        OMMem ts = OsShaInit("ts", "hash a certificate's signed part");
        OsShaUpdate(ts, flight, (unsigned long)(c->tbs.p - hsBuf), (unsigned long)c->tbs.n,
                    "the part of the certificate that is signed");
        OsShaFinal(ts, hsh, 128 + 32UL * (unsigned)i, "its SHA-256 hash");
        OsVerifyRsa(chain.steps[i].issuerIndex < 0 ? anch : flight,
                    chain.steps[i].issuerIndex < 0 ? 0 : (unsigned long)(issuer->key.p - hsBuf),
                    (unsigned long)issuer->key.n, flight, (unsigned long)(c->sig.p - hsBuf),
                    (unsigned long)c->sig.n, hsh, 128 + 32UL * (unsigned)i,
                    chain.steps[i].issuerIndex < 0 ? "the root signed this certificate"
                                                   : "the next certificate in the chain signed this one");
        OsCopy(ones, 0, flag, 1 + (unsigned long)i, 1, "note that this check passed");
    }
}

static void onCertificate(const HsMsg *m, size_t off)
{
    CertList list;
    int r, code;
    char a[64], b[64];
    r = tls_parse_certificate(m->body, &list);
    if (r != TLS_OK) {
        fail(r == TLS_TOO_BIG ? fmTooBig : fmMessage, "Certificate", NULL);
        return;
    }
    LogDo("parsed the Certificate message: %d certificates, %lu bytes", list.count, (unsigned long)m->total);
    code = chain_check(&chain, &list, &anchorCert, hostName, hostLen, hk.now());
    if (code == CH_OK) {
        char date1[11], date2[11];
        copyText(chain.certs[0].issuerCn, a, sizeof a);
        copyText(chain.certs[0].subjectCn, b, sizeof b);
        x509_date_string(chain.certs[0].notBefore, date1);
        x509_date_string(chain.certs[0].notAfter, date2);
        LogDo("checked the chain: names include %s, valid %s to %s, signed by %s, ends at the trusted root", hostName, date1, date2, a);
        hk.fact(factSigner, a);
        hk.fact(factSubject, b);
    } else {
        copyText(chain.certs[chain.badIndex].subjectCn, a, sizeof a);
        LogDo("checked the chain: certificate %d (%s) failed check %d", chain.badIndex, a, code);
        copyText(chain.topIssuer, b, sizeof b);
        switch (code) {
        case CH_EMPTY: fail(fmChainEmpty, NULL, NULL); break;
        case CH_BAD_CERT: {
            char num[8];
            LogFormat(num, sizeof num, "%d", chain.badIndex + 1);
            fail(fmChainBad, num, NULL);
            break;
        }
        case CH_NO_NAMES: fail(fmNoNames, NULL, NULL); break;
        case CH_HOST: fail(fmHost, hostName, NULL); break;
        case CH_LEAF_KEY: fail(fmLeafKey, NULL, NULL); break;
        case CH_EXPIRED: fail(fmExpired, a, NULL); break;
        case CH_NOT_YET: fail(fmNotYet, a, NULL); break;
        case CH_NOT_CA: fail(fmNotCa, a, NULL); break;
        case CH_PATHLEN: fail(fmPathLen, a, NULL); break;
        case CH_UNTRUSTED: fail(fmUntrusted, b, NULL); break;
        case CH_BAD_ALG: fail(fmBadAlg, a, NULL); break;
        default: fail(fmBadKey, a, NULL); break;
        }
        return;
    }
    leafKeyOff = (size_t)(chain.certs[0].key.p - hsBuf);
    OsShaUpdate(t, flight, off, m->total, "add the Certificate message to the transcript");
    {
        OMMem tcv = OsShaCopy("tcv", t, "the transcript through the Certificate");
        OMMem sc;
        OsShaFinal(tcv, cvcm, CV_HOLE, "its hash goes into the context that the server signed");
        sc = OsShaInit("sc", "hash that context");
        OsShaUpdate(sc, cvcm, 0, 130, "64 spaces, the label and the transcript hash");
        OsShaFinal(sc, hsh, 0, "the digest the server's signature must match");
    }
    queueChain(&list);
    checksQueued = 1;
    expect = E_CV;
}

static void onCertVerify(const HsMsg *m, size_t off)
{
    int alg;
    Span sig;
    if (tls_parse_cert_verify(m->body, &alg, &sig) != TLS_OK) {
        fail(fmMessage, "CertificateVerify", NULL);
        return;
    }
    LogDo("parsed CertificateVerify: ecdsa_secp256r1_sha256, signature of %lu bytes", (unsigned long)sig.n);
    if (alg != TLS_SIG_ECDSA_P256) {
        fail(fmCertAlg, NULL, NULL);
        return;
    }
    OsVerifyEc(flight, leafKeyOff, 65, flight, (unsigned long)(sig.p - hsBuf), (unsigned long)sig.n, hsh, 0,
               "the server's key signed the handshake. This proves it holds the certificate's key");
    OsCopy(ones, 0, flag, 0, 1, "note that this check passed");
    cvQueued = 1;
    OsShaUpdate(t, flight, off, m->total, "add CertificateVerify to the transcript");
    expect = E_FIN;
}

static void onFinished(const HsMsg *m, size_t off)
{
    uint8_t h[5], tx[4];
    uint8_t reqBuf[REQ_MAX + 1];
    unsigned long n;
    OMMem tf, ta;
    if (m->body.n != 32) {
        fail(fmMessage, "Finished", NULL);
        return;
    }
    memcpy(serverFin, m->body.p, 32);
    LogDo("parsed Finished: 32 bytes of MAC");
    tf = OsShaCopy("tf", t, "the transcript through CertificateVerify");
    OsShaFinal(tf, hsh, 32, "its hash");
    OsHmac(sfk, hsh, 32, 32, hsh, 64, "what the server's Finished should be");
    OsGet(expectedFin, hsh, 64, 32, "the expected Finished, to compare with the server's");
    OsShaUpdate(t, flight, off, m->total, "add the server's Finished to the transcript");
    ta = OsShaCopy("ta", t, "the transcript through the server's Finished");
    OsShaFinal(ta, hsh, 96, "its hash, for the traffic keys and our Finished");
    OsCopy(hsh, 96, labm, lCap.hole, 32, "into the client label");
    OsCopy(hsh, 96, labm, lSap.hole, 32, "into the server label");
    cAp = OsHkdfExpand("cAp", master, labm, lCap.off, lCap.len, 32, "the client's application traffic secret");
    sAp = OsHkdfExpand("sAp", master, labm, lSap.off, lSap.len, 32, "the server's application traffic secret");
    cak = OsHkdfExpand("cak", cAp, labm, lKey.off, lKey.len, 32, "the client's application key");
    caiv = OsHkdfExpand("caiv", cAp, labm, lIv.off, lIv.len, 12, "the client's application IV");
    sak = OsHkdfExpand("sak", sAp, labm, lKey.off, lKey.len, 32, "the server's application key");
    saiv = OsHkdfExpand("saiv", sAp, labm, lIv.off, lIv.len, 12, "the server's application IV");
    OsFree(master);
    master = 0;
    OsFree(cAp);
    cAp = 0;
    OsFree(sAp);
    sAp = 0;
    OsFree(z);
    z = 0;
    /* Our Finished, sealed with the client handshake key */
    tx[0] = HS_FINISHED;
    tx[1] = 0;
    tx[2] = 0;
    tx[3] = 32;
    OsPut(outm, 0, tx, 4, "the Finished header");
    OsHmac(cfk, hsh, 96, 32, outm, 4, "our Finished: a MAC of the transcript");
    tx[0] = REC_HANDSHAKE;
    OsPut(outm, 36, tx, 1, "the inner content type, handshake");
    hdr5(h, REC_APPDATA, 53);
    OsPut(aadm, 8, h, 5, "the header of our Finished record");
    OsSeal(ck, civ, 0, 0, aadm, 8, 5, outm, 0, 37, "seal our Finished");
    OsGet(sealedFin, outm, 0, 53, "the sealed Finished, ready to send once the checks pass");
    /* The request, sealed with the client application key */
    n = 0;
    {
        const char *parts[5];
        short i;
        parts[0] = "GET ";
        parts[1] = pathName;
        parts[2] = " HTTP/1.0\r\nHost: ";
        parts[3] = hostName;
        parts[4] = "\r\nConnection: close\r\n\r\n";
        for (i = 0; i < 5; i++) {
            size_t k = strlen(parts[i]);
            if (n + k >= REQ_MAX) {
                fail(fmNoSpace, NULL, NULL);
                return;
            }
            memcpy(reqBuf + n, parts[i], k);
            n += k;
        }
    }
    reqLen = n;
    reqBuf[n] = REC_APPDATA;
    OsPut(outm, 256, reqBuf, (long)n + 1, "the HTTP request and its inner content type");
    hdr5(h, REC_APPDATA, n + 17);
    OsPut(aadm, 16, h, 5, "the header of the request record");
    OsSeal(cak, caiv, 0, 0, aadm, 16, 5, outm, 256, n + 1, "seal the request");
    OsGet(sealedReq, outm, 256, (long)n + 17, "the sealed request");
    {
        uint8_t alert[3];
        alert[0] = 1;
        alert[1] = 0;
        alert[2] = REC_ALERT;
        OsPut(outm, 768, alert, 3, "a close_notify alert and its inner content type");
        hdr5(h, REC_APPDATA, 19);
        OsPut(aadm, 24, h, 5, "the header of the close_notify record");
        OsSeal(cak, caiv, 0, 1, aadm, 24, 5, outm, 768, 3, "seal close_notify, for the end of the response");
        OsGet(sealedClose, outm, 768, 19, "the sealed close_notify");
    }
    OsFree(sfk);
    sfk = 0;
    OsFree(sk);
    sk = 0;
    OsFree(siv);
    siv = 0;
    OsFree(cfk);
    cfk = 0;
    OsFree(ck);
    ck = 0;
    OsFree(civ);
    civ = 0;
    expect = E_NONE;
    state = S_VERIFY;
    mark(3, "the checks, our Finished and the request are done");
}

static void processMessages(void)
{
    for (;;) {
        HsMsg m;
        size_t off = hsPos;
        int r = tls_hs_next(hsBuf, hsLen, hsPos, &m);
        if (state != S_ENC)
            return;
        if (r == TLS_NEED_MORE)
            return;
        if (r != TLS_OK) {
            fail(fmTooBig, NULL, NULL);
            return;
        }
        hsPos += m.total;
        switch (expect) {
        case E_EE:
            if (m.type != HS_ENCRYPTED_EXT) {
                fail(fmUnexpected, "handshake", NULL);
                return;
            }
            if (tls_check_encrypted_extensions(m.body) != TLS_OK) {
                fail(fmMessage, "EncryptedExtensions", NULL);
                return;
            }
            LogDo("parsed EncryptedExtensions: %lu bytes", (unsigned long)m.total);
            OsShaUpdate(t, flight, off, m.total, "add EncryptedExtensions to the transcript");
            expect = E_CERT;
            break;
        case E_CERT:
            if (m.type == HS_CERT_REQUEST) {
                fail(fmCertReq, NULL, NULL);
                return;
            }
            if (m.type != HS_CERTIFICATE) {
                fail(fmUnexpected, "handshake", NULL);
                return;
            }
            onCertificate(&m, off);
            break;
        case E_CV:
            if (m.type != HS_CERT_VERIFY) {
                fail(fmUnexpected, "handshake", NULL);
                return;
            }
            onCertVerify(&m, off);
            break;
        case E_FIN:
            if (m.type != HS_FINISHED) {
                fail(fmUnexpected, "handshake", NULL);
                return;
            }
            onFinished(&m, off);
            return;
        default:
            fail(fmUnexpected, "handshake", NULL);
            return;
        }
        if (state == S_FAIL)
            return;
    }
}

/* ------------------------------------------------------------------ plaintext arrives */

static void onAlert(const uint8_t *p, size_t n)
{
    if (n != 2) {
        fail(fmRecord, NULL, NULL);
        return;
    }
    LogDo("received an alert: %s (%d)", tls_alert_name(p[1]), (int)p[1]);
    if (p[1] == 0 && state == S_APP) {
        hk.fact(factCloseNotify, "");
        state = S_DONE;
        hk.done();
        return;
    }
    {
        char name[40];
        LogFormat(name, sizeof name, "%s", tls_alert_name(p[1]));
        fail(fmAlert, name, NULL);
    }
}

static void onPlaintext(void)
{
    size_t clen;
    uint8_t type;
    if (tls_inner(pt, ptLen - 16, &clen, &type) != TLS_OK) {
        fail(fmRecord, NULL, NULL);
        return;
    }
    LogDo("record opened: content type %s, %lu bytes",
          type == REC_HANDSHAKE ? "handshake" : type == REC_APPDATA ? "application data" : type == REC_ALERT ? "alert" : "other",
          (unsigned long)clen);
    if (!ptApp) {
        if (type == REC_HANDSHAKE) {
            memcpy(hsBuf + hsLen, pt, clen);
            hsLen += clen;
            processMessages();
        } else if (type == REC_ALERT) {
            onAlert(pt, clen);
        } else {
            fail(fmUnexpected, "record", NULL);
        }
        return;
    }
    if (type == REC_APPDATA) {
        hk.response(pt, clen);
    } else if (type == REC_ALERT) {
        onAlert(pt, clen);
    } else if (type == REC_HANDSHAKE) {
        size_t pos = 0;
        HsMsg m;
        while (tls_hs_next(pt, clen, pos, &m) == TLS_OK) {
            pos += m.total;
            if (m.type == HS_NEW_SESSION_TICKET) {
                LogDo("received NewSessionTicket, %lu bytes. The program doesn't resume sessions, so it ignores it", (unsigned long)m.total);
            } else if (m.type == HS_KEY_UPDATE) {
                fail(fmKeyUpdate, NULL, NULL);
                return;
            } else {
                fail(fmUnexpected, "handshake", NULL);
                return;
            }
        }
        if (pos != clen)
            fail(fmMessage, "handshake", NULL);
    } else {
        fail(fmUnexpected, "record", NULL);
    }
}

/* ------------------------------------------------------------------ verification results */

static void diagnose(OSErr err, int fallback)
{
    /* A step failed, so the steps behind it didn't run. The flags show which checks passed. */
    uint8_t f[8];
    int i;
    char a[64], num[16];
    OsGet(f, flag, 0, 8, "which signature checks passed before the failure");
    if (OsWait("read the flags") != noErr) {
        fail(fallback, NULL, NULL);
        return;
    }
    LogDo("the flags: certificate verify %d, chain checks %d %d %d", f[0], f[1], f[2], f[3]);
    for (i = 0; i < chain.stepCount && checksQueued; i++) {
        if (!f[1 + i]) {
            nameOfCert(chain.steps[i].cert, a, sizeof a);
            fail(fmSigChain, a, NULL);
            return;
        }
    }
    if (!f[0] && cvQueued) {
        fail(fmSigVerify, NULL, NULL);
        return;
    }
    if (fallback == fmDevice) {
        LogFormat(num, sizeof num, "%d", (int)err);
        fail(fmDevice, num, NULL);
    } else {
        fail(fallback, NULL, NULL);
    }
}

static void onVerified(void)
{
    uint8_t h[5];
    size_t n = 0;
    if (!ct_equal(expectedFin, serverFin, 32)) {
        LogDo("the server's Finished does not match what the device computed");
        fail(fmFinished, NULL, NULL);
        return;
    }
    LogDo("the server's Finished matches, so the server has the same keys. The checks all passed");
    txAll[n++] = REC_CCS;
    txAll[n++] = 3;
    txAll[n++] = 3;
    txAll[n++] = 0;
    txAll[n++] = 1;
    txAll[n++] = 1;
    hdr5(h, REC_APPDATA, 53);
    memcpy(txAll + n, h, 5);
    n += 5;
    memcpy(txAll + n, sealedFin, 53);
    n += 53;
    hdr5(h, REC_APPDATA, reqLen + 17);
    memcpy(txAll + n, h, 5);
    n += 5;
    memcpy(txAll + n, sealedReq, reqLen + 17);
    n += reqLen + 17;
    state = S_APP;
    appSeq = 0;
    hk.send(txAll, n);
    LogDo("sent our change_cipher_spec, Finished and the request: %lu bytes", (unsigned long)n);
    hk.connected();
}

/* ------------------------------------------------------------------ the engine's entries */

static void onKeygen(void)
{
    chLen = tls_build_client_hello(chB, sizeof chB, rndB, rndB + 32, shareB, hostName, hostLen);
    memcpy(sid, rndB + 32, 32);
    if (!chLen) {
        fail(fmMessage, "ClientHello", NULL);
        return;
    }
    LogDo("built the ClientHello: %lu bytes, with server name %s and one key share", (unsigned long)chLen, hostName);
    OsPut(chm, 0, chB, (long)chLen, "ClientHello");
    OsShaUpdate(t, chm, 0, (unsigned long)chLen, "add the ClientHello to the transcript");
    {
        uint8_t out[5 + CH_MAX];
        hdr5(out, REC_HANDSHAKE, chLen);
        out[1] = 3;
        out[2] = 1;
        memcpy(out + 5, chB, chLen);
        hk.send(out, 5 + chLen);
    }
    state = S_SH;
}

void HsPoll(void)
{
    Boolean done;
    OSErr err;
    unsigned long t0;
    if (!pending)
        return;
    err = OsDone(pendingEv, pending == 1 ? "the key share" : pending == 2 ? "the record" : "the verification", &done);
    if (!done && !err)
        return;
    t0 = pending;
    pending = 0;
    if (err) {
        if (t0 == 3)
            diagnose(err, fmDevice);
        else if (t0 == 2)
            diagnose(err, fmDecrypt);
        else
            failDevice(err);
        return;
    }
    if (t0 == 1)
        onKeygen();
    else if (t0 == 2)
        onPlaintext();
    else
        onVerified();
}

int HsWaiting(void)
{
    return pending != 0;
}

int HsCanTake(void)
{
    return pending == 0 && state != S_FAIL && state != S_DONE && state != S_VERIFY;
}

int HsFinished(void)
{
    return state == S_FAIL || state == S_DONE;
}

void HsRecord(uint8_t type, const uint8_t *frag, size_t len)
{
    const char *kind = type == REC_HANDSHAKE ? "handshake" : type == REC_APPDATA ? "application data" : type == REC_ALERT ? "alert" : "change_cipher_spec";
    LogDo("received a record: %s, %lu bytes", kind, (unsigned long)len);
    if (type == REC_CCS) {
        if (len != 1 || frag[0] != 1)
            fail(fmRecord, NULL, NULL);
        return;
    }
    switch (state) {
    case S_SH:
        if (type == REC_HANDSHAKE)
            onServerHello(frag, len);
        else if (type == REC_ALERT)
            onAlert(frag, len);
        else
            fail(fmUnexpected, "record", NULL);
        break;
    case S_ENC:
        if (type == REC_APPDATA)
            queueOpen(frag, len, 0);
        else
            fail(fmUnexpected, "record", NULL);
        break;
    case S_APP:
        if (type == REC_APPDATA)
            queueOpen(frag, len, 1);
        else
            fail(fmUnexpected, "record", NULL);
        break;
    default:
        fail(fmUnexpected, "record", NULL);
    }
}

void HsServerClosed(void)
{
    if (state == S_APP) {
        LogDo("the server closed the connection without close_notify. The response is complete for HTTP/1.0");
        state = S_DONE;
        hk.done();
    } else if (state != S_FAIL && state != S_DONE) {
        fail(fmEarlyClose, NULL, NULL);
    }
}

void HsSendCloseNotify(void)
{
    uint8_t out[24];
    uint8_t h[5];
    if (state != S_APP && state != S_DONE)
        return;
    hdr5(h, REC_APPDATA, 19);
    memcpy(out, h, 5);
    memcpy(out + 5, sealedClose, 19);
    hk.send(out, 24);
    LogDo("sent close_notify, the polite end of the connection");
}

void HsEnd(void)
{
    freeAll();
    state = S_IDLE;
    pending = 0;
}
