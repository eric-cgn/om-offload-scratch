#!/usr/bin/env python3
"""Makes TlsData.c, the fixed bytes OmTls plays as the server.

It needs OpenSSL, which signs and checks. Run it once and commit what it writes. The
certificates are self-signed, so each one is its own anchor.
"""
import os, subprocess, sys, tempfile, hashlib, struct

HERE = os.path.dirname(os.path.abspath(__file__))
OPENSSL = os.environ.get("OPENSSL", "openssl")


def ossl(*args, data=None):
    return subprocess.run([OPENSSL, *args], input=data, check=True, capture_output=True).stdout


def der(d, at=0):
    tag = d[at]
    n = d[at + 1]
    hdr = 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(d[at + 2:at + 2 + k], "big")
        hdr = 2 + k
    return tag, at + hdr, at + hdr + n


def cert_parts(cert):
    _, c0, c1 = der(cert)
    _, t0, t1 = der(cert, c0)
    tbs = cert[c0:t1]
    _, a0, a1 = der(cert, t1)
    tag, s0, s1 = der(cert, a1)
    sig = cert[s0 + 1:s1]
    at = t0
    if cert[at] == 0xA0:
        at = der(cert, at)[2]
    for _ in range(5):
        at = der(cert, at)[2]
    _, i0, i1 = der(cert, at)
    _, _, q1 = der(cert, i0)
    _, b0, b1 = der(cert, q1)
    key = cert[b0 + 1:b1]
    return tbs, key, sig


def u24(n):
    return n.to_bytes(3, "big")


def hs(ty, body):
    return bytes([ty]) + u24(len(body)) + body


def pattern(n, seed):
    return bytes((i * 31 + seed) & 255 for i in range(n))


out = {}
with tempfile.TemporaryDirectory() as d:
    p = lambda n: os.path.join(d, n)
    # TLS 1.3: an ECDSA P-256 certificate
    ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-sha256", "-nodes",
         "-days", "3650", "-subj", "/CN=localhost", "-keyout", p("ec.key"), "-out", p("ec.pem"))
    ec = ossl("x509", "-in", p("ec.pem"), "-outform", "DER")
    tbs, key, sig = cert_parts(ec)
    assert len(key) == 65 and key[0] == 4
    # The signature the device checks on the certificate
    open(p("tbs.dig"), "wb").write(hashlib.sha256(tbs).digest())
    # The fixed digest that the CertificateVerify signature covers
    fixed = hashlib.sha256(b"OmTls fixed transcript").digest()
    open(p("fixed.dig"), "wb").write(fixed)
    cv_sig = ossl("pkeyutl", "-sign", "-inkey", p("ec.key"), "-in", p("fixed.dig"))
    pub = ossl("pkey", "-in", p("ec.key"), "-pubout")
    open(p("ec.pub"), "wb").write(pub)
    open(p("cv.sig"), "wb").write(cv_sig)
    ok = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", p("ec.pub"), "-in", p("fixed.dig"),
                         "-sigfile", p("cv.sig")], capture_output=True)
    assert ok.returncode == 0, ok.stderr
    # The certificate's own signature, checked with the hash of its TBS part
    open(p("cs.sig"), "wb").write(sig)
    ok = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", p("ec.pub"), "-in", p("tbs.dig"),
                         "-sigfile", p("cs.sig")], capture_output=True)
    assert ok.returncode == 0, ok.stderr
    # An X25519 public key for the server's share
    ossl("genpkey", "-algorithm", "X25519", "-out", p("x.key"))
    xpub = ossl("pkey", "-in", p("x.key"), "-pubout", "-outform", "DER")[-32:]

    share = pattern(1088, 5) + xpub
    srv_hello_ext = struct.pack(">HH", 0x002B, 2) + b"\x03\x04" + struct.pack(">HH", 0x0033, 4 + len(share)) + b"\x11\xec" + struct.pack(">H", len(share)) + share
    sh_body = b"\x03\x03" + pattern(32, 9) + b"\x20" + pattern(32, 3) + b"\x13\x03" + b"\x00" + struct.pack(">H", len(srv_hello_ext)) + srv_hello_ext
    sh = hs(2, sh_body)
    share_at = sh.index(share)

    ee = hs(8, b"\x00\x00")
    entry = u24(len(ec)) + ec + b"\x00\x00"
    cert_msg = hs(11, b"\x00" + u24(len(entry)) + entry)
    cv = hs(15, b"\x04\x03" + struct.pack(">H", len(cv_sig)) + cv_sig)
    fin = hs(20, pattern(32, 77))
    flight = ee + cert_msg + cv + fin
    # Offsets of the pieces inside the flight
    cert_off = len(ee)
    leaf_off = cert_off + 4 + 1 + 3 + 3
    assert cert_msg[4 + 1 + 3 + 3:4 + 1 + 3 + 3 + len(ec)] == ec
    cv_off = len(ee) + len(cert_msg)
    fin_off = cv_off + len(cv)
    out["modern"] = dict(
        sh=sh, share_at=share_at, flight=flight, ee_len=len(ee), cert_off=cert_off, cert_len=len(cert_msg),
        cv_off=cv_off, cv_len=len(cv), fin_off=fin_off, fin_len=len(fin),
        tbs_off=leaf_off + ec.index(tbs), tbs_len=len(tbs),
        key_off=leaf_off + ec.index(key), csig_off=leaf_off + ec.index(sig), csig_len=len(sig),
        sig_off=cv_off + 8, sig_len=len(cv_sig), anchor=key, fixed=fixed,
        response=b"HTTP/1.0 200 ok\r\nContent-type: text/plain\r\n\r\nom-tls handshake page\r\n",
    )

    # TLS 1.0: an RSA-1024 certificate signed with SHA-1
    ossl("req", "-x509", "-newkey", "rsa:1024", "-sha1", "-nodes", "-days", "3650", "-subj", "/CN=localhost",
         "-keyout", p("rsa.key"), "-out", p("rsa.pem"))
    rsa = ossl("x509", "-in", p("rsa.pem"), "-outform", "DER")
    tbs, key, sig = cert_parts(rsa)
    ossl("pkey", "-in", p("rsa.key"), "-pubout", "-out", p("rsa.pub"))
    open(p("tbs.sha1"), "wb").write(hashlib.sha1(tbs).digest())
    open(p("rsa.sig"), "wb").write(sig)
    ok = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", p("rsa.pub"), "-in", p("tbs.sha1"),
                         "-sigfile", p("rsa.sig"), "-pkeyopt", "digest:sha1"], capture_output=True)
    assert ok.returncode == 0, ok.stderr
    assert der(key)[0] == 0x30
    sh10 = hs(2, b"\x03\x01" + pattern(32, 11) + b"\x00" + b"\x00\x04" + b"\x00")
    cert10 = hs(11, u24(len(rsa) + 3) + u24(len(rsa)) + rsa)
    done = hs(14, b"")
    srv = sh10 + cert10 + done
    leaf_at = srv.index(rsa)
    out["period"] = dict(
        srv=srv, tbs_off=leaf_at + rsa.index(tbs), tbs_len=len(tbs), key_off=leaf_at + rsa.index(key),
        key_len=len(key), sig_off=leaf_at + rsa.index(sig), sig_len=len(sig), anchor=key,
        sfin=pattern(32, 41),
        response=b"HTTP/1.0 200 ok\r\nContent-type: text/plain\r\n\r\nom-tls handshake page\r\n",
    )


def carray(name, data):
    lines = []
    for i in range(0, len(data), 16):
        lines.append("\t" + ", ".join("0x%02x" % b for b in data[i:i + 16]) + ",")
    return "const unsigned char %s[%d] = {\n%s\n};\n" % (name, len(data), "\n".join(lines))


c = ["/* Made by gen-data.py. Don't edit it. */", '#include "TlsData.h"', ""]
h = ["/* Made by gen-data.py. Don't edit it. */", "#ifndef TLS_DATA_H", "#define TLS_DATA_H", ""]
for grp, vals in out.items():
    for k, v in vals.items():
        n = "%s_%s" % (grp, k)
        if isinstance(v, bytes):
            c.append(carray(n, v))
            h.append("extern const unsigned char %s[%d];" % (n, len(v)))
            h.append("#define %s_LEN %d" % (n.upper(), len(v)))
        else:
            h.append("#define %s %d" % (n.upper(), v))
h += ["", "#endif", ""]
open(os.path.join(HERE, "TlsData.c"), "w").write("\n".join(c))
open(os.path.join(HERE, "TlsData.h"), "w").write("\n".join(h))
print({g: {k: (len(v) if isinstance(v, bytes) else v) for k, v in vals.items()} for g, vals in out.items()})
