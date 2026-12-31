#!/usr/bin/env python3
"""Writes kat.c, the known answers that TlsBench checks before it times an operation.

The answers come from published test vectors. Run runtime/tests/fetch-vectors.sh first, then
run this script from this folder. It reads the vectors in runtime/tests/vectors.
"""
import hashlib
import json
import os

V = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../runtime/tests/vectors")


def load(name):
    return json.load(open(os.path.join(V, name)))


def c_array(name, data):
    if isinstance(data, str):
        data = bytes.fromhex(data)
    lines = []
    for i in range(0, len(data), 16):
        lines.append("\t" + ", ".join("0x%02x" % b for b in data[i:i + 16]) + ",")
    if not lines:
        return "const unsigned char %s[1] = { 0 };\nconst unsigned long %s_len = 0;\n" % (name, name)
    return "const unsigned char %s[%d] = {\n%s\n};\nconst unsigned long %s_len = %d;\n" % (
        name, len(data), "\n".join(lines), name, len(data))


def der_len(d, i):
    if d[i] < 0x80:
        return d[i], 1
    n = d[i] & 0x7F
    return int.from_bytes(d[i + 1:i + 1 + n], "big"), 1 + n


def rsa_n_e(pkcs1):
    # RSAPublicKey ::= SEQUENCE { INTEGER n, INTEGER e }
    i = 1
    _, l = der_len(pkcs1, i)
    i += l
    out = []
    for _ in range(2):
        assert pkcs1[i] == 2
        n, l = der_len(pkcs1, i + 1)
        i += 1 + l
        v = pkcs1[i:i + n].lstrip(b"\0")
        out.append(v)
        i += n
    return out


def spki_bits(spki):
    i = 1
    _, l = der_len(spki, i)
    i += l
    # algorithm identifier
    assert spki[i] == 0x30
    n, l = der_len(spki, i + 1)
    i += 1 + l + n
    assert spki[i] == 3
    n, l = der_len(spki, i + 1)
    return spki[i + 1 + l + 1:i + 1 + l + n]


out = ["/* Known answers for TlsBench, made by gen-kat.py from published test vectors. */\n"]

# X25519, RFC 7748
out.append("/* X25519: RFC 7748 section 5.2 and section 6.1 */")
out.append(c_array("kat_x25519_scalar", "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"))
out.append(c_array("kat_x25519_u", "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
out.append(c_array("kat_x25519_out", "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))
out.append(c_array("kat_x25519_alice_priv", "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
out.append(c_array("kat_x25519_alice_pub", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))

# ML-KEM-768, NIST ACVP
kg = load("ML-KEM-keyGen-FIPS203-prompt.json")
ke = load("ML-KEM-keyGen-FIPS203-expectedResults.json")
g = [g for g in kg["testGroups"] if g["parameterSet"] == "ML-KEM-768"][0]
e = [g for g in ke["testGroups"] if g["tgId"] == g["tgId"]]
pt = g["tests"][0]
et = [x for x in [t for gg in ke["testGroups"] if gg["tgId"] == g["tgId"] for t in gg["tests"]] if x["tcId"] == pt["tcId"]][0]
out.append("/* ML-KEM-768 key generation: NIST ACVP, tcId %d. The key checks are SHA-256 digests. */" % pt["tcId"])
out.append(c_array("kat_mlkem_d", pt["d"]))
out.append(c_array("kat_mlkem_z", pt["z"]))
out.append(c_array("kat_mlkem_ek_sha256", hashlib.sha256(bytes.fromhex(et["ek"])).digest()))
out.append(c_array("kat_mlkem_dk_sha256", hashlib.sha256(bytes.fromhex(et["dk"])).digest()))
dp = load("ML-KEM-encapDecap-FIPS203-prompt.json")
de = load("ML-KEM-encapDecap-FIPS203-expectedResults.json")
dg = [g for g in dp["testGroups"] if g["parameterSet"] == "ML-KEM-768" and g["function"] == "decapsulation"][0]
tc = dg["tests"][0]
res = [t for gg in de["testGroups"] if gg["tgId"] == dg["tgId"] for t in gg["tests"] if t["tcId"] == tc["tcId"]][0]
out.append("/* ML-KEM-768 decapsulation: NIST ACVP, tcId %d */" % tc["tcId"])
out.append(c_array("kat_mlkem_dec_dk", tc["dk"]))
out.append(c_array("kat_mlkem_dec_c", tc["c"]))
out.append(c_array("kat_mlkem_dec_k", res["k"]))

# ECDSA P-256, Wycheproof
ec = load("ecdsa_secp256r1_sha256_test.json")
grp = ec["testGroups"][0]
tests = grp["tests"]
valid = [t for t in tests if t["result"] == "valid"][0]
out.append("/* ECDSA P-256 with SHA-256: Wycheproof, tcId %d. TlsBench also checks that a flipped hash bit fails. */" % valid["tcId"])
out.append(c_array("kat_ecdsa_key", grp["publicKey"]["uncompressed"]))
out.append(c_array("kat_ecdsa_hash", hashlib.sha256(bytes.fromhex(valid["msg"])).digest()))
out.append(c_array("kat_ecdsa_sig", valid["sig"]))

# RSA-1024 with SHA-1, Wycheproof signature generation vectors
rs = load("rsa_pkcs1_1024_sig_gen_test.json")
rg = [g for g in rs["testGroups"] if g["sha"] == "SHA-1"][0]
n, e_ = rsa_n_e(spki_bits(bytes.fromhex(rg["keyDer"])))
rt = rg["tests"][0]
out.append("/* RSA-1024 PKCS#1 v1.5 with SHA-1: Wycheproof, tcId %d */" % rt["tcId"])
out.append(c_array("kat_rsa_n", n))
out.append(c_array("kat_rsa_e", e_))
out.append(c_array("kat_rsa_sha1", hashlib.sha1(bytes.fromhex(rt["msg"])).digest()))
out.append(c_array("kat_rsa_sig", rt["sig"]))
# The padded block the public operation gives back: 00 01 FF.. 00 DigestInfo hash
di = bytes.fromhex("3021300906052b0e03021a05000414") + hashlib.sha1(bytes.fromhex(rt["msg"])).digest()
block = b"\x00\x01" + b"\xff" * (128 - 3 - len(di)) + b"\x00" + di
out.append(c_array("kat_rsa_block", block))

# ChaCha20-Poly1305, RFC 8439 section 2.8.2 through Wycheproof
cp = load("chacha20_poly1305_test.json")
ct = [t for g in cp["testGroups"] for t in g["tests"] if t["tcId"] == 1][0]
out.append("/* ChaCha20-Poly1305: RFC 8439 section 2.8.2 */")
for k in ["key", "iv", "aad", "msg", "ct", "tag"]:
    out.append(c_array("kat_chacha_" + k, ct[k]))

# SHA-256, SHA-1, MD5 of "abc", and the empty string where it helps
out.append("/* Hashes of \"abc\": FIPS 180-4 and RFC 1321 */")
out.append(c_array("kat_sha256_abc", hashlib.sha256(b"abc").digest()))
out.append(c_array("kat_sha1_abc", hashlib.sha1(b"abc").digest()))
out.append(c_array("kat_md5_abc", hashlib.md5(b"abc").digest()))

# HKDF, RFC 5869 test case 1
out.append("/* HKDF-SHA256: RFC 5869 test case 1 */")
out.append(c_array("kat_hkdf_okm", "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"))

# HMAC-MD5, RFC 2202 test case 1
out.append("/* HMAC-MD5: RFC 2202 test case 1 */")
out.append(c_array("kat_hmac_md5", "9294727a3638bb1c13f48ef8158bfc9d"))

# The TLS 1.0 PRF, from Python's hashlib and hmac following RFC 2246 section 5
import hmac


def p_hash(h, secret, seed, n):
    a, out_ = seed, b""
    while len(out_) < n:
        a = hmac.new(secret, a, h).digest()
        out_ += hmac.new(secret, a + seed, h).digest()
    return out_[:n]


def prf(secret, ls, n):
    half = (len(secret) + 1) // 2
    a = p_hash(hashlib.md5, secret[:half], ls, n)
    b = p_hash(hashlib.sha1, secret[-half:], ls, n)
    return bytes(x ^ y for x, y in zip(a, b))


secret = bytes(range(47))
seed = bytes(range(100, 120))
out.append("/* The TLS 1.0 PRF with the label \"test label\", a 47-byte secret and 20 seed bytes, checked against Python's hashlib */")
out.append(c_array("kat_prf_out", prf(secret, b"test label" + seed, 70)))

# RC4, RFC 6229, 128-bit key, offset 0
out.append("/* RC4: RFC 6229, the key 0102...10, bytes 0 to 15 of the stream */")
out.append(c_array("kat_rc4_stream", "9ac7cc9a609d1ef7b2932899cde41b97"))

open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "kat.c"), "w").write("\n".join(out) + "\n")
