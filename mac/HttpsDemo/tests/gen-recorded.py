#!/usr/bin/env python3
"""Turns the output of `openssl s_client -msg` into tests/recorded.h.

    gen-recorded.py google.txt c1.pem c2.pem c3.pem > tests/recorded.h

The handshake messages of the server's side are plain bytes, as OpenSSL prints them after it
decrypts them. The three PEM files are the chain the server sent, for the root's DER bytes."""
import re, sys, base64

text = open(sys.argv[1]).read().splitlines()
want = {"ServerHello": "server_hello", "EncryptedExtensions": "encrypted_extensions",
        "Certificate": "certificate", "CertificateVerify": "certificate_verify",
        "Finished": "finished", "NewSessionTicket": "new_session_ticket"}
out, seen = {}, set()
i = 0
while i < len(text):
    m = re.match(r"<<< TLS 1\.3, Handshake \[length ([0-9a-f]+)\], (\w+)", text[i])
    if m and m.group(2) in want and m.group(2) not in seen:
        seen.add(m.group(2))
        n = int(m.group(1), 16)
        data = b""
        i += 1
        while i < len(text) and text[i].startswith("    "):
            data += bytes.fromhex(text[i].strip().replace("-", " ").replace("  ", " "))
            i += 1
        assert len(data) == n, (m.group(2), len(data), n)
        out[want[m.group(2)]] = data
        continue
    i += 1
assert len(out) == len(want), out.keys()

def pem(path):
    s = open(path).read()
    return base64.b64decode("".join(l for l in s.splitlines() if not l.startswith("-----")))

def arr(name, data):
    lines = []
    for k in range(0, len(data), 16):
        lines.append("    " + ", ".join("0x%02x" % b for b in data[k:k + 16]) + ",")
    return "static const unsigned char %s[%d] = {\n%s\n};\n" % (name, len(data), "\n".join(lines))

print("/* Made by gen-recorded.py from a handshake with google.com. Don't edit it. */")
for k, v in out.items():
    print(arr("rec_" + k, v))
for n, p in zip(("leaf", "intermediate", "root"), sys.argv[2:5]):
    print(arr("rec_cert_" + n, pem(p)))
