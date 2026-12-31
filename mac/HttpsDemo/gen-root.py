#!/usr/bin/env python3
"""Writes root.r, a Rez file with the trusted root certificate as a 'CERT' resource.

    gen-root.py GTS-Root-R1.pem > root.r

The program uses only the name and the public key in the certificate."""
import base64, sys

pem = open(sys.argv[1]).read()
der = base64.b64decode("".join(l for l in pem.splitlines() if not l.startswith("-----")))
print("/* GTS Root R1 as DER. Made by gen-root.py. */")
print("data 'CERT' (128, \"GTS Root R1\") {")
for i in range(0, len(der), 32):
    print('    $"%s"' % der[i:i + 32].hex().upper())
print("};")
