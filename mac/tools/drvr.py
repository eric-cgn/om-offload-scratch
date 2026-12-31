#!/usr/bin/env python3
"""Puts a DRVR header in front of a flat code resource.

    drvr.py CODE.flt OUT NAME

The header has the flags, the delay, the event mask, five routine offsets and the name. Each
routine is a short stub that sets D0 to its number, 0 for Open through 4 for Close, and
branches to the code, which starts with a jump to its entry."""
import struct
import sys

code = open(sys.argv[1], "rb").read()
# A desk accessory's name starts with a zero byte.
name = b"\x00" + sys.argv[3].encode("mac_roman")

FLAGS = 0x4000 | 0x2000 | 0x0400  # dNeedLock, dNeedTime, dCtlEnable
DELAY = 15                         # accRun four times a second
EVENTS = 0x016A                    # mouseDown, keyDown, autoKey, update, activate

head = 18 + 1 + len(name)
head += head & 1
stubs = head
start = stubs + 5 * 6
out = bytearray(struct.pack(">HHHH", FLAGS, DELAY, EVENTS, 0))
out += struct.pack(">5H", *(stubs + 6 * i for i in range(5)))
out += bytes([len(name)]) + name
out += bytes(head - len(out))
for i in range(5):
    at = stubs + 6 * i
    out += struct.pack(">Hhh", 0x7000 | i, 0x6000, start - (at + 4))
out += code
open(sys.argv[2], "wb").write(out)
