#!/usr/bin/env python3
"""Reads the sizes of the sections in a 32-bit little-endian ELF file.

Usage: crypto-sizes.py FILE.elf
Prints the bytes of code (.text), read-only data (.rodata), initialized data (.data) and zeroed
data (.bss).
"""
import struct
import sys


def sections(path):
    d = open(path, "rb").read()
    shoff, = struct.unpack_from("<I", d, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
    hdrs = [struct.unpack_from("<IIIIIIIIII", d, shoff + i * shentsize) for i in range(shnum)]
    stroff = hdrs[shstrndx][4]
    out = {}
    for h in hdrs:
        name = d[stroff + h[0]:d.index(b"\0", stroff + h[0])].decode()
        out[name] = out.get(name, 0) + h[5]
    return out


if __name__ == "__main__":
    s = sections(sys.argv[1])
    print(s.get(".text", 0), s.get(".rodata", 0), s.get(".data", 0), s.get(".bss", 0))
