#!/usr/bin/env python3
"""Makes the Offload disks. It needs machfs and macresources.

    disk.py floppy OUT.dsk FILE.bin...
        An 800K disk named "Offload" with each MacBinary file on it. FILE.bin=NAME gives a
        file another name on the disk.
    disk.py boot SYSTEM.dsk OUT.dsk MANAGER.bin SUITCASE.bin [FILE.bin...]
        A copy of the startup disk SYSTEM.dsk with the Offload Manager in its System Folder
        and the desk accessories of SUITCASE.bin installed in its System file. Other files go
        at the top level of the disk. SYSTEM.dsk itself is never changed.
    disk.py hd SYSTEM.dsk OUT.hfv MANAGER.bin SUITCASE.bin [FILE.bin...]
        The same, as an 8 MB volume image, which a Snow HD20 mounts and boots from.
    disk.py suitcase OUT.bin DRVR.bin
        A Font/DA Mover suitcase holding the desk accessory in DRVR.bin.
"""
import struct
import sys

import machfs
import macresources

HAS_BUNDLE = 0x2000


def read_macbinary(path):
    b = open(path, "rb").read()
    name = b[2:2 + b[1]].decode("mac_roman")
    ftype, creator = b[65:69], b[69:73]
    flags = (b[73] << 8) | b[101]
    dlen, rlen = struct.unpack(">II", b[83:91])
    data = b[128:128 + dlen]
    at = 128 + ((dlen + 127) // 128) * 128
    rsrc = b[at:at + rlen]
    return name, ftype, creator, flags, data, rsrc


def write_macbinary(path, name, ftype, creator, flags, data, rsrc):
    h = bytearray(128)
    n = name.encode("mac_roman")
    h[1] = len(n)
    h[2:2 + len(n)] = n
    h[65:69] = ftype
    h[69:73] = creator
    h[73] = flags >> 8
    h[83:91] = struct.pack(">II", len(data), len(rsrc))
    h[101] = flags & 0xFF
    pad = lambda x: x + bytes((-len(x)) % 128)
    open(path, "wb").write(bytes(h) + pad(data) + pad(rsrc))


def to_file(path):
    """A file from MacBinary. PATH=NAME gives it another name on the disk."""
    path, _, rename = path.partition("=")
    name, ftype, creator, flags, data, rsrc = read_macbinary(path)
    name = rename or name
    f = machfs.File()
    f.type, f.creator, f.data, f.rsrc = ftype, creator, data, rsrc
    # The Finder reads a file's own icon only when its hasBundle flag is set.
    if any(r.type == b"BNDL" for r in macresources.parse_file(rsrc)):
        flags |= HAS_BUNDLE
    f.flags = flags & 0xFEFF  # not "inited", so the Finder places it
    return name, f


def drvr_resources(suitcase):
    """The DRVR and its owned resources from a suitcase"""
    return list(macresources.parse_file(read_macbinary(suitcase)[5]))


def install_da(system_rsrc, das):
    res = list(macresources.parse_file(system_rsrc))
    have = {(r.type, r.id) for r in res}
    for r in das:
        if (r.type, r.id) in have:
            sys.exit("The System file already has %s %d" % (r.type.decode(), r.id))
        res.append(r)
    return macresources.make_file(res)


def floppy(out, files):
    v = machfs.Volume()
    v.name = "Offload"
    for path in files:
        name, f = to_file(path)
        v[name] = f
    open(out, "wb").write(v.write(800 * 1024))


def boot(system, out, manager, suitcase, extra, size=800 * 1024):
    v = machfs.Volume()
    v.read(open(system, "rb").read())
    v.name = "Om Test"
    folder = v["System Folder"]
    name, f = to_file(manager)
    folder[name] = f
    if suitcase != "-":
        folder["System"].rsrc = install_da(folder["System"].rsrc, drvr_resources(suitcase))
    for path in extra:
        name, f = to_file(path)
        v[name] = f
    open(out, "wb").write(v.write(size))


def suitcase(out, drvr):
    name, ftype, creator, flags, data, rsrc = read_macbinary(drvr)
    write_macbinary(out, "Offload Monitor", b"dfil", b"DMOV", 0, b"", rsrc)


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "floppy":
        floppy(sys.argv[2], sys.argv[3:])
    elif cmd == "boot":
        boot(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6:])
    elif cmd == "hd":
        boot(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6:],
             size=8 * 1024 * 1024)
    elif cmd == "suitcase":
        suitcase(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
