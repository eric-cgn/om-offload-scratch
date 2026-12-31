#!/usr/bin/env python3
"""Makes a hard disk image for a Snow HD20 from a System 6 startup disk image.

    make-hd.py SYSTEM.dsk OUT.hfv TlsBench.bin

SYSTEM.dsk is not changed. OUT.hfv is an 8 MB HFS volume named TlsBench with the startup
system on it and the application at the top level. The application writes TlsBench.csv next
to itself. This script reads the MacBinary helpers of the Mac side's tools/disk.py in the
om-mac worktree, and it needs machfs. OM_MAC_TOOLS and OM_PYTHON name them when they are
elsewhere.
"""
import os
import sys

sys.path.insert(0, os.environ.get(
    "OM_MAC_TOOLS", os.path.expanduser("~/Documents/Projects/repos/om-mac/mac/tools")))
import disk  # noqa: E402
import machfs  # noqa: E402

system, out, app = sys.argv[1:4]
v = machfs.Volume()
v.read(open(system, "rb").read())
v.name = "TlsBench"
name, f = disk.to_file(app)
v[name] = f
open(out, "wb").write(v.write(8 * 1024 * 1024))
print("Wrote", out)
