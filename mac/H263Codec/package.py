#!/usr/bin/env python3
"""package.py CODE MODULE OUT.bin puts the codec and its kernel module in an extension that
QuickTime loads."""
import os
import struct
import sys

from macresources import Resource, make_file

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
from disk import write_macbinary  # noqa: E402


def pstr(s):
    return bytes([len(s)]) + s


code, module, out = sys.argv[1:]
# A component's type, subtype, maker and flags, then where its code, name, description and icon are.
# The flags say that it draws 8-bit pixels and that its pictures build on each other.
flags = 1 << 3 | 1 << 10
thng = (b"imdch263OmOf" + struct.pack(">II", flags, 0) + b"cdec" + struct.pack(">h", 128)
        + b"STR " + struct.pack(">h", 128) + b"STR " + struct.pack(">h", 129) + struct.pack(">Ih", 0, 0))
rsrc = make_file([
    Resource(b"thng", 128, name="H.263 Offload", data=thng),
    Resource(b"cdec", 128, data=open(code, "rb").read()),
    Resource(b"OMkm", 128, data=open(module, "rb").read()),
    Resource(b"STR ", 128, data=pstr(b"H.263 Offload")),
    Resource(b"STR ", 129, data=pstr(b"Plays H.263 through the Offload Manager")),
])
write_macbinary(out, "H.263 Offload", b"thng", b"OmOf", 0, b"", rsrc)
print("Wrote", out)
