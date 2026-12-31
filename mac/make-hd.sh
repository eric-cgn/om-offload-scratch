#!/bin/sh
# Makes a hard disk image for a Snow HD20 from a System 6 startup disk image, which it doesn't change.
#   make-hd.sh SYSTEM.dsk OUT.hfv [FILE.bin...]
# OUT.hfv is an 8 MB HFS volume with the Offload Manager in its System Folder, Offload Monitor
# installed in its System file, and SHA-256 Demo and OmBench at the top level, with any other
# MacBinary files given. Run build.sh first. The Mac Plus ROM starts up from an HD20 without a
# driver on the disk. OmBench writes its results to OmBench.csv on this disk.
set -e
cd "$(dirname "$0")"
[ $# -ge 2 ] || { echo "usage: $0 SYSTEM.dsk OUT.hfv [FILE.bin...]" >&2; exit 1; }
SYS=$1 OUT=$2
shift 2
PY=${OM_PYTHON:-python3}
"$PY" -I tools/disk.py hd "$SYS" "$OUT" "build/Offload Manager.bin" "build/Offload Monitor.bin" \
	"build/SHA256Demo.bin=SHA-256 Demo" "build/OmBench.bin=OmBench" "$@"
echo "Wrote $OUT"
