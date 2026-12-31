#!/bin/sh
# Makes a test startup disk from a System 6 startup disk image, which it doesn't change.
#   make-test-disk.sh SYSTEM.dsk OUT.dsk [FILE.bin...]
# OUT.dsk has the Offload Manager in its System Folder, Offload Monitor installed in its
# System file, and SHA-256 Demo at the top level, with any other MacBinary files given. Run
# build.sh first.
set -e
cd "$(dirname "$0")"
[ $# -ge 2 ] || { echo "usage: $0 SYSTEM.dsk OUT.dsk [FILE.bin...]" >&2; exit 1; }
SYS=$1 OUT=$2
shift 2
PY=${OM_PYTHON:-python3}
"$PY" -I tools/disk.py boot "$SYS" "$OUT" "build/Offload Manager.bin" "build/Offload Monitor.bin" \
	"build/SHA256Demo.bin=SHA-256 Demo" "$@"
echo "Wrote $OUT"
