#!/bin/sh
# Builds the code resources inside the Retro68 container. It runs from mac/, mounted at /src.
# Each one is linked flat, which puts a jump to its entry at offset 0. The code fixes up its
# own addresses with RETRO68_RELOCATE the first time it runs.
set -e
CC="m68k-apple-macos-gcc -m68000 -Os -Wall -Wno-pointer-sign -Wno-array-bounds -DOM_NO_CACHE -ffunction-sections -fdata-sections -IOmLib -IManager -ICommon"
LD="m68k-apple-macos-gcc -m68000 -Wl,--mac-flat -Wl,--gc-sections -nostartfiles"
B=build
mkdir -p $B/obj
flat() { # name entry sources...
	name=$1; entry=$2; shift 2
	objs=
	for f in "$@"; do
		o=$B/obj/$(echo $f | tr / _).o
		$CC -c $f -o $o
		objs="$objs $o"
	done
	$LD $objs -o $B/$name.flt -Wl,-e$entry
}
flat manager InitEntry Manager/Init.c Manager/Manager.c Manager/Wire.c Manager/Scsi.c Manager/Steps.c Manager/ShowIcon.c
flat panel PANELMAIN Manager/Panel.c Common/Text.c OmLib/OmLib.c
python3 tools/icons.py $B/icons.r
# Each call-ARCH.omm in build/kernels becomes an 'OMMD' resource named for its architecture.
: > $B/kernels.r
id=-4064
for k in $B/kernels/call-*.omm; do
	[ -e "$k" ] || continue
	arch=$(basename $k .omm | sed 's/^call-//')
	echo "data 'OMMD' ($id, \"$arch\", purgeable) { \$\$read(\"kernels/$(basename $k)\") };" >> $B/kernels.r
	id=$((id + 1))
done
# Rez reads the code resources with $$read, relative to where it runs
REZ="Rez -I/Retro68-build/toolchain/m68k-apple-macos/RIncludes -I. -I../Manager"
(cd $B && $REZ ../Manager/Manager.r -o "Offload Manager.bin" -t cdev -c OMgr --cc "Offload Manager.bin")
flat monitor DrvrEntry Monitor/Monitor.c Common/Text.c OmLib/OmLib.c
python3 tools/drvr.py $B/monitor.flt $B/monitor.drvr "Offload Monitor"
(cd $B && $REZ ../Monitor/Monitor.r -o "Monitor.bin" -t DRVR -c OMgr --cc "Monitor.bin")
