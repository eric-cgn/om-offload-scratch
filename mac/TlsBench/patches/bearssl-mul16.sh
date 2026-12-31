#!/bin/sh
# Patches the BearSSL 0.6 sources in the folder given as $1 so that every multiplication of two
# values that fit on 16 bits compiles to a single 16-bit multiply on a 68000.
#
# BearSSL writes these products as MUL15(x, y), which is a 32-bit by 32-bit multiply. The
# operands are 32-bit variables, so the compiler cannot know that they are small. A plain 68000
# has only a 16-bit by 16-bit multiply, and the compiler calls the slow library routine
# __mulsi3 for each of those products. The new macro MUL16 casts both operands to 16 bits, and
# the compiler then emits one mulu.w for the product.
#
# The patch changes MUL15 to MUL16 only where the operands are limbs that fit on 16 bits.
# These are the 13-bit limbs in ec_c25519_m15.c, ec_p256_m15.c and poly1305_ctmul32.c, the
# 15-bit words in i15_muladd.c, and ninv15, where only the low 15 bits of the result are used.
# The products by constants such as 19 and 608 stay as they are, because their operands can
# be wider than 16 bits. No algorithm changes, and the products come out the same.
set -e
src=$1/src
edit() { # file, sed expression, expected number of changed lines
	n=$(grep -c "$4" "$src/$1" || true)
	[ "$n" = "$3" ] || { echo "bearssl-mul16: $1 has $n lines to change, not $3" >&2; exit 1; }
	sed -i.orig -E "$2" "$src/$1" && rm "$src/$1.orig"
}
product='MUL15\(([ua-z]+\[[^],]*\]), ([va-z]+\[[^],]*\])\)'
edit ec/ec_c25519_m15.c "s/$product/MUL16(\\1, \\2)/g" 661 'MUL15([ua-z]*\[[^],]*\], [va-z]*\[[^],]*\])'
edit ec/ec_p256_m15.c "s/$product/MUL16(\\1, \\2)/g" 661 'MUL15([ua-z]*\[[^],]*\], [va-z]*\[[^],]*\])'
edit symcipher/poly1305_ctmul32.c "s/$product/MUL16(\\1, \\2)/g" 10 'MUL15(a\[[0-9]\], r\[u + 9 - [0-9]\])'
edit int/i15_muladd.c 's/zl = MUL15\(mw, q\) \+ cc;/zl = MUL16(mw, q) + cc;/' 1 'zl = MUL15(mw, q)'
edit int/i15_ninv15.c 's/MUL15\(y, 2 - MUL15\(x, y\)\)/MUL16(y, 2 - MUL16(x, y))/' 3 'MUL15(y, 2 - MUL15(x, y))'
python3 - "$src/inner.h" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = "#define MUL15(x, y)   ((uint32_t)(x) * (uint32_t)(y))\n#endif\n"
assert s.count(old) == 1
new = old + """
/*
 * Multiply two words that each fit on 16 bits. The casts tell the compiler that a single
 * 16x16->32 multiplication is enough, which matters on a CPU such as the 68000 that has no
 * 32x32 multiplication.
 */
#define MUL16(x, y)   ((uint32_t)(uint16_t)(x) * (uint32_t)(uint16_t)(y))
"""
open(p, "w").write(s.replace(old, new))
PY
