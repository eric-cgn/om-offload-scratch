/*
 * The threshold kernel turns 8-bit gray pixels into 1-bit black and white. It is the example in
 * docs/interface.md. The first pixel of a byte becomes its high bit, as it does on a Macintosh
 * screen, and a pixel darker than the level becomes a 1 bit.
 */
#include "OffloadKernel.h"
#include "Threshold.h"

OM_EXPORT(threshold, 512);

int32_t threshold(const om_env *env, void *params, uint32_t length)
{
    const ThresholdArgs *a = params;
    uint32_t inSize, outSize, x, y;
    uint32_t width = om_be32(a->width), height = om_be32(a->height);
    uint16_t level = om_be16(a->level);
    const uint8_t *in = env->mem(om_be32(a->pixels), &inSize);
    uint8_t *out = env->mem(om_be32(a->bits), &outSize);

    if (length != sizeof *a || !in || !out || (width & 7) ||
        (uint64_t)width * height > inSize || (uint64_t)width / 8 * height > outSize)
        return OM_ERR_BAD_PARAM;
    for (y = 0; y < height; y++)
        for (x = 0; x < width; x += 8, in += 8) {
            uint8_t bits = 0, i;
            for (i = 0; i < 8; i++)
                bits = bits << 1 | (in[i] < level);
            *out++ = bits;
        }
    return 0;
}
