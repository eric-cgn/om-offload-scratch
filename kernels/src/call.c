/*
 * The call kernel takes one step, which is one call of a built-in. The driver on the Mac fills
 * in its parameter block, and no program sees it. All its numbers are big-endian, as every
 * number on the wire is.
 *
 *   0   4   the built-in's id
 *   4   n   the built-in's arguments, each a 32-bit number, a multiple of 4 bytes in all
 *
 * The kernel swaps the arguments in place to the processor's byte order and calls the built-in
 * with them, which is how the built-in's schema encodes them. It returns the built-in's status.
 *
 * Built-ins give nothing back to a kernel. The Mac moves bytes in and out with copy steps.
 */
#include "OffloadKernel.h"

OM_EXPORT(call, 512);

int32_t call(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t *p = params;
    uint32_t i;

    if (param_length < 4 || (param_length & 3))
        return OM_ERR_BAD_PARAM;
    for (i = 1; i < param_length / 4; i++)
        p[i] = om_be32(p[i]);
    return env->call_builtin(om_be32(p[0]), p + 1, param_length - 4);
}
