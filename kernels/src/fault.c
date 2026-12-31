/*
 * The fault kernel reads memory outside its own regions, which the device must stop. Its
 * parameter block can give the address to read as one big-endian number. Without one it reads
 * address 0.
 */
#include "OffloadKernel.h"

OM_EXPORT(fault, 512);

typedef struct {
    OM_U32 address;
} FaultArgs;

int32_t fault(const om_env *env, void *params, uint32_t param_length)
{
    const FaultArgs *a = params;
    uint32_t address = 0;

    if (param_length >= sizeof *a)
        address = om_be32(a->address);
    env->log("The fault kernel is about to read outside its memory.");
    return *(volatile int32_t *)address;
}
