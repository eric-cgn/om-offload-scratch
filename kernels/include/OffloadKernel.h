/*
 * OffloadKernel.h is the interface between an Offload kernel and the device that runs it. This
 * is ABI version 5. docs/module-image.md describes the module format, and
 * docs/kernel-abi-tv6m.md describes the ABI for the tv6m architecture.
 *
 * A kernel is a function that a module exports. The device calls it with its environment, its
 * parameter block and the parameter block's length, and the kernel's return value becomes
 * the status of the launch's completion. The kernel reaches the device only through the
 * environment's functions. It reads and writes only its own code, its own data, its stack,
 * its parameter block and the device memory it maps. A kernel takes one step. It runs once,
 * works on device memory and returns a status, and it never talks to the Mac while it runs.
 */
#ifndef OFFLOAD_KERNEL_H
#define OFFLOAD_KERNEL_H

#include <stdint.h>

#define OM_ABI_VERSION 5

/* Statuses, the same numbers the wire format uses */
#define OM_NO_ERR 0
#define OM_ERR_BAD_CALL (-1)
#define OM_ERR_NOT_FOUND (-5)
#define OM_ERR_BAD_PARAM (-7)
#define OM_ERR_NO_MEMORY (-8)
#define OM_ERR_RESULT_TOO_LARGE (-9)
#define OM_ERR_BAD_MEM (-17)

/* The longest name a built-in or an export can have */
#define OM_NAME_LEN 28

/* A handle to device memory. It is good only in the context it was allocated in. */
typedef uint32_t om_mem;

/*
 * The numbers in a kernel's parameter block are big-endian, as the Mac sent them. A kernel
 * defines its parameter block as a struct, shared with the Mac program in one header. The
 * struct uses OM_U32 and OM_U16 for its numbers, which are 32-bit and 16-bit unsigned types
 * on the device and on the Mac. The kernel swaps each number it reads with om_be32 or om_be16.
 * A number the kernel writes back for the Mac goes through the same calls.
 */
#define OM_U32 uint32_t
#define OM_U16 uint16_t

static inline uint32_t om_be32(uint32_t wire)
{
    return __builtin_bswap32(wire);
}

static inline uint16_t om_be16(uint16_t wire)
{
    return (uint16_t)(wire >> 8 | wire << 8);
}

typedef struct om_env {
    uint32_t abi_version;
    /* The ids of the module's imports, resolved when it loaded, in the order of their
     * indexes. Pass one to call_builtin. */
    uint32_t import_count;
    const uint32_t *imports;
    /* Gives the id of the built-in with this name and version, or 0 when the device has
     * none. */
    uint32_t (*find_builtin)(const char *name, uint32_t version);
    /* Calls a built-in with arguments encoded as its schema says and gives its status. The
     * numbers are in the processor's own byte order. A built-in works on device memory, so
     * its results go nowhere. */
    int32_t (*call_builtin)(uint32_t id, const void *in, uint32_t in_len);
    /* Milliseconds since the device started */
    uint32_t (*ticks)(void);
    /* Writes a line of text to the device's log. */
    void (*log)(const char *text);
    /* Allocates plain device memory in the launch's context and gives its new handle, or 0 when
     * there is no room. A launch can allocate as often as it needs. The device picks the handle
     * with the top bit set, and no live handle of the context has the same number. The memory
     * lasts until a kernel or the Mac frees it or the context closes, so nothing frees it when
     * the kernel returns, even after an error or a fault. */
    om_mem (*mem_alloc)(uint32_t size);
    /* Frees device memory of the launch's context. */
    int32_t (*mem_free)(om_mem handle);
    /* Maps plain device memory and gives its address, storing its length at *length. The
     * address is good only until the launch ends, and a later launch maps the handle again. It
     * gives NULL for opaque memory and for a handle of another context. */
    void *(*mem)(om_mem handle, uint32_t *length);
    /* Allocates plain device memory under the handle the Mac gave the launch to create. A launch
     * can do this once. It gives 0 when the Mac gave no handle or there is no room. */
    om_mem (*mem_create)(uint32_t size);
} om_env;

typedef int32_t (*om_kernel)(const om_env *env, void *params, uint32_t param_length);

/* What the module tool reads to build the export and import tables. These records don't load
 * with the module. */
typedef struct {
    char name[OM_NAME_LEN];
    om_kernel entry;
    uint32_t stack_size;
} om_export_record;

typedef struct {
    uint32_t index;
    uint32_t version;
    char name[OM_NAME_LEN];
} om_import_record;

/* Exports the kernel `fn` under its own name, with a stack of `stack` bytes. */
#define OM_EXPORT(fn, stack)                                                                  \
    int32_t fn(const om_env *, void *, uint32_t);                                             \
    __attribute__((section(".om.exports"), used)) static const om_export_record               \
        om_export_##fn = {#fn, fn, (stack)}

/* Imports the built-in `name` version `version` as env->imports[index]. Indexes count from 0
 * and leave no gaps. */
#define OM_IMPORT(index, name, version)                                                       \
    __attribute__((section(".om.imports"), used)) static const om_import_record               \
        om_import_##index = {(index), (version), name}

#endif
