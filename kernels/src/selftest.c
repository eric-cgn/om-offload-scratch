/*
 * Kernels that the runtime's tests use. They check imports, relocated pointers in code and
 * data, zeroed data that persists between launches, the environment, memory the Mac named and
 * a kernel that runs for a long time. A kernel can't talk to the Mac, so each one that has
 * something to report writes it into plain device memory, as big-endian words. Its parameter
 * block starts with the handle of that memory.
 */
#include "OffloadKernel.h"

OM_IMPORT(0, "mem.copy", 1);

OM_EXPORT(tables, 1024);
OM_EXPORT(counter, 512);
OM_EXPORT(env_info, 512);
OM_EXPORT(count_down, 512);
OM_EXPORT(stray_pointer, 512);
OM_EXPORT(mem_test, 512);
OM_EXPORT(use_after_free, 512);
OM_EXPORT(make_two, 512);
OM_EXPORT(follow, 512);
OM_EXPORT(alloc_then_fault, 512);

/* The numbers in a parameter block and the numbers written back are big-endian. */
static uint32_t get32(const void *p)
{
    return om_be32(*(const uint32_t *)p);
}

static void put32(void *p, uint32_t v)
{
    *(uint32_t *)p = om_be32(v);
}

static const char *const words[] = {"alpha", "beta", "gamma"};
const char *greeting = "hello";

/* Writes the words that pointers in its code and its data point to into the memory its
 * parameter block names, which only works when the loader relocated them. */
int32_t tables(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t n = 0, i, len;
    const char *s;
    char *buf;

    if (param_length != 4)
        return OM_ERR_BAD_PARAM;
    buf = env->mem(get32(params), &len);
    if (!buf || len < 32)
        return OM_ERR_BAD_MEM;
    for (i = 0; i < 3; i++) {
        for (s = words[i]; *s; s++)
            buf[n++] = *s;
        buf[n++] = ' ';
    }
    for (s = greeting; *s; s++)
        buf[n++] = *s;
    return OM_NO_ERR;
}

static uint32_t count;

/* Counts its launches in zeroed data and writes the count into the memory its parameter block
 * names. */
int32_t counter(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t len;
    uint8_t *buf;

    if (param_length != 4)
        return OM_ERR_BAD_PARAM;
    buf = env->mem(get32(params), &len);
    if (!buf || len < 4)
        return OM_ERR_BAD_MEM;
    count++;
    put32(buf, count);
    return OM_NO_ERR;
}

/* Writes the ABI version, the import count, whether the first import is the id find_builtin
 * gives for it, whether find_builtin finds a made-up name, and the ticks and the log call's
 * return, as words into the memory its parameter block names. */
int32_t env_info(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t len;
    uint8_t *buf;

    if (param_length != 4)
        return OM_ERR_BAD_PARAM;
    buf = env->mem(get32(params), &len);
    if (!buf || len < 16)
        return OM_ERR_BAD_MEM;
    put32(buf, env->abi_version);
    put32(buf + 4, env->import_count);
    put32(buf + 8, env->imports[0] == env->find_builtin("mem.copy", 1));
    put32(buf + 12, env->find_builtin("hash.none", 1) != 0);
    env->log("env_info ran.");
    return OM_NO_ERR;
}

/* Counts down from the number in its parameter block and returns 0. */
int32_t count_down(const om_env *env, void *params, uint32_t param_length)
{
    volatile uint32_t n;
    (void)env;
    if (param_length < 4)
        return OM_ERR_BAD_PARAM;
    for (n = get32(params); n; n--)
        ;
    return OM_NO_ERR;
}

/* Gives call_builtin a pointer outside its memory. */
int32_t stray_pointer(const om_env *env, void *params, uint32_t param_length)
{
    (void)params;
    (void)param_length;
    return env->call_builtin(1, (const void *)0x50000000, 4);
}

/* Its parameter block holds two handles, plain memory of at least 128 bytes from the host and
 * opaque memory. It writes "kernel" at the start of the plain memory, tries to map the opaque
 * memory, and allocates, fills and frees memory under the handle the launch carries. It tries
 * to allocate a second time, which must fail. It writes into the plain memory at 64 the plain
 * memory's length, whether mapping the opaque memory failed, the length of the memory it
 * allocated, that memory's last byte and whether the second allocation failed. */
int32_t mem_test(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t len = 0, mine_len = 0, i;
    uint8_t *plain, *mine;
    om_mem h;
    if (param_length != 8)
        return OM_ERR_BAD_PARAM;
    plain = env->mem(get32(params), &len);
    if (!plain || len < 128)
        return OM_ERR_BAD_MEM;
    for (i = 0; i < 6; i++)
        plain[i] = "kernel"[i];
    put32(plain + 64, len);
    put32(plain + 68, env->mem(get32((uint8_t *)params + 4), &mine_len) == 0 && mine_len == 0);
    h = env->mem_create(100);
    mine = env->mem(h, &mine_len);
    if (!mine)
        return OM_ERR_NO_MEMORY;
    for (i = 0; i < mine_len; i++)
        mine[i] = i;
    put32(plain + 72, mine_len);
    put32(plain + 76, mine[99]);
    put32(plain + 80, env->mem_create(8) == 0);
    if (env->mem_free(h))
        return OM_ERR_BAD_MEM;
    return OM_NO_ERR;
}

/* Maps memory of its own, frees it and reads it, which must fault. */
int32_t use_after_free(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t len;
    om_mem h = env->mem_alloc(16);
    volatile uint8_t *p = env->mem(h, &len);
    (void)params;
    (void)param_length;
    if (!p)
        return OM_ERR_NO_MEMORY;
    p[0] = 1;
    env->mem_free(h);
    return p[0];
}

/* Its parameter block holds the handle of a report block of at least 8 bytes. It allocates two
 * blocks of 16 bytes, fills the first with the bytes 1 to 16, and stores the first block's handle
 * in the second. It writes the second block's handle at the start of the report. Neither block
 * is freed, so they outlive the launch. */
int32_t make_two(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t len, i;
    uint8_t *report, *a, *b;
    om_mem ha, hb;
    if (param_length != 4)
        return OM_ERR_BAD_PARAM;
    report = env->mem(get32(params), &len);
    if (!report || len < 8)
        return OM_ERR_BAD_MEM;
    ha = env->mem_alloc(16);
    hb = env->mem_alloc(16);
    a = env->mem(ha, &len);
    b = env->mem(hb, &len);
    if (!a || !b)
        return OM_ERR_NO_MEMORY;
    for (i = 0; i < 16; i++)
        a[i] = i + 1;
    put32(b, ha);
    put32(report, hb);
    return OM_NO_ERR;
}

/* Its parameter block holds the handle of the report block that make_two wrote to. It maps
 * the second block from the handle there, finds the first block's handle in it, and copies the
 * first 4 bytes of the first block to the report at 4. The two launches map the blocks on their
 * own, because a mapping is good only for the launch that made it. */
int32_t follow(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t len, i;
    uint8_t *report, *a, *b;
    if (param_length != 4)
        return OM_ERR_BAD_PARAM;
    report = env->mem(get32(params), &len);
    if (!report || len < 8)
        return OM_ERR_BAD_MEM;
    b = env->mem(get32(report), &len);
    if (!b)
        return OM_ERR_BAD_MEM;
    a = env->mem(get32(b), &len);
    if (!a)
        return OM_ERR_BAD_MEM;
    for (i = 0; i < 4; i++)
        report[4 + i] = a[i];
    return OM_NO_ERR;
}

/* Allocates a block, writes the byte 7 in it and its handle at the start of the report that its
 * parameter block names, and then reads outside its memory, which must fault. */
int32_t alloc_then_fault(const om_env *env, void *params, uint32_t param_length)
{
    uint32_t len;
    uint8_t *report, *a;
    om_mem h;
    if (param_length != 4)
        return OM_ERR_BAD_PARAM;
    report = env->mem(get32(params), &len);
    if (!report || len < 4)
        return OM_ERR_BAD_MEM;
    h = env->mem_alloc(32);
    a = env->mem(h, &len);
    if (!a)
        return OM_ERR_NO_MEMORY;
    a[0] = 7;
    put32(report, h);
    return *(volatile int32_t *)0;
}
