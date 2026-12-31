# The kernel ABI for tv6m

This document describes how the device runs a kernel built for `tv6m`, which is the ARMv6-M Thumb architecture. [The device protocol](protocol.md) doesn't depend on it. Each architecture has an ABI document of its own. `kernels/include/OffloadKernel.h` is the header that kernels include, and it is ABI version 5.

A kernel takes one step. It runs once, works on device memory and returns a status. It never talks to the Mac while it runs.

## Calling a kernel

A kernel is a C function that follows the AAPCS, the standard calling convention of ARM.

```c
int32_t kernel(const om_env *env, void *params, uint32_t param_length);
```

The device starts a kernel with these registers.

| Register | Value |
|----------|-------|
| r0 | the address of the environment table |
| r1 | the address of the parameter block |
| r2 | the length of the parameter block in bytes |
| sp | the top of the kernel's stack, which is 8-byte aligned |
| lr | the address that ends the launch |
| pc | the kernel's entry point |

The other registers start at 0. The kernel returns its status in r0, and the device uses the low 16 bits of it as the status of the step. A kernel can use r0 to r3 and r12 freely, and it must keep r4 to r11 as the AAPCS says.

## The stack

Each launch has a stack of its own, and the kernel's export asks for its size. The size is a multiple of 8 from 256 to 65536 bytes. The stack grows down from its top. A kernel that runs past its end faults, and the fault ends the launch.

## The parameter block

The parameter block holds the bytes the Mac launched the kernel with. The device copies them into the launch without changing them, so every number in the block is big-endian, as it was on the wire. The kernel can read and write the block. Each launch has a block of its own, so a kernel can swap the numbers in it in place.

A kernel defines its block as a struct that a Mac program shares in one header. The struct uses `OM_U32` and `OM_U16` for its numbers, which are 32-bit and 16-bit unsigned numbers on the device and on the Mac. The kernel swaps each number it reads with `om_be32` or `om_be16`.

## The environment table

The environment is a table that the kernel may read but not write. A kernel must not depend on the values of its function pointers.

| Offset | Field |
|--------|-------|
| 0 | `abi_version`, 5 |
| 4 | `import_count` |
| 8 | `imports`, a pointer to the ids of the module's imports in import order |
| 12 | `find_builtin(name, version)` |
| 16 | `call_builtin(id, in, in_len)` |
| 20 | `ticks()` |
| 24 | `log(text)` |
| 28 | `mem_alloc(size)` |
| 32 | `mem_free(handle)` |
| 36 | `mem(handle, length)` |
| 40 | `mem_create(size)` |

`find_builtin` takes a name that ends with a zero byte and a version. It returns the built-in's id in the launch's context, which is the same id that call 11 gives, or 0. `ticks` returns milliseconds since the device started. `log` writes a line of text that ends with a zero byte to the device's log.

`mem_alloc` allocates plain device memory in the launch's context and returns its new handle, or 0 when there is no room. A launch can call it as often as it needs. The device picks the handle with the top bit set, and no live handle of the context has the same number. The memory lasts until a kernel or the Mac frees it or the context closes. Nothing frees it when the kernel returns, even after an error or a fault. A kernel can store the handle in another block or in a block that the Mac reads, and a later launch can use it. The Mac never picks a number with the top bit set.

`mem_create` allocates plain memory under the handle the Mac gave the launch to create. A launch can call it once. It returns 0 when the Mac gave no handle, when the handle is in use or when there is no room. `mem_free` frees device memory of the context. `mem` maps plain memory into the kernel's address space, stores its length at `length` and returns its address. The address is good only for that launch, and a later launch maps the handle again. It returns NULL for opaque memory and for a handle that isn't memory of the context. A kernel can map 16 blocks at once. A block that the kernel frees is gone from its address space, so a later access to it faults.

`OM_EXPORT(name, stack_size)` in the header exports a kernel. `OM_IMPORT(index, name, version)` imports a built-in, whose id is then `env->imports[index]`. Import indexes count from 0 and leave no gaps.

## Calling a built-in

A kernel calls a built-in through `call_builtin` with the built-in's id. The call takes the built-in's arguments encoded as its schema says. Every argument is a 32-bit number, so the arguments are 4 bytes each. The numbers are ordinary values in the byte order of the processor, which is little-endian on `tv6m`. The call never goes through the wire, so nothing on the Mac sees this encoding.

The kernel passes the address and the length of the encoded arguments. The call returns the built-in's status. A built-in works on device memory, so it gives the kernel no results. The Mac moves bytes in and out of device memory with copy steps, which the kernel never sees.

A pointer that a kernel passes to `call_builtin`, to `find_builtin` or to `log` must point into the kernel's own memory.

## What a kernel can reach

A kernel reads and executes its own code. It reads and writes its module's data, its stack, its parameter block and the device memory it maps. It reads the environment table. Each launch of a module shares the module's code and data, and it has its own stack and its own parameter block. Any other access is a fault, and the fault ends the launch. A fault leaves the device and the other contexts unharmed. The fault's kind and address go in the statistics.

The addresses of these regions aren't part of the ABI. A kernel must reach them only through the pointers it is given, and through its own symbols.

The kernels are compiled with `-mword-relocations`, so every absolute address in a kernel's code or data is a 4-byte word that a relocation covers. The loader adds the load address to it when the module loads.

The device gives each kernel a slice of instructions at a time. A kernel that runs long doesn't hold up the device or other streams.

## Byte order

The processor is little-endian, and the Mac is big-endian. The two byte orders meet at the kernel's parameter block and at device memory.

- The parameter block holds big-endian numbers, as the Mac sent them. The kernel swaps the ones it reads.
- Device memory holds the bytes that the Mac copied in. The kernel swaps any number it reads from memory that the Mac fills, and any number it writes for the Mac to read.
- A built-in's arguments are in the processor's byte order. A kernel passes `call_builtin` ordinary values.

`om_be32` and `om_be16` in `OffloadKernel.h` swap between big-endian and the processor's order. When a program launches a built-in directly, [the call kernel](module-image.md#the-call-kernel) does the swapping.

## The ARM image

A `tv6m` or `tm33` section of a module holds an ARM image. Every number in it is little-endian. It starts with a 24-byte header, and then come the export table, the import table, the relocations, the code and the initialized data, in that order and with nothing between them.

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | code size, a multiple of 4 |
| 4 | 4 | initialized data size |
| 8 | 4 | zeroed data size |
| 12 | 2 | number of exports, at least 1 |
| 14 | 2 | number of imports |
| 16 | 4 | number of relocations |
| 20 | 4 | reserved, 0 |

Each export is 36 bytes. It is the kernel's name in 28 bytes padded with zero bytes, the entry point's 4-byte offset into the code with the Thumb bit set, and the 4-byte stack size the kernel needs. Each import is 32 bytes. It is a built-in's name in 28 bytes padded with zero bytes, and the built-in's 4-byte version.

Each relocation is 4 bytes. Its low 30 bits are the offset of a 4-byte word in the code or the data, and the offset is a multiple of 4. Bit 30 is 0 when that word is in the code and 1 when it is in the data. Bit 31 is 0 when the word points into the code and 1 when it points into the data. The word holds an offset into the part it points to, and the loader adds that part's load address to it. The code and the data load separately, so a device can put each where it likes. The zeroed data follows the initialized data, and the device clears it when the module loads.

`tools/ommod.py` builds this image from an ELF that arm-none-eabi-gcc linked with `kernels/kernel.ld` and `-Wl,-q`.
