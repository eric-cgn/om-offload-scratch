# RP2350 firmware

None of this is built. It records the considerations for a first device based on an RP2350, which has two Cortex-M33 cores at 150 MHz and 520K of SRAM.

## Division of work

On a device that also emulates disks, core 0 would keep running SCSI and storage. The Om runtime and its kernels would run on core 1. Kernels load into SRAM, and nothing writes to flash while the device runs, because a flash write stalls code that executes from flash.

## Starting without memory protection

The first firmware could leave the memory protection unit off. A kernel could then read, write or execute anything, including another program's keys, and the documentation would have to say so. The rules in [the kernel ABI](kernel-abi-tv6m.md) would still apply. The emulator checks every access, so a kernel that breaks them fails during development.

An intermediate step is one fixed setting at startup that makes everything except loaded code non-executable. It needs no fault handler.

## Protecting memory

The Cortex-M33's memory protection unit has eight regions for each core. A kernel's code, data, stack, arguments and environment table use up to five. A kernel can map more blocks than the remaining regions cover, so the firmware would treat those regions as a cache.

1. The firmware keeps a table of the blocks each context owns.
2. An access to a block that no region covers raises a MemManage fault, and MMFAR holds the address.
3. The handler looks up the address in the running context's table. If it finds the block, it selects a region with MPU_RNR, writes the block's base and limit, and returns. The instruction runs again.
4. If it finds no block, the launch ends with a fault.

Constraints:

- Regions start and end on 32-byte boundaries, so each block is rounded up.
- Regions must not overlap. An access to an address in two regions faults.
- Device memory is never executable.
- Opaque memory is never in a region. Built-ins run privileged and check handles and ranges themselves.
- The regions are cleared when the core switches to another launch.

The cost of a miss is not measured.

A Cortex-M0+ has no MemManage fault and no fault address register, and its regions are powers of two in size. An RP2040 would need another method.

## Moving blocks

Pointers from `env->mem` end with the launch, and programs hold only handles. The firmware may therefore move a block between launches to reduce fragmentation, provided that no running launch has mapped it.
