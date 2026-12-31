/* Links the calibration firmware into RAM, where tools/calibrate loads it. Everything is in
 * one region, so the counts leave out flash wait states. */
MEMORY
{
    RAM : ORIGIN = 0x20000000, LENGTH = 4M
}
ENTRY(om_setup)
SECTIONS
{
    .text : { KEEP(*(.text.om_*)) *(.text .text.*) } > RAM
    .rodata : { *(.rodata .rodata.*) } > RAM
    .data : { *(.data .data.*) } > RAM
    .bss (NOLOAD) : { *(.bss .bss.*) *(COMMON) } > RAM
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
