/*
 * Links a kernel for tools/ommod.py. Code and read-only data link at 0, and writable data
 * links at 20000000h. The module tool turns every absolute address into a relocation, so the
 * device can load each part anywhere. The export and import records link at 60000000h, and
 * the tool reads them but leaves them out of the module.
 */
SECTIONS
{
    . = 0;
    .text : {
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
    }
    . = 0x20000000;
    .data : {
        *(.data .data.*)
        . = ALIGN(4);
    }
    .bss (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
    }
    . = 0x60000000;
    .om.exports : { KEEP(*(.om.exports)) }
    .om.imports : { KEEP(*(.om.imports)) }
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) *(.got*) *(.init_array*) *(.fini_array*) }
}
