/* The stub as one block: first the entry, last the place for the records. */
ENTRY(_start)
SECTIONS
{
    . = 0;
    .text : { *(.start) *(.text .text.*) *(.rodata .rodata.*) . = ALIGN(8); packed = .; }
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
    .data : { *(.data*) *(.bss*) *(.got*) }
    ASSERT(SIZEOF(.data) == 0, "the stub must not have data")
}
