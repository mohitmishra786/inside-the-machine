/* START is the load address. The constants come before the code. */
SECTIONS
{
  . = START;
  .vectors : { KEEP(*(.vectors)) }
  .rodata  : { *(.rodata .rodata.*) }
  .text    : { *(.text .text.*) }
  . = ALIGN(4);
  load_start = .;
  .data 0x20000000 : AT(load_start) {
    data_start = .; *(.data .data.*); . = ALIGN(4); data_end = .;
  }
  .bss (NOLOAD) : { bss_start = .; *(.bss .bss.*); . = ALIGN(4); bss_end = .; }
  /DISCARD/ : { *(.ARM.exidx* .ARM.extab*) }
}
