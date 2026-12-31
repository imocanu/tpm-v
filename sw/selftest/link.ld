MEMORY {
  rom (rx)  : ORIGIN = 0x00008000, LENGTH = 32K
  ram (rwx) : ORIGIN = 0x10000000, LENGTH = 128K
}
ENTRY(_start)
SECTIONS {
  _vectors = ORIGIN(rom);
  .text : { KEEP(*(.vectors)) KEEP(*(.init)) *(.text*) *(.rodata* .srodata*) . = ALIGN(4); } > rom
  /* The CPU reads ahead past the code in .data, so .bss must follow without a gap: a word
     that is never written is unknown in simulation. */
  .data : { . = ALIGN(4); _data_start = .; *(.data* .sdata*) *(.ramcode) . = ALIGN(8); _data_end = .; } > ram AT > rom
  _data_load = LOADADDR(.data);
  .bss (NOLOAD) : { _bss_start = .; *(.bss* .sbss* COMMON) . = ALIGN(4); _bss_end = .; } > ram
  _stack_top = ORIGIN(ram) + LENGTH(ram);
}
