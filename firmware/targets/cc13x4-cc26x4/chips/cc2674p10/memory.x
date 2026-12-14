MEMORY
{
  FLASH   : ORIGIN = 0x00000000, LENGTH = 1024K
  /* CCFG has a 2 KB flash sector of its own (TRM SWCU194 chapter 11). */
  CCFG    : ORIGIN = 0x50000000, LENGTH = 2K
  /* SRAM is 256 KB at 0x20000000, split around the uDMA control table,
     which ti/drivers/dma/UDMACC26XX.h fixes at 0x20000400 on CC13x4/CC26x4
     without TF-M. The CPU runs secure. */
  RAM_LOW : ORIGIN = 0x20000000, LENGTH = 0x400
  UDMA    : ORIGIN = 0x20000400, LENGTH = 0x400
  RAM     : ORIGIN = 0x20000800, LENGTH = 256K - 0x800
}

SECTIONS
{
  .ccfg : { KEEP(*(.ccfg)) } > CCFG
} INSERT AFTER .rodata;

SECTIONS
{
  /* driverlib's IntRegister copies the vector table here and points VTOR at
     it; 63 vectors need 256-byte alignment. */
  .ramVecs (NOLOAD) : ALIGN(256) { KEEP(*(.ramVecs)) } > RAM_LOW

  /* ALLOCATE_CONTROL_TABLE_ENTRY (GCC flavour) puts each uDMA channel's entry
     in its own section and references an `_is_placed` symbol, so an entry
     the linker script does not place fails to link. Offsets are channel
     number * 16, alternate entries + 0x200 (TI's linker scripts). */
  UDMACC26XX_dmaUart0RxControlTableEntry_is_placed = 0;
  .dmaUart0RxControlTableEntry 0x20000410 (NOLOAD) : { KEEP(*(.dmaUart0RxControlTableEntry)) } > UDMA
  UDMACC26XX_dmaUart0TxControlTableEntry_is_placed = 0;
  .dmaUart0TxControlTableEntry 0x20000420 (NOLOAD) : { KEEP(*(.dmaUart0TxControlTableEntry)) } > UDMA
  UDMACC26XX_dmaUart0RxAltControlTableEntry_is_placed = 0;
  .dmaUart0RxAltControlTableEntry 0x20000610 (NOLOAD) : { KEEP(*(.dmaUart0RxAltControlTableEntry)) } > UDMA
  UDMACC26XX_dmaUart0TxAltControlTableEntry_is_placed = 0;
  .dmaUart0TxAltControlTableEntry 0x20000620 (NOLOAD) : { KEEP(*(.dmaUart0TxAltControlTableEntry)) } > UDMA
} INSERT BEFORE .data;
