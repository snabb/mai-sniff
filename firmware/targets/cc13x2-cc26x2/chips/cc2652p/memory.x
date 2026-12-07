MEMORY
{
  /* CCFG is the last 0x58 bytes of the 352 KB bank. */
  FLASH   : ORIGIN = 0x00000000, LENGTH = 0x57FA8
  CCFG    : ORIGIN = 0x00057FA8, LENGTH = 0x58
  /* SRAM is 80 KB at 0x20000000, split around the uDMA control table, which
     ti/drivers/dma/UDMACC26XX.h fixes at 0x20001800 on CC13x2/CC26x2.
     The 8 KB GPRAM is not used: CCFG leaves it configured as cache. */
  RAM_LOW : ORIGIN = 0x20000000, LENGTH = 0x1800
  UDMA    : ORIGIN = 0x20001800, LENGTH = 0x400
  RAM     : ORIGIN = 0x20001C00, LENGTH = 80K - 0x1C00
}

SECTIONS
{
  .ccfg : { KEEP(*(.ccfg)) } > CCFG
} INSERT AFTER .rodata;

SECTIONS
{
  /* driverlib's IntRegister copies the vector table here and points VTOR at
     it; 54 vectors need 256-byte alignment. */
  .ramVecs (NOLOAD) : ALIGN(256) { KEEP(*(.ramVecs)) } > RAM_LOW


  /* ALLOCATE_CONTROL_TABLE_ENTRY (GCC flavour) puts each uDMA channel's entry
     in its own section and references an `_is_placed` symbol, so an entry
     the linker script does not place fails to link. Offsets are channel
     number * 16, alternate entries + 0x200 (TI's linker scripts). */
  UDMACC26XX_dmaUart0RxControlTableEntry_is_placed = 0;
  .dmaUart0RxControlTableEntry 0x20001810 (NOLOAD) : { KEEP(*(.dmaUart0RxControlTableEntry)) } > UDMA
  UDMACC26XX_dmaUart0TxControlTableEntry_is_placed = 0;
  .dmaUart0TxControlTableEntry 0x20001820 (NOLOAD) : { KEEP(*(.dmaUart0TxControlTableEntry)) } > UDMA
  UDMACC26XX_dmaUart0RxAltControlTableEntry_is_placed = 0;
  .dmaUart0RxAltControlTableEntry 0x20001A10 (NOLOAD) : { KEEP(*(.dmaUart0RxAltControlTableEntry)) } > UDMA
  UDMACC26XX_dmaUart0TxAltControlTableEntry_is_placed = 0;
  .dmaUart0TxAltControlTableEntry 0x20001A20 (NOLOAD) : { KEEP(*(.dmaUart0TxAltControlTableEntry)) } > UDMA
} INSERT BEFORE .data;
