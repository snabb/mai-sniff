MEMORY
{
  /* The Gecko Bootloader occupies 0x08000000..0x08006000 and starts the
     application there. The SDK's own linker script keeps the last 8 KB page
     out of application flash; so does this one. */
  FLASH : ORIGIN = 0x08006000, LENGTH = 1536K - 24K - 8K
  /* SRAM is 256 KB. Its first word is the bootloader's reset-reason record,
     which it checks after a soft reset. */
  RAM   : ORIGIN = 0x20000004, LENGTH = 256K - 4
}

SECTIONS
{
  /* SL_CODE_CLASSIFY puts SDK and RAIL functions in text_<component>_<class>
     sections; the SDK's linker script keeps them in flash with .text. */
  .text_classified : { *(SORT_BY_ALIGNMENT(text_*)) } > FLASH
} INSERT AFTER .text;
