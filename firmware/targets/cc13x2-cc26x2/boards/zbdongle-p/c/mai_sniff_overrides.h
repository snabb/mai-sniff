/* Radio overrides added to the BLE setup's common list (zbdongle-p.syscfg). */
#ifndef MAI_SNIFF_OVERRIDES_H
#define MAI_SNIFF_OVERRIDES_H

/* Firmware parameter byte 165 = 0xFF (TRM SWCU185G Table 25-19): lets
 * CMD_BLE5_GENERIC_RX accept PDUs up to 255 bytes instead of 37. SmartRF
 * Studio emits it as "Support for BLE 4.2 Data Length Extension". */
#define MAI_SNIFF_BLE_OVERRIDES() (uint32_t)0x00FF8A53

#endif
