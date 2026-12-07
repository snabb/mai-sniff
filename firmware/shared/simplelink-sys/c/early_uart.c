// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Polled UART0 output straight through driverlib: no interrupts, DMA or
// TI driver state, so it works before Board_init() and in fault handlers.

#include <stddef.h>
#include <stdint.h>

#include <ti/devices/DeviceFamily.h>
#include DeviceFamily_constructPath(inc/hw_memmap.h)
#include DeviceFamily_constructPath(driverlib/ioc.h)
#include DeviceFamily_constructPath(driverlib/prcm.h)
#include DeviceFamily_constructPath(driverlib/uart.h)

void simplelink_early_uart_init(uint32_t rx_dio, uint32_t tx_dio, uint32_t baud)
{
    PRCMPowerDomainOn(PRCM_DOMAIN_SERIAL);
    while (PRCMPowerDomainsAllOn(PRCM_DOMAIN_SERIAL) != PRCM_DOMAIN_POWER_ON) {
    }
    PRCMPeripheralRunEnable(PRCM_PERIPH_UART0);
    PRCMLoadSet();
    while (!PRCMLoadGet()) {
    }
    IOCPinTypeUart(UART0_BASE, rx_dio, tx_dio, IOID_UNUSED, IOID_UNUSED);
    // The CPU clock is 48 MHz from RCOSC_HF before Power_init and from the
    // crystal after it.
    UARTConfigSetExpClk(UART0_BASE, 48000000, baud,
                        UART_CONFIG_WLEN_8 | UART_CONFIG_STOP_ONE | UART_CONFIG_PAR_NONE);
    UARTEnable(UART0_BASE);
}

void simplelink_early_uart_write(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        UARTCharPut(UART0_BASE, data[i]);
    }
    while (UARTBusy(UART0_BASE)) {
    }
}
