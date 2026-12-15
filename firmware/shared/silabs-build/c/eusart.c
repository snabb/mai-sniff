// SPDX-License-Identifier: MIT OR Apache-2.0
//
// EUSART0 as the host link: polled output for boot and fault messages, then
// interrupt-driven rings so the main loop neither blocks on a 16-byte FIFO
// nor loses input while it is busy.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "em_device.h"
#include "sl_clock_manager.h"
#include "sl_hal_eusart.h"
#include "sl_hal_gpio.h"

#define TX_SIZE 4096u
#define RX_SIZE 1024u

// Single producer, single consumer: the main loop only advances one index
// of each ring and the interrupt handlers the other. Only the main loop needs
// compiler barriers between data and indices: to it, a handler runs all at once.
static uint8_t tx_buf[TX_SIZE];
static volatile uint32_t tx_head, tx_tail;
static uint8_t rx_buf[RX_SIZE];
static volatile uint32_t rx_head, rx_tail;

static void pin(uint8_t port, uint8_t pin, sl_gpio_mode_t mode, bool out)
{
    sl_gpio_t gpio = { .port = port, .pin = pin };
    sl_hal_gpio_set_pin_mode(&gpio, mode, out);
}

// Configures EUSART0 8N1 at `baud` on the given pins, polled. `rts_port`
// 0xff for none; otherwise RTS is driven low (ready) for hosts that use
// RTS/CTS, as the firmware never needs to stop the host.
void silabs_uart_init(uint8_t tx_port, uint8_t tx_pin, uint8_t rx_port, uint8_t rx_pin,
                      uint8_t rts_port, uint8_t rts_pin, uint32_t baud)
{
    sl_clock_manager_enable_bus_clock(SL_BUS_CLOCK_GPIO);
    sl_clock_manager_enable_bus_clock(SL_BUS_CLOCK_EUSART0);
    NVIC_DisableIRQ(EUSART0_RX_IRQn);
    NVIC_DisableIRQ(EUSART0_TX_IRQn);

    pin(tx_port, tx_pin, SL_GPIO_MODE_PUSH_PULL, true);
    pin(rx_port, rx_pin, SL_GPIO_MODE_INPUT_PULL, true);
    if (rts_port != 0xff) {
        pin(rts_port, rts_pin, SL_GPIO_MODE_PUSH_PULL, false);
    }

    uint32_t freq = 0;
    sl_clock_manager_get_clock_branch_frequency(SL_CLOCK_BRANCH_EUSART0CLK, &freq);
    sl_hal_eusart_uart_init_t init = SL_HAL_EUSART_UART_INIT_DEFAULT_HF;
    init.clock_div = sl_hal_eusart_uart_calculate_clock_div(freq, baud, init.oversampling);
    sl_hal_eusart_init_uart_hf(EUSART0, &init);
    // TXFL means room for at least TXFIW frames: refill eight at a time
    // rather than taking an interrupt per byte.
    EUSART0->CFG1 = (EUSART0->CFG1 & ~_EUSART_CFG1_TXFIW_MASK) | EUSART_CFG1_TXFIW_EIGHTFRAMES;

    GPIO->EUSARTROUTE[0].TXROUTE = ((uint32_t)tx_port << _GPIO_EUSART_TXROUTE_PORT_SHIFT)
                                   | ((uint32_t)tx_pin << _GPIO_EUSART_TXROUTE_PIN_SHIFT);
    GPIO->EUSARTROUTE[0].RXROUTE = ((uint32_t)rx_port << _GPIO_EUSART_RXROUTE_PORT_SHIFT)
                                   | ((uint32_t)rx_pin << _GPIO_EUSART_RXROUTE_PIN_SHIFT);
    GPIO->EUSARTROUTE[0].ROUTEEN = GPIO_EUSART_ROUTEEN_TXPEN | GPIO_EUSART_ROUTEEN_RXPEN;

    EUSART0->IF_CLR = _EUSART_IF_MASK;
    sl_hal_eusart_enable(EUSART0);
    sl_hal_eusart_enable_rx(EUSART0);
    sl_hal_eusart_enable_tx(EUSART0);
}

// Polled write; returns once the bytes have left the shift register. Usable
// before silabs_uart_start() and, with interrupts masked, after it.
void silabs_uart_write_polled(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        while (!(EUSART0->STATUS & EUSART_STATUS_TXFL)) {
        }
        EUSART0->TXDATA = data[i];
    }
    while (!(EUSART0->STATUS & EUSART_STATUS_TXC)) {
    }
}

// Switches to the interrupt-driven rings.
void silabs_uart_start(uint32_t priority)
{
    tx_head = tx_tail = 0;
    rx_head = rx_tail = 0;
    EUSART0->IF_CLR = _EUSART_IF_MASK;
    EUSART0->IEN_SET = EUSART_IEN_RXFL;
    NVIC_SetPriority(EUSART0_RX_IRQn, priority);
    NVIC_SetPriority(EUSART0_TX_IRQn, priority);
    NVIC_ClearPendingIRQ(EUSART0_RX_IRQn);
    NVIC_ClearPendingIRQ(EUSART0_TX_IRQn);
    NVIC_EnableIRQ(EUSART0_RX_IRQn);
    NVIC_EnableIRQ(EUSART0_TX_IRQn);
}

// Queues what fits of `data`; returns the number of bytes taken.
size_t silabs_uart_write(const uint8_t *data, size_t len)
{
    uint32_t head = tx_head;
    size_t n = 0;
    while (n < len && head - tx_tail < TX_SIZE) {
        tx_buf[head % TX_SIZE] = data[n++];
        head++;
    }
    __COMPILER_BARRIER();
    tx_head = head;
    if (n) {
        // The handler clears it once the ring is empty. It cannot run
        // between the store above and this one with a stale view, as it
        // always preempts the main loop as a whole.
        EUSART0->IEN_SET = EUSART_IEN_TXFL;
    }
    return n;
}

// Takes up to `len` received bytes; returns how many.
size_t silabs_uart_read(uint8_t *data, size_t len)
{
    uint32_t tail = rx_tail;
    size_t n = 0;
    while (n < len && tail != rx_head) {
        __COMPILER_BARRIER();
        data[n++] = rx_buf[tail % RX_SIZE];
        tail++;
    }
    __COMPILER_BARRIER();
    rx_tail = tail;
    return n;
}

void EUSART0_RX_IRQHandler(void)
{
    EUSART0->IF_CLR = EUSART_IF_RXFL;
    uint32_t head = rx_head;
    while (EUSART0->STATUS & EUSART_STATUS_RXFL) {
        uint8_t byte = (uint8_t)EUSART0->RXDATA;
        if (head - rx_tail < RX_SIZE) {
            rx_buf[head % RX_SIZE] = byte;
            head++;
        }
    }
    rx_head = head;
}

void EUSART0_TX_IRQHandler(void)
{
    EUSART0->IF_CLR = EUSART_IF_TXFL;
    uint32_t tail = tx_tail;
    while (tail != tx_head && (EUSART0->STATUS & EUSART_STATUS_TXFL)) {
        for (int i = 0; i < 8 && tail != tx_head; i++) {
            EUSART0->TXDATA = tx_buf[tail % TX_SIZE];
            tail++;
        }
    }
    tx_tail = tail;
    if (tail == tx_head) {
        EUSART0->IEN_CLR = EUSART_IEN_TXFL;
    }
}
