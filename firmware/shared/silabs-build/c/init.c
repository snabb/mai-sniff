// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Platform start-up in sl_main_init()'s order, for the components in
// sl_component_catalog.h, without sl_main itself.

#include <stdbool.h>
#include <stdint.h>

#include "sl_clock_manager.h"
#include "sl_clock_manager_init.h"
#include "sl_device_init_dcdc.h"
#include "sl_gpio.h"
#include "sl_hal_gpio.h"
#include "sl_hal_system.h"
#include "sl_hfxo_manager.h"
#include "sl_interrupt_manager.h"
#include "sl_power_manager.h"
#include "sl_rail_util_compatible_pa.h"
#include "sl_rail_util_power_manager_init.h"
#include "sl_sleeptimer.h"

void silabs_init(void)
{
    sl_hal_system_init();
    sl_interrupt_manager_init();
    sl_hfxo_manager_init_hardware();
    sl_device_init_dcdc();
    sl_clock_manager_init();
    sl_sleeptimer_init();
    sl_power_manager_init();

    // sl_main_second_stage_init(), with slc's sl_event_handler.c.
    sl_clock_manager_runtime_init();
    sl_gpio_init();
    sl_hfxo_manager_init();
    sl_rail_util_pa_init();
    sl_rail_util_power_manager_init();
}

void silabs_gpio_output(uint8_t port, uint8_t pin, bool high)
{
    sl_clock_manager_enable_bus_clock(SL_BUS_CLOCK_GPIO);
    sl_gpio_t gpio = { .port = port, .pin = pin };
    sl_hal_gpio_set_pin_mode(&gpio, SL_GPIO_MODE_PUSH_PULL, high);
}

// Power manager hooks slc generates. The firmware never asks the power
// manager to sleep, so these only need to exist.
bool sl_power_manager_is_ok_to_sleep(void)
{
    return true;
}

bool sl_power_manager_sleep_on_isr_exit(void)
{
    return sl_power_manager_is_latest_wakeup_internal();
}
