// SPDX-License-Identifier: MIT OR Apache-2.0
#include <stdint.h>
#include <ti/devices/DeviceFamily.h>
#include DeviceFamily_constructPath(driverlib/setup.h)

// Called from cortex-m-rt's __pre_init, before .data/.bss are initialised,
// where TI's own startup code calls it.
void simplelink_pre_init(void)
{
    SetupTrimDevice();
}
