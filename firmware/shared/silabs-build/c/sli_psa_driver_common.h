// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Stands in for the SDK header of this name, which needs mbedTLS's PSA
// headers and configuration. sli_radioaes_management.c includes it only for
// the randomness hook that seeds the RADIOAES mask; crypto.c defines it.

#ifndef SLI_PSA_DRIVER_COMMON_H
#define SLI_PSA_DRIVER_COMMON_H

#include <stddef.h>
#include <stdint.h>

typedef int32_t psa_status_t;
#define PSA_SUCCESS ((psa_status_t)0)

psa_status_t mbedtls_psa_external_get_random(void *context, uint8_t *output, size_t output_size,
                                             size_t *output_length);

#endif
