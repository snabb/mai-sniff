// SPDX-License-Identifier: MIT OR Apache-2.0
//
// AES-128 and BLE AES-CCM on RADIOAES, the radio subsystem's AES engine, as
// the Silicon Labs BLE stack does it. The Secure Engine is used only to seed
// RADIOAES's DPA mask: each SE AES command costs ~300 us, RADIOAES needs no
// mailbox round trip.

#include <stdint.h>
#include <string.h>

#include "sl_se_manager.h"
#include "sl_se_manager_entropy.h"
#include "sli_protocol_crypto.h"
#include "sli_psa_driver_common.h"

// What psa_crypto_trng provides in an slc build; sli_aes_seed_mask calls it.
psa_status_t mbedtls_psa_external_get_random(void *context, uint8_t *output, size_t output_size,
                                             size_t *output_length)
{
  (void)context;
  sl_se_command_context_t ctx;
  if (sl_se_init_command_context(&ctx) != SL_STATUS_OK
      || sl_se_get_random(&ctx, output, output_size) != SL_STATUS_OK) {
    *output_length = 0;
    return -147; // PSA_ERROR_HARDWARE_FAILURE
  }
  *output_length = output_size;
  return PSA_SUCCESS;
}

int silabs_crypto_init(void)
{
  sl_status_t status = sl_se_init();
  if (status == SL_STATUS_OK) {
    status = sli_protocol_crypto_init();
  }
  if (status == SL_STATUS_OK) {
    sli_aes_seed_mask();
  }
  return (int)status;
}

int silabs_aes128_encrypt(const uint8_t key[16], uint8_t block[16])
{
  uint8_t input[16];
  memcpy(input, block, sizeof input);
  return (int)sli_aes_crypt_ecb_radio(true, key, 128, input, block);
}

int silabs_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13], uint8_t aad,
                       const uint8_t *ciphertext, size_t len, const uint8_t mic[4],
                       uint8_t *plaintext)
{
  uint8_t tag[4];
  memcpy(tag, mic, sizeof tag);
  memmove(plaintext, ciphertext, len);
  return (int)sli_ccm_auth_decrypt_ble(plaintext, len, key, nonce, aad, tag);
}
