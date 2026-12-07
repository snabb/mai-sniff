// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Polled AES-128 on the crypto engine through driverlib, without TI's AES
// drivers: no semaphores, callbacks or interrupt handler.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <ti/devices/DeviceFamily.h>
#include DeviceFamily_constructPath(inc/hw_ints.h)
#include DeviceFamily_constructPath(driverlib/aes.h)
#include DeviceFamily_constructPath(driverlib/interrupt.h)
#include <ti/drivers/Power.h>
#include <ti/drivers/dpl/HwiP.h>
#include <ti/drivers/power/PowerCC26XX.h>

static bool powered;
static uint8_t loaded[16];

// Word-aligned for the engine's DMA; room for the longest payload.
static uint32_t in_block[64];
static uint32_t out_block[64];
static uint32_t aad_word;

// Key store area 0 keeps the last key, so a key repeated across calls is
// written once; standby clears the area, which KEYWRITTENAREA then shows.
static bool load_key(const uint8_t key[16])
{
    if (memcmp(key, loaded, 16) == 0 &&
        (HWREG(CRYPTO_BASE + CRYPTO_O_KEYWRITTENAREA) & (1 << AES_KEY_AREA_0))) {
        return true;
    }
    // AESWriteToKeyStore() enables the crypto interrupt in the NVIC, for
    // which no handler is registered: disable it again before anything can
    // take it.
    uintptr_t key_hwi = HwiP_disable();
    uint32_t status = AESWriteToKeyStore(key, 16, AES_KEY_AREA_0);
    IntDisable(INT_CRYPTO_RESULT_AVAIL_IRQ);
    IntPendClear(INT_CRYPTO_RESULT_AVAIL_IRQ);
    HwiP_restore(key_hwi);
    if (status != AES_SUCCESS) {
        memset(loaded, 0, sizeof(loaded));
        return false;
    }
    memcpy(loaded, key, 16);
    return true;
}

static int start(const uint8_t key[16])
{
    if (!powered) {
        Power_setDependency(PowerCC26XX_PERIPH_CRYPTO);
        powered = true;
    }
    if (!load_key(key)) {
        return -1;
    }
    AESSelectAlgorithm(AES_ALGSEL_AES);
    if (AESReadFromKeyStore(AES_KEY_AREA_0) != AES_SUCCESS) {
        AESSelectAlgorithm(0);
        return -2;
    }
    return 0;
}

int simplelink_aes128_encrypt(const uint8_t key[16], uint8_t block[16])
{
    int status = start(key);
    if (status != 0) {
        return status;
    }
    AESSetCtrl(CRYPTO_AESCTL_DIR);
    AESSetDataLength(16);
    AESSetAuthLength(0);
    memcpy(in_block, block, 16);
    AESStartDMAOperation((const uint8_t *)in_block, 16, (uint8_t *)out_block, 16);
    uint32_t flags = AESWaitForIRQFlags(AES_RESULT_RDY | AES_DMA_BUS_ERR);
    AESSelectAlgorithm(0);
    if (flags & AES_DMA_BUS_ERR) {
        return -3;
    }
    memcpy(block, out_block, 16);
    return 0;
}

// AES-CCM decryption as the BLE Link Layer uses it: 13-octet nonce, one
// octet of AAD, 4-octet MIC.
int simplelink_aes128_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13], uint8_t aad,
                                  const uint8_t *ciphertext, size_t len, const uint8_t mic[4],
                                  uint8_t *plaintext)
{
    if (len == 0 || len > sizeof(in_block)) {
        return -4;
    }
    int status = start(key);
    if (status != 0) {
        return status;
    }
    AESWriteCCMInitializationVector(nonce, 13);
    AESConfigureCCMCtrl(13, 4, false);
    AESSetDataLength(len);
    AESSetAuthLength(1);
    aad_word = aad;
    AESStartDMAOperation((const uint8_t *)&aad_word, 1, NULL, 0);
    uint32_t flags = AESWaitForIRQFlags(AES_DMA_IN_DONE | AES_DMA_BUS_ERR);
    if (!(flags & AES_DMA_BUS_ERR)) {
        memcpy(in_block, ciphertext, len);
        AESStartDMAOperation((const uint8_t *)in_block, len, (uint8_t *)out_block, len);
        flags = AESWaitForIRQFlags(AES_RESULT_RDY | AES_DMA_BUS_ERR);
    }
    uint8_t tag[4];
    if (!(flags & AES_DMA_BUS_ERR)) {
        AESReadTag(tag, sizeof(tag));
    }
    AESIntClear(AES_RESULT_RDY | AES_DMA_IN_DONE | AES_DMA_BUS_ERR);
    AESSelectAlgorithm(0);
    if (flags & AES_DMA_BUS_ERR) {
        return -3;
    }
    if (memcmp(tag, mic, sizeof(tag)) != 0) {
        return 0;
    }
    memcpy(plaintext, out_block, len);
    return 1;
}
