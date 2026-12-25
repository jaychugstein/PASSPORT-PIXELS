// Passport Pixels: DES and two-key triple DES, for the passport's Basic Access Control (ICAO 9303 part 11)
#pragma once
#include <stdint.h>
#include <stddef.h>
typedef struct { uint32_t k[3][32]; } tdes_t;            // round keys for K1, K2, K1 (two-key EDE)
void tdes_setkey(tdes_t *t, const uint8_t key16[16]);
void tdes_cbc_enc(const tdes_t *t, uint8_t *buf, size_t n);   // n a multiple of 8, IV of zeros, in place
void tdes_cbc_dec(const tdes_t *t, uint8_t *buf, size_t n);
// ISO 9797-1 MAC algorithm 3 (retail MAC) over data that is already padded to a multiple of 8
void retail_mac(const uint8_t key16[16], const uint8_t *data, size_t n, uint8_t out[8]);
void des_wipe(void *p, size_t n);
