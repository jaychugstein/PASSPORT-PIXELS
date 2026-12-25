// Passport Pixels: the newer crypto the passport chip may ask for (AES, CMAC, elliptic curves) and hashes for the genuine check.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
void cryp_init(void);
void cryp_random(uint8_t *b,size_t n);
void aes_ecb_enc(const uint8_t *key,int klen,const uint8_t in[16],uint8_t out[16]);
void aes_cbc(const uint8_t *key,int klen,const uint8_t iv[16],uint8_t *buf,size_t n,bool enc);   // in place, n a multiple of 16
void aes_cmac(const uint8_t *key,int klen,const uint8_t *m,size_t n,uint8_t out[16]);
enum { H_NONE=0, H_SHA1, H_SHA224, H_SHA256, H_SHA384, H_SHA512 };
int  hash_len(int alg);
bool hash_any(int alg,const uint8_t *d,size_t n,uint8_t *out);   // out holds up to 64 bytes
