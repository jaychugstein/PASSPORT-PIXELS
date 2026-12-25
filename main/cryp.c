// Passport Pixels: crypto helpers on mbedtls (AES and curves from its built-in parts, hashes through PSA)
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include "cryp.h"
#include <string.h>
#include "psa/crypto.h"
#include "mbedtls/private/aes.h"
#include "des.h"
#ifdef ESP_PLATFORM
#include "esp_random.h"
void cryp_random(uint8_t *b,size_t n){esp_fill_random(b,n);}
#else
#include <stdlib.h>
void cryp_random(uint8_t *b,size_t n){for(size_t i=0;i<n;i++)b[i]=(uint8_t)rand();}
#endif
void cryp_init(void){psa_crypto_init();}
void aes_ecb_enc(const uint8_t *key,int klen,const uint8_t in[16],uint8_t out[16]){mbedtls_aes_context c;mbedtls_aes_init(&c);mbedtls_aes_setkey_enc(&c,key,klen*8);mbedtls_aes_crypt_ecb(&c,MBEDTLS_AES_ENCRYPT,in,out);mbedtls_aes_free(&c);}
void aes_cbc(const uint8_t *key,int klen,const uint8_t iv0[16],uint8_t *buf,size_t n,bool enc){mbedtls_aes_context c;mbedtls_aes_init(&c);uint8_t iv[16];memcpy(iv,iv0,16);
    if(enc)mbedtls_aes_setkey_enc(&c,key,klen*8);else mbedtls_aes_setkey_dec(&c,key,klen*8);
    mbedtls_aes_crypt_cbc(&c,enc?MBEDTLS_AES_ENCRYPT:MBEDTLS_AES_DECRYPT,n,iv,buf,buf);mbedtls_aes_free(&c);des_wipe(iv,16);}
// CMAC (NIST SP 800-38B) on AES
static void dbl(uint8_t b[16]){int c=b[0]>>7;for(int i=0;i<15;i++)b[i]=(uint8_t)(b[i]<<1|b[i+1]>>7);b[15]=(uint8_t)(b[15]<<1);if(c)b[15]^=0x87;}
void aes_cmac(const uint8_t *key,int klen,const uint8_t *m,size_t n,uint8_t out[16]){
    mbedtls_aes_context c;mbedtls_aes_init(&c);mbedtls_aes_setkey_enc(&c,key,klen*8);uint8_t L[16]={0},k1[16],k2[16],x[16]={0},y[16];
    mbedtls_aes_crypt_ecb(&c,MBEDTLS_AES_ENCRYPT,L,L);memcpy(k1,L,16);dbl(k1);memcpy(k2,k1,16);dbl(k2);
    size_t nb=n?(n+15)/16:1;bool full=n&&n%16==0;
    for(size_t b=0;b<nb;b++){const uint8_t *p=m+b*16;size_t l=(b==nb-1)?n-b*16:16;
        if(b<nb-1){for(int i=0;i<16;i++)y[i]=x[i]^p[i];}
        else{uint8_t last[16]={0};if(full){memcpy(last,p,16);for(int i=0;i<16;i++)last[i]^=k1[i];}else{memcpy(last,p,l);last[l]=0x80;for(int i=0;i<16;i++)last[i]^=k2[i];}for(int i=0;i<16;i++)y[i]=x[i]^last[i];}
        mbedtls_aes_crypt_ecb(&c,MBEDTLS_AES_ENCRYPT,y,x);}
    memcpy(out,x,16);mbedtls_aes_free(&c);des_wipe(k1,16);des_wipe(k2,16);des_wipe(L,16);}
int hash_len(int a){return a==H_SHA1?20:a==H_SHA224?28:a==H_SHA256?32:a==H_SHA384?48:a==H_SHA512?64:0;}
bool hash_any(int a,const uint8_t *d,size_t n,uint8_t *out){psa_algorithm_t alg=a==H_SHA1?PSA_ALG_SHA_1:a==H_SHA224?PSA_ALG_SHA_224:a==H_SHA256?PSA_ALG_SHA_256:a==H_SHA384?PSA_ALG_SHA_384:a==H_SHA512?PSA_ALG_SHA_512:0;
    if(!alg)return false;size_t ol=0;return psa_hash_compute(alg,d,n,out,64,&ol)==PSA_SUCCESS&&(int)ol==hash_len(a);}
