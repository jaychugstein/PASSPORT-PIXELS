// Passport Pixels: reading an e-passport chip (ICAO Doc 9303 parts 10 and 11).
// The chip is unlocked with the passport number, birth date and expiry date, by Basic Access Control (BAC) or by the newer
// PACE. Every command after that goes through Secure Messaging (3DES or AES). Everything read stays in RAM.
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "des.h"

typedef int  (*mrtd_xfer_fn)(void *ctx,const uint8_t *tx,int txn,uint8_t *rx,int rxmax);   // response length with its 2 status bytes, < 0 if gone
typedef void (*mrtd_progress_fn)(void *ctx,int done,int total);
typedef void*(*mrtd_alloc_fn)(int n);

enum {
    MRTD_OK=0,
    MRTD_LOST=-1,         // the chip stopped answering (moved away)
    MRTD_NOT_PASSPORT=-2, // no passport application on this card
    MRTD_WRONG=-3,        // the chip turned down the passport number or dates
    MRTD_NEEDS_PACE=-4,   // the chip doesn't take BAC, and its PACE isn't a kind this app has
    MRTD_SM_BAD=-5,       // a reply failed its secure messaging check
    MRTD_NO_FILE=-6,      // the file isn't there
    MRTD_NOMEM=-7,
    MRTD_STOPPED=-8,
    MRTD_PACE_FAIL=-9,    // PACE was tried and didn't finish (try BAC on a fresh start)
};
enum { SM_NONE=0, SM_3DES, SM_AES };

typedef struct {
    mrtd_xfer_fn xfer;void *ctx;mrtd_progress_fn prog;mrtd_alloc_fn alloc;
    volatile bool stop;
    int sm;int klen;uint8_t ksenc[32],ksmac[32],ssc[16];tdes_t te;
    int done,total;
    uint16_t last_sw;
    int pace_param;        // for the chip facts: which curve PACE used (0 if BAC)
} mrtd_t;

char mrz_check(const char *s,int n);
void mrtd_key_seed(const char *docno,const char *dob6,const char *exp6,char out[25]);
void mrtd_derive(const uint8_t *seed16,uint32_t c,uint8_t out16[16]);
int  mrtd_select_app(mrtd_t *m);
int  mrtd_bac(mrtd_t *m,const char key24[25],const uint8_t rnd_ifd[8],const uint8_t k_ifd[16]);
// PACE (ECDH generic mapping, 3DES or AES). ca: the chip's EF.CardAccess
bool mrtd_pace_supported(const uint8_t *ca,int n);
int  mrtd_read_cardaccess(mrtd_t *m,uint8_t *buf,int max);        // plain read before any unlocking; bytes read or < 0
int  mrtd_pace(mrtd_t *m,const char key24[25],const uint8_t *ca,int can);
int  mrtd_select_app_sm(mrtd_t *m);
int  mrtd_read_file(mrtd_t *m,uint16_t fid,uint8_t **out,int *len,int maxlen);
int  mrtd_file_size(mrtd_t *m,uint16_t fid,int *len);
int  mrtd_sm_apdu(mrtd_t *m,const uint8_t hdr[4],const uint8_t *data,int dn,int le,uint8_t *resp,int rmax,uint16_t *sw);
void mrtd_wipe(mrtd_t *m);
