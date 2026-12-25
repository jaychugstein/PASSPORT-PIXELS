// Passport Pixels: reading one passport, start to finish. Everything here lives in RAM and is wiped by pass_free.
#pragma once
#include "mrtd.h"
#include "lds.h"
#include "sod.h"
enum { LOCK_NONE=0, LOCK_BAC, LOCK_PACE };
typedef struct {
    lds_t d;                    // the text: name, numbers, dates, extras
    uint8_t *dg2;int n2;int face_off,face_len,face_kind;      // the face photo (JPEG or JPEG 2000) inside DG2
    uint8_t *dg7;int n7;int sig_off,sig_len,sig_kind;         // the signature picture, when the chip has one
    sod_result_t check;
    int lock;                   // how it was unlocked
    int pace_param;             // which curve, for PACE
    bool has_sod;
} pass_t;
typedef int (*pass_reset_fn)(void *ctx);     // field off and on, chip found again: 0 ok, <0 gone
// key24: passport number, birth date and expiry date with their check digits (mrtd_key_seed). Wiped by the caller.
int  pass_read(mrtd_t *m,const char key24[25],pass_reset_fn reset,void *rctx,pass_t *p,const uint8_t rnd24[24]);
void pass_free(pass_t *p);
