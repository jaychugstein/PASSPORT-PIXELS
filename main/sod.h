// Passport Pixels: the genuine check (passive authentication, ICAO Doc 9303 part 11 section 5.1)
#pragma once
#include <stdint.h>
#include <stdbool.h>
enum { SOD_NONE=0, SOD_OK, SOD_BAD, SOD_CANT };
typedef struct {
    int hashes;          // SOD_OK: every file read matches the hash the government signed; SOD_BAD: one doesn't
    int signature;       // SOD_OK: the signature checks out with the signing certificate in the chip; SOD_BAD; SOD_CANT: a kind this app can't check
    char signer[4];      // country of the signing certificate (two letters)
    char hash_name[10];
} sod_result_t;
// files: up to 16 (dg number, data, length) that were read
void sod_check(const uint8_t *sod,int n,const int *dg,const uint8_t *const *data,const int *len,int files,sod_result_t *r);
