// Passport Pixels: the POOM's NFC chip (ST25R3916), looking for an ISO 14443-4 card and talking to it
#pragma once
#include <stdint.h>
#include <stdbool.h>
bool nfc_init(void);                 // after hw_init(); false if the NFC chip didn't answer
enum { NFC_NONE=0, NFC_ISODEP=1, NFC_OTHER=2 };
int  nfc_find(int ms);               // field on, looks for up to ms; NFC_ISODEP when a passport-like chip is ready
int  nfc_xfer(void *ctx,const uint8_t *tx,int txn,uint8_t *rx,int rmax);   // one APDU; response length or -1
void nfc_off(void);                  // field off, card forgotten
