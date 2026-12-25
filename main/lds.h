// Passport Pixels: what's inside the chip's files (ICAO Doc 9303 part 10)
#pragma once
#include <stdint.h>
#include <stdbool.h>
typedef struct {
    // DG1: the machine readable zone, the two lines at the bottom of the photo page
    char doc[3];          // P, PD (diplomatic), PS (service), I (ID card)...
    char issuer[4],nat[4];
    char surname[48],given[48];
    char number[10];
    char dob[7],sex,expiry[7];
    char optional[16];     // personal number or other data some countries add
    bool td1;              // ID card layout
    // DG11: extra personal details (only some countries)
    char full_name[64],other_names[64],personal_no[24],dob_full[9],place_birth[48],address[80],phone[24],profession[32],title[32];
    // DG12: extra document details (only some countries)
    char authority[48],issue_date[9],endorse[64],personalized[16];
    bool has_dg[17];       // which files the chip says it has (EF.COM)
    char lds_version[8];
} lds_t;
int  lds_ber(const uint8_t *p,int n,int *tag,int *len);    // header bytes, or -1. Two-byte tags (5F1F...) come back as 0x5F1F
bool lds_com(const uint8_t *d,int n,lds_t *o);
bool lds_dg1(const uint8_t *d,int n,lds_t *o);
void lds_dg11(const uint8_t *d,int n,lds_t *o);
void lds_dg12(const uint8_t *d,int n,lds_t *o);
int  lds_find_image(const uint8_t *d,int n,int *off,int *len);   // 1 JPEG, 2 JPEG 2000, 0 none (DG2 face, DG7 signature)
