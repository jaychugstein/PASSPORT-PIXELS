// Passport Pixels: turning the passport's photo into a 1-bit pixel portrait
#pragma once
#include <stdint.h>
#include <stdbool.h>
// the photo, decoded and boiled down to grey (0 black .. 255 white), kept small: MW x MH, a 3:4 portrait
#define MW 120
#define MH 160
typedef struct { uint8_t g[MW*MH]; bool ok; } master_t;
// kind: 1 JPEG, 2 JPEG 2000. Returns 0 if it worked, else an error number (see img.c)
int  img_decode(const uint8_t *d,int n,int kind,master_t *m);
// renders a w x h 1-bit picture (row by row, 1 = lit pixel) from the master: levels, a little sharpening, Atkinson dithering
void img_render(const master_t *m,int w,int h,uint8_t *out);
// the signature picture (DG7), fitted into w x h with the ink lit
int  img_decode_sig(const uint8_t *d,int n,int kind,uint8_t *out,int w,int h);
void img_wipe(master_t *m);
