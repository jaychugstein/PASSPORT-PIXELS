// Passport Pixels (drawing from Lucky Little Lottery), ported from the preview's art.js and app.js
#include "gfx.h"
#include "fonts.h"
#ifdef GFX_LOG
#include <stdio.h>
#endif
#include <string.h>
#include <stdlib.h>
uint8_t fb[1024];
void cls(void){memset(fb,0,sizeof fb);}
static int rot;   // see gfx_rotate()
static int cx0=0,cy0=0,cx1=VW,cy1=VH;   // drawing is kept inside this box (the slot reels use it)
void clip_on(int x,int y,int w,int h){int W=rot?64:VW,H=rot?128:VH;cx0=x<0?0:x;cy0=y<0?0:y;cx1=x+w>W?W:x+w;cy1=y+h>H?H:y+h;}
void clip_off(void){cx0=0;cy0=0;cx1=rot?64:VW;cy1=rot?128:VH;}
// rot 0: the usual way. 1: turned so the right edge is at the bottom. 2: turned so the left edge is at the bottom (64 wide, 128 tall)
void gfx_rotate(int r){rot=r;cx0=0;cy0=0;cx1=r?64:VW;cy1=r?128:VH;}
int gfx_w(void){return rot?64:VW;}
int gfx_h(void){return rot?128:VH;}
void dot(int x,int y,int c){if(x<cx0||y<cy0||x>=cx1||y>=cy1)return;
    if(rot==1){int t=x;x=y;y=63-t;}else if(rot==2){int t=x;x=127-y;y=t;}
    uint8_t *p=&fb[(y>>3)*128+x],m=1<<(y&7);if(c)*p|=m;else *p&=~m;}
void box(int x,int y,int w,int h,int c){for(int j=0;j<h;j++)for(int i=0;i<w;i++)dot(x+i,y+j,c);}
void line(int x0,int y0,int x1,int y1,int c){int dx=abs(x1-x0),dy=-abs(y1-y0),sx=x0<x1?1:-1,sy=y0<y1?1:-1,e=dx+dy;
    for(;;){dot(x0,y0,c);if(x0==x1&&y0==y1)break;int q=2*e;if(q>=dy){e+=dy;x0+=sx;}if(q<=dx){e+=dx;y0+=sy;}}}
#ifdef GFX_LOG   // tests only: remember where every piece of text and every box went, to check nothing touches
gfx_item_t gfx_log[256];int gfx_n;
static void logit(char k,int x0,int y0,int x1,int y1,const char *s){if(gfx_n<256){gfx_item_t *e=&gfx_log[gfx_n++];e->k=k;e->x0=x0;e->y0=y0;e->x1=x1;e->y1=y1;snprintf(e->s,sizeof e->s,"%s",s?s:"");}}
#endif
static int put(const uint16_t *cols,const uint16_t *off,const uint8_t *w,const char *s,int x,int y,int c,int k){
#ifdef GFX_LOG
    const char *s0=s;int mx0=999,my0=999,mx1=-999,my1=-999;
    for(const char *p=s;*p;p++){int ch=(unsigned char)*p-32;if(ch<0||ch>=96)continue;int xx=x;for(const char *q=s;q<p;q++){int c2=(unsigned char)*q-32;if(c2>=0&&c2<96)xx+=w[c2]*k;}
        for(int i=0;i<w[ch];i++){uint16_t b=cols[off[ch]+i];for(int j=0;b>>j;j++)if(b>>j&1){int px=xx+i*k,py=y+j*k;if(px<mx0)mx0=px;if(py<my0)my0=py;if(px+k-1>mx1)mx1=px+k-1;if(py+k-1>my1)my1=py+k-1;}}}
    if(mx1>=0)logit('t',mx0,my0,mx1,my1,s0);
#endif
    for(;*s;s++){int ch=(unsigned char)*s-32;if(ch<0||ch>=96)continue;
        for(int i=0;i<w[ch];i++){uint16_t b=cols[off[ch]+i];for(int j=0;b>>j;j++)if(b>>j&1)box(x+i*k,y+j*k,k,k,c);}
        x+=w[ch]*k;}
    return x;
}
static int wid(const uint8_t *w,const char *s){int n=0;for(;*s;s++){int ch=(unsigned char)*s-32;if(ch>=0&&ch<96)n+=w[ch];}return n;}
int J(const char *s,int x,int y,int c,int k){return put(FJ_COLS,FJ_OFF,FJ_W,s,x,y,c,k?k:1);}
int S(const char *s,int x,int y,int c){return put(FS_COLS,FS_OFF,FS_W,s,x,y,c,1);}
int Jw(const char *s,int k){return (wid(FJ_W,s)-1)*(k?k:1);}
int Sw(const char *s){return wid(FS_W,s)-1;}
int Jm(const char *s,int y,int c,int k){return J(s,(VW-Jw(s,k)+1)/2,y,c,k);}   // rounds halves up, like the preview
int Sm(const char *s,int y,int c){return S(s,(VW-Sw(s)+1)/2,y,c);}
int Jr(const char *s,int x,int y,int c,int k){return J(s,x-Jw(s,k),y,c,k);}
int Sr(const char *s,int x,int y,int c){return S(s,x-Sw(s),y,c);}
void card(int x,int y,int w,int h,int fill,int c){
#ifdef GFX_LOG
    logit(fill?'f':'c',x,y,x+w-1,y+h-1,NULL);
#endif
    if(fill){box(x+2,y,w-4,h,c);box(x+1,y+1,w-2,h-2,c);box(x,y+2,w,h-4,c);return;}
    box(x+2,y,w-4,1,c);box(x+2,y+h-1,w-4,1,c);box(x,y+2,1,h-4,c);box(x+w-1,y+2,1,h-4,c);
    dot(x+1,y+1,c);dot(x+w-2,y+1,c);dot(x+1,y+h-2,c);dot(x+w-2,y+h-2,c);
}
void sel1(int x,int y,int w,int h){card(x,y,w,h,1,1);}
int mono(const char *s,int x,int y,int c,int cur){
    int n=strlen(s);char q[2]={0,0};
    for(int i=0;i<n;i++){int cx=x+i*6+(i>>2)*3;q[0]=s[i];int w=Sw(q);
        if(i==cur){box(cx-1,y-2,7,9,c);S(q,cx+((5-w)>>1),y,1-c);}else S(q,cx+((5-w)>>1),y,c);}
    return x+n*6+((n-1)>>2)*3;
}
void title(const char *s,const char *step){J(s,4,2,1,1);if(step&&*step)Sr(step,123,5,1);}   // y 2: room for the list highlight under letters like g
void sig(int x,int y,int n,int c){
#ifdef GFX_LOG
    logit('g',x,y+1,x+10,y+5,"bars");
#endif
for(int i=0;i<4;i++){int h=2+i;if(i<n)box(x+i*3,y+5-h,2,h,c);else box(x+i*3,y+4,2,1,c);}}
