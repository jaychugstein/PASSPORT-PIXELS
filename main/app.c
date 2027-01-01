// Passport Pixels: a novelty app for the POOM. It reads the chip in the passport you're holding, after you type the details from its
// photo page, and shows what's already printed there: the photo as a pixel portrait, the name and the other details.
//
// Privacy: the passport number, dates, name and photo are kept in RAM only while the app is open. Nothing is written
// to flash, the SD card or a log, nothing is sent over Wi-Fi or Bluetooth (both are never started), and everything is
// wiped when you leave, after 5 minutes left alone, and before the POOM goes back to its menu. The chip is only read:
// nothing on it is changed. It only answers a few centimetres away, and only to someone who has the details printed
// on its photo page.
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_heap_caps.h"
#include "hw.h"
#include "gfx.h"
#include "nfc.h"
#include "mrtd.h"
#include "pass.h"
#include "cryp.h"
#include "img.h"
#include "sha1.h"
#include "countries.h"
#include "flags.h"

#define FPS 60
static void wipe(void *p,size_t n){des_wipe(p,n);}

// ---------------------------------------------------------------- what you typed (RAM only)
static char docno[10];            // up to 9 letters and digits
static int dob[3]={1,1,1990},exp_[3]={1,1,2030};   // day, month, year
static const char *MON[12]={"JAN","FEB","MAR","APR","MAY","JUN","JUL","AUG","SEP","OCT","NOV","DEC"};
static int mdays(int m,int y){static const int D[12]={31,28,31,30,31,30,31,31,30,31,30,31};return m==2&&((y%4==0&&y%100)||y%400==0)?29:D[m-1];}
static void yymmdd(const int d[3],char o[7]){snprintf(o,7,"%02d%02d%02d",d[2]%100,d[1],d[0]);}

// ---------------------------------------------------------------- what the chip gave (RAM only)
static pass_t P;                   // the text, the check, how it was unlocked
static master_t *photo;            // the photo, small and grey (in PSRAM)
static uint8_t pic[64*96];         // the portrait as drawn now (44 x 56 the usual way, 60 x 80 on its side)
#define SGW 116
#define SGH 30
static uint8_t sigpic[SGW*SGH];static bool has_sig;
static const char *country_name(const char *c){if(!c||!c[0])return "";for(unsigned i=0;i<sizeof COUNTRIES/sizeof *COUNTRIES;i++)if(!strcmp(COUNTRIES[i].code,c))return COUNTRIES[i].name;return c;}
static const char *country_cc(const char *cc){if(!cc||!cc[0])return "";for(unsigned i=0;i<sizeof COUNTRIES/sizeof *COUNTRIES;i++)if(!strcmp(COUNTRIES[i].cc,cc))return COUNTRIES[i].name;return cc;}

// ---------------------------------------------------------------- the reader, in its own task so the screen keeps moving
enum{R_IDLE,R_SEARCH,R_UNLOCK,R_READ,R_DEVELOP,R_DONE,R_FAIL};
static volatile int r_phase,r_err,r_done,r_total,r_lost;static volatile bool r_go,r_cancel;static TaskHandle_t r_task;
static mrtd_t M;
static void *alloc_big(int n){void *p=heap_caps_malloc(n,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);return p?p:malloc(n);}
static void prog(void *c,int d,int t){r_done=d;r_total=t;}
static void forget_chip(void){mrtd_wipe(&M);M.done=M.total=0;}
static int refind(void *c){nfc_off();vTaskDelay(pdMS_TO_TICKS(60));for(int i=0;i<12;i++){if(r_cancel)return -1;if(nfc_find(250)==NFC_ISODEP)return 0;}return -1;}   // field off and on between locks
static void reader(void *a){
    for(;;){
        while(!r_go){vTaskDelay(pdMS_TO_TICKS(20));}
        r_go=false;r_err=0;r_done=r_total=0;r_lost=0;
        int e=0;
        for(;;){   // keep looking until the chip has given everything, or you press B
            if(r_cancel)break;
            r_phase=R_SEARCH;int f=nfc_find(250);if(r_cancel)break;
            if(f==NFC_OTHER){r_err=MRTD_NOT_PASSPORT;vTaskDelay(pdMS_TO_TICKS(400));continue;}
            if(f!=NFC_ISODEP)continue;
            r_err=0;r_phase=R_UNLOCK;forget_chip();M.xfer=nfc_xfer;M.ctx=NULL;M.prog=prog;M.alloc=alloc_big;M.stop=false;
            char key[25],d6[7],e6[7];yymmdd(dob,d6);yymmdd(exp_,e6);mrtd_key_seed(docno,d6,e6,key);
            uint8_t rnd[24];esp_fill_random(rnd,sizeof rnd);
            pass_free(&P);
            M.total=0;
            e=pass_read(&M,key,refind,NULL,&P,rnd);
            wipe(key,sizeof key);wipe(d6,7);wipe(e6,7);wipe(rnd,sizeof rnd);
            if(e==MRTD_LOST||e==MRTD_SM_BAD||e==MRTD_STOPPED||e==MRTD_PACE_FAIL){pass_free(&P);nfc_off();r_lost++;continue;}   // moved away mid-read: forget it all and look again
            break;}
        nfc_off();forget_chip();
        if(r_cancel){r_cancel=false;pass_free(&P);r_phase=R_IDLE;continue;}
        if(e){r_err=e;pass_free(&P);r_phase=R_FAIL;continue;}
        // the pictures: decoded at the lowest priority, so the screen and buttons stay quick
        r_phase=R_DEVELOP;
        if(!photo)photo=alloc_big(sizeof *photo);
        vTaskPrioritySet(NULL,1);   // the same share as the screen (the POOM has one core): neither can hold up the other
        int de=photo?img_decode(P.dg2+P.face_off,P.face_len,P.face_kind,photo):1;
        has_sig=P.dg7&&img_decode_sig(P.dg7+P.sig_off,P.sig_len,P.sig_kind,sigpic,SGW,SGH)==0;
        vTaskPrioritySet(NULL,2);
        if(P.dg2){wipe(P.dg2,P.n2);free(P.dg2);P.dg2=NULL;P.n2=0;}if(P.dg7){wipe(P.dg7,P.n7);free(P.dg7);P.dg7=NULL;P.n7=0;}
        if(de){r_err=100+de;pass_free(&P);r_phase=R_FAIL;continue;}
        r_phase=R_DONE;
    }
}

// ---------------------------------------------------------------- screens
enum{S_TITLE,S_ABOUT,S_PRIV,S_NUM,S_DOB,S_EXP,S_CHECK,S_SCAN,S_FAIL,S_DEV,S_PHOTO,S_LEAVE};
static int scr=S_TITLE,tick,idle,rest;static bool redraw;static bool nfc_ready;static int last_phase=-1,last_q;
static void go(int s){scr=s;tick=0;redraw=true;}
static int page,npages,scroll;
static void wipe_all(void){   // everything the passport gave, and everything you typed
    r_cancel=true;wipe(docno,sizeof docno);dob[0]=dob[1]=1;dob[2]=1990;exp_[0]=exp_[1]=1;exp_[2]=2030;
    pass_free(&P);if(photo)img_wipe(photo);wipe(pic,sizeof pic);wipe(sigpic,sizeof sigpic);has_sig=false;forget_chip();page=npages=scroll=0;}
static void exit_to_poom(void){wipe_all();if(photo){img_wipe(photo);}nfc_off();tone(0,0);vTaskDelay(pdMS_TO_TICKS(30));esp_restart();}
// ---------------------------------------------------------------- sounds (all original)
static int sq_t=-1,sq_n;static const int *sq;static int sq_len;
static void play(const int *notes,int n){sq=notes;sq_len=n;sq_t=0;sq_n=0;}   // notes: pairs of Hz, frames
static void sound_tick(void){if(sq_t<0)return;if(sq_t==0){if(sq_n>=sq_len){sq_t=-1;tone(0,0);return;}int hz=sq[sq_n*2],fr=sq[sq_n*2+1];if(hz)tone(hz,fr*16);else tone(0,0);sq_t=fr;sq_n++;}sq_t--;if(sq_t==0&&sq_n>=sq_len){sq_t=-1;}}
static void click(void){tone(1500,12);}
static void tick_snd(int hz){tone(hz,10);}
static const int SND_FOUND[]={740,3,0,2,1109,6};          // a quick up-step: the chip answered
static const int SND_NO[]={330,8,0,3,262,14};             // two low notes: the chip said no
static const int SND_SHUT[]={2400,1,900,1,0,4,2600,1,700,2};   // shutter: click-clack
static const int SND_STAMP[]={196,3,0,2,1568,2,2093,5};    // a low thud and a bright tick: checked
static const int SND_WIPE[]={1800,2,1400,2,1000,2,700,3,450,5};   // a falling swish: wiped

// ---------------------------------------------------------------- lights: 0,1,2,5,3,4 by the d-pad, then 6,7,8 by A and B (left to right)
static uint8_t LED[NUM_LEDS][3];static const int LR9[9]={0,1,2,5,3,4,6,7,8};
static void put(int i,int r,int g,int b,float k){int v;v=LED[i][0]+r*k;LED[i][0]=v>255?255:v;v=LED[i][1]+g*k;LED[i][1]=v>255?255:v;v=LED[i][2]+b*k;LED[i][2]=v>255?255:v;}
static const flag_t *flag_of(const char *c){static const flag_t UTO={"UTO",{0x2060E0,0xFFFFFF,0},2};if(!c||!c[0])return NULL;if(!strcmp(c,"UTO"))return &UTO;
    for(unsigned i=0;i<sizeof FLAGS/sizeof *FLAGS;i++)if(!strcmp(FLAGS[i].code,c))return &FLAGS[i];return NULL;}
static void flag_lights(float k){   // the issuing country's colours: in bands under the d-pad, one each by the buttons
    const flag_t *f=flag_of(P.d.issuer);if(!f||!f->n)return;
    for(int i=0;i<6;i++){uint32_t c=f->c[i*f->n/6];float w=(c==0xFFFFFF||((c>>16)>200&&((c>>8)&255)>200&&(c&255)>200))?0.55f:1.0f;put(LR9[i],c>>16,(c>>8)&255,c&255,k*w);}
    for(int i=0;i<3;i++){uint32_t c=f->c[i%f->n];float w=((c>>16)>200&&((c>>8)&255)>200&&(c&255)>200)?0.55f:1.0f;put(LR9[6+i],c>>16,(c>>8)&255,c&255,k*w);}}
static void title_lights(int t);   // with the title, below
static void lights(void){memset(LED,0,sizeof LED);
    if(scr==S_TITLE){title_lights(tick);return;}
    if(scr==S_SCAN){
        if(r_phase==R_SEARCH){int p=(tick/6)%12;for(int i=0;i<9;i++){int d=abs(i-(p<9?p:16-p));if(d<2)put(LR9[i],40,110,255,d?0.25f:0.8f);}return;}   // looking: a blue light goes back and forth
        float q=r_total>0?(float)r_done/r_total:0;for(int i=0;i<9;i++){float f=q*9-i;f=f<0?0:f>1?1:f;put(LR9[i],30,255,90,0.08f+0.7f*f);}return;}   // reading: green fills up
    if(scr==S_DEV){for(int i=0;i<9;i++){float w=.5f+.5f*sinf(tick*.18f-i*.7f);put(LR9[i],255,150,40,0.08f+0.5f*w*w);}return;}
    if(scr==S_FAIL&&tick<40&&(tick/8)%2==0){for(int i=0;i<9;i++)put(i,255,40,20,0.5f);return;}
    if(scr==S_PHOTO||scr==S_LEAVE){int t=scr==S_PHOTO?tick:999;
        if(t<50){float k=1.0f-t/50.0f;for(int i=0;i<9;i++)put(i,255,250,235,k);}   // a flash for the photo
        float in=t<50?0:t<110?(t-50)/60.0f:1;flag_lights(in*(0.85f+0.15f*sinf(tick*.04f)));}
}

// ---------------------------------------------------------------- noise that settles into a picture (title, developing, the reveal)
static uint32_t hsh(uint32_t x){x^=x>>16;x*=0x7FEB352Du;x^=x>>15;x*=0x846CA68Bu;x^=x>>16;return x;}
// shows bits (w x h, 1 = lit) at x,y: each pixel has its own moment to settle, before that it flickers
static void settle(const uint8_t *bits,int w,int h,int x0,int y0,float q,int t){
    for(int y=0;y<h;y++)for(int x=0;x<w;x++){uint32_t r=hsh(x*131+y*7919);float when=(r&1023)/1023.0f*0.8f+(float)y/h*0.2f;int on;
        if(q>=when)on=bits[y*w+x];else on=(hsh(r+t*977)&3)==0&&q>when-0.35f;
        if(on)dot(x0+x,y0+y,1);}}

// ---------------------------------------------------------------- title
// A passport slides in and swings open, PASSPORT and PIXELS drop in with a bold shadow, a scan line runs down and the
// photo comes out of the noise, then a camera flash and the photo is done. After that the photo blinks and a shine
// runs over PIXELS now and then.
#define T_END 186                  // the intro is over here (a key press jumps to it)
static const char *FACE[32]={      // the photo: 28 x 32, '#' dark, '.' lit (a light background, like a real passport photo)
"............................",
"............................",
"..........########..........",
"........############........",
".......##############.......",
"......################......",
"......######....######......",
".....####..........####.....",
".....###............###.....",
".....##..............##.....",
".....##..####..####..##.....",
".....#................#.....",
".....#...##......##...#.....",
"....##...##......##...##....",
"....#.#..............#.#....",
"....#.#......#.......#.#....",
".....##......##......##.....",
"......#..............#......",
"......#....######....#......",
".......#............#.......",
"........#..........#........",
".........##......##.........",
"..........##....##..........",
"...........######...........",
"..........#......#..........",
".......###........###.......",
".....####..........####.....",
"...######....##....######...",
"..#######....##....#######..",
".########....##....########.",
"#########....##....#########",
"#########....##....#########"};
#define FX 7
#define FY 8
static int face_on(int x,int y,int blink){char c=FACE[y][x];
    if(blink&&(y==12||y==13)&&c=='#'&&(x<14?x>=9:x<=19)){return y==13?0:1;}   // eyes shut: a line, not a dot
    if(blink&&y==12&&c=='.'&&((x>=9&&x<=10)||(x>=18&&x<=19)))return 1;
    return c=='.';}
static int ease_back(int d,int n){float q=d>=n?1:(float)d/n;q-=1;return (int)(1000*(1+q*q*(2.6f*q+1.6f)));}   // 0..1000, a little past and back
static int lit_at(int x,int y){return fb[(y>>3)*128+x]>>(y&7)&1;}
// bold letters: a solid shadow down and right, a dark ring round the letters, then the letters
static void bold_text(const char *s,int x,int y,int k,int dx,int dy){
    static uint8_t m[1024];memcpy(m,fb,1024);cls();J(s,x,y,1,k);uint8_t g[1024];memcpy(g,fb,1024);memcpy(fb,m,1024);
    #define G(a,b) ((a)>=0&&(a)<128&&(b)>=0&&(b)<64&&(g[((b)>>3)*128+(a)]>>((b)&7)&1))
    int x0=x-2,x1=x+Jw(s,k)+dx+3,y0=y-2,y1=y+12*k+dy+3;if(x0<0)x0=0;if(y0<0)y0=0;if(x1>128)x1=128;if(y1>64)y1=64;   // only round the letters: quick enough for every frame
    for(int yy=y0;yy<y1;yy++)for(int xx=x0;xx<x1;xx++)if(G(xx-dx,yy-dy)||G(xx-dx+(dx>0),yy-dy+(dy>0)))dot(xx,yy,1);
    for(int yy=y0;yy<y1;yy++)for(int xx=x0;xx<x1;xx++){int n=G(xx,yy)||G(xx-1,yy)||G(xx+1,yy)||G(xx,yy-1)||G(xx,yy+1);if(n)dot(xx,yy,0);}
    for(int yy=y0;yy<y1;yy++)for(int xx=x0;xx<x1;xx++)if(G(xx,yy))dot(xx,yy,1);
    #undef G
}
static void passport_cover(int x,int y,int w,int h){   // a closed passport: a lit cover with a dark globe and the chip sign
    if(w<3){box(x,y+2,1,h-4,1);return;}
    card(x,y,w,h,1,1);int cx=x+w/2,cy=y+20,r=w*8/34;
    for(int a=0;a<64;a++){float t=a*6.2832f/64;dot(cx+(int)lroundf(r*cosf(t)),cy+(int)lroundf(r*sinf(t)),0);}
    if(r>2){box(cx-r+1,cy,2*r-1,1,0);box(cx,cy-r+1,1,2*r-1,0);for(int a=0;a<32;a++){float t=a*6.2832f/32;dot(cx+(int)lroundf(r*0.45f*cosf(t)),cy+(int)lroundf(r*sinf(t)),0);}}
    if(w>20){box(x+w/2-9,y+6,18,2,0);                                        // the word on the cover, as a band
        int px=x+w/2-5,py=y+h-13;box(px,py,11,1,0);box(px,py+6,11,1,0);box(px,py,1,7,0);box(px+10,py,1,7,0);   // the chip sign: a box with a ring in it
        box(px+4,py+2,3,1,0);box(px+4,py+4,3,1,0);dot(px+3,py+3,0);dot(px+7,py+3,0);}
}
static void title_screen(int t){
    int T=t<T_END?t:T_END;
    card(2,2,124,60,0,1);
    clip_on(4,4,120,56);
    // the passport slides up, then its cover swings open to the left
    int py=5;if(T<22)py=5+(1000-ease_back(T,22))*56/1000;
    int pw=34;if(T>=24&&T<40)pw=34-(T-24)*34/16;if(T>=40)pw=0;
    if(T>=24){   // the page under the cover
        card(4,py,34,54,0,1);
        int q=T<90?0:T>=150?1000:(T-90)*1000/60;int sy=FY+q*32/1000;   // the scan line's row in the photo
        int blink=t>=T_END&&((t-T_END)%220)<8;
        int flash=T>=150&&T<156;
        for(int y=0;y<32;y++)for(int x=0;x<28;x++){int on;
            if(T>=150||FY+y<sy)on=face_on(x,y,blink);                              // scanned: the photo
            else{uint32_t r=hsh(x*131+y*7919+(t/3)*977);on=(r&3)==0;}               // not yet: noise
            if(on)dot(FX+x,py-5+FY+y,1);}
        if(T>=90&&T<150)box(FX-1,py-5+sy,30,2,1);                                  // the scan line
        if(T>=56){const char *a="P<POOM",*b="<<<<<<";S(a,7,py+38,1);S(b,7,py+45,1);}
        (void)flash;
    }
    if(T<40)passport_cover(4,py,pw,54);
    // PASSPORT: letters drop in one at a time
    {int x=48,xs[8];const char *W="PASSPORT";char c[2]={0,0};for(int i=0;i<8;i++){xs[i]=x;c[0]=W[i];x+=Jw(c,1)+2;}
     for(int i=0;i<8;i++){int d=T-30-i*3;if(d<0)continue;int off=d<10?-(10-d)*(10-d)/8:0;c[0]=W[i];bold_text(c,xs[i],7+off,1,0,0);}}
    // PIXELS: big letters drop and bounce, with a bold shadow
    clip_on(4,19,120,41);   // they come out from under PASSPORT
    {int x=42,xs[6];const char *W="PIXELS";char c[2]={0,0};for(int i=0;i<6;i++){xs[i]=x;c[0]=W[i];x+=Jw(c,2)+2;}
     for(int i=0;i<6;i++){int d=T-52-i*5;if(d<0)continue;int off=(1000-ease_back(d,16))*-24/1000;c[0]=W[i];bold_text(c,xs[i],21+off,2,1,2);}}
    clip_on(4,4,120,56);
    // the scan line also runs over the words and turns them to pixels for a moment
    if(T>=90&&T<150){int y=4+(T-90)*54/60;for(int yy=4;yy<y&&yy<60;yy++)for(int xx=41;xx<124;xx++)if(lit_at(xx,yy)&&((xx+yy+t)&3)==0&&yy>y-14)dot(xx,yy,0);
        for(int xx=41;xx<124;xx++){if(((xx+t)&1)==0)dot(xx,y,1);}}
    // a shine runs over PIXELS: after the flash, then now and then (only inside the letters, so it never touches their edges)
    {int s=-1;if(T>=156&&T<T_END)s=(T-156)*4;else if(t>=T_END){int k=(t-T_END)%240;if(k<30)s=k*4;}
     if(s>=0)for(int yy=21;yy<42;yy++)for(int xx=42;xx<122;xx++){int d=xx+(yy-21)/2-(38+s);if(d!=0&&d!=1&&d!=4)continue;
        int in=1;for(int j=-1;j<=1;j++)for(int k=-1;k<=1;k++)if(!lit_at(xx+k,yy+j))in=0;
        if(in)dot(xx,yy,0);}}
    if(t>=T_END&&((t-T_END)/30)%2==0)S("PRESS A TO START",49,50,1);
    clip_off();
    if(T>=150&&T<155){for(int yy=4;yy<60;yy++)for(int xx=4;xx<124;xx++)dot(xx,yy,!lit_at(xx,yy));}   // the camera flash
}
// all original: PASSPORT's letters tick up, PIXELS' letters land with low knocks, the scan hums up, the shutter, then a bright ding-ding
static int title_sound(int t){
    if(t>=30&&t<54&&(t-30)%3==0)return 1400+((t-30)/3)*70;
    for(int i=0;i<6;i++){int d=t-52-i*5-12;if(d>=0&&d<3)return 330+i*40;}
    if(t>=90&&t<150){if((t-90)%6<3)return 600+(t-90)*8;return 0;}
    if(t>=150&&t<152)return 2600;
    if(t>=153&&t<155)return 900;
    if(t>=160&&t<166)return 1760;
    if(t>=168&&t<178)return 2349;
    return 0;}
static void title_lights(int t){
    if(t>=90&&t<150){float p=(t-90)*9/60.0f;for(int i=0;i<9;i++){float d=fabsf(p-i);if(d<1.5f)put(LR9[i],40,170,255,1-d/1.5f);}}       // the scan runs across the lights
    else if(t>=150&&t<164){float k=1-(t-150)/14.0f;for(int i=0;i<9;i++)put(i,255,255,255,k);}                                        // the flash
    else if(t>=164){float k=.06f+.10f*(.5f+.5f*sinf(t*.05f));for(int i=0;i<9;i++)put(i,60,200,255,k);
        int s=(t-164)%240;if(s<60){float p=s*11/60.0f-1;for(int i=0;i<9;i++){float d=fabsf(p-i);if(d<1.5f)put(LR9[i],40,170,255,.8f*(1-d/1.5f));}}}   // now and then a blue sweep
}

// ---------------------------------------------------------------- scanning
static void draw_scan(void){
    int ph=r_phase;
    if(ph==R_SEARCH||ph==R_IDLE){title("Scanning",NULL);
        // a POOM above a passport, with rings
        int cx=22,cy=36;card(cx-10,cy-13,20,26,0,1);box(cx-8,cy-11,1,22,1);   // a passport booklet with its spine
        card(cx-5,cy-5,11,9,0,1);box(cx-5,cy-1,11,1,1);for(int a=0;a<12;a++){float an=a*0.5236f;dot(cx+(int)lroundf(cosf(an)*2.4f),cy-1+(int)lroundf(sinf(an)*2.4f),1);}   // the chip mark on its cover
        for(int r=0;r<3;r++){int rr=((tick/4)+r*6)%18;if(rr<4)continue;for(int a=0;a<28;a++){float an=a*0.2244f;int x=cx+(int)lroundf(cosf(an)*(rr+10)),y=cy+(int)lroundf(sinf(an)*(rr+12)*0.8f);if(y>=15&&y<=52&&x>=4&&x<=42&&(x<cx-11||x>cx+11||y<cy-14||y>cy+14))dot(x,y,1);}}
        if(r_err==MRTD_NOT_PASSPORT&&tick%120<90){S("That card isn't",46,18,1);S("a passport.",46,26,1);}
        else if(r_lost&&tick%240<120){S("Lost it. Lay it",46,18,1);S("down again and",46,26,1);S("keep still.",46,34,1);}
        else{S("Lay the POOM flat",46,18,1);S("on your passport.",46,26,1);S("Slide it slowly",46,36,1);S("over each cover.",46,44,1);}
        Sm("B  stop",55,1);return;}
    if(ph==R_UNLOCK){title("Found it",NULL);Sm("Hold still. Unlocking the chip...",24,1);int k=(tick/8)%4;for(int i=0;i<3;i++)box(58+i*5,36,3,3,i<k);Sm("B  stop",55,1);return;}
    title("Reading",NULL);
    float q=r_total>0?(float)r_done/r_total:0;if(q>1)q=1;
    char l[40];snprintf(l,sizeof l,"%d of %d KB",(r_done+512)/1024,(r_total+512)/1024);Sr(l,123,5,1);
    card(10,22,108,10,0,1);box(12,24,(int)(104*q),6,1);
    Sm("Hold still",40,1);Sm("B  stop",55,1);
}
// each problem: a short title, up to three lines, and what A does
typedef struct{int e;const char *t,*l1,*l2,*l3,*a;}fail_t;
static const fail_t FAILS[]={
    {MRTD_WRONG,"Not unlocked","The chip didn't take those details.","Check the number and dates","against the photo page.","A  fix them"},
    {MRTD_NEEDS_PACE,"Unusual lock","This passport uses a lock","this app can't open yet.",NULL,"A  ok"},
    {MRTD_NOT_PASSPORT,"Not a passport","That card has no passport chip.",NULL,NULL,"A  ok"},
    {MRTD_NO_FILE,"No photo","The chip has no photo file.",NULL,NULL,"A  ok"},
    {MRTD_NOMEM,"Too big","The photo is too big for the POOM.",NULL,NULL,"A  ok"},
    {-99,"NFC is off","The POOM's NFC chip didn't start.","Switch the POOM off and on.",NULL,"A  ok"},
    {101,"Can't read it","The photo is stored in a way","this app can't read yet.",NULL,"A  ok"},
    {0,"Lost it","The chip stopped answering.","Lay it down and try again.",NULL,"A  ok"}};
static int fail_err;
static const fail_t *fail_now(void){int e=fail_err>100?101:fail_err;for(unsigned i=0;i<sizeof FAILS/sizeof *FAILS;i++)if(FAILS[i].e==e)return &FAILS[i];return &FAILS[sizeof FAILS/sizeof *FAILS-1];}
static void draw_fail(void){const fail_t *f=fail_now();title(f->t,NULL);
    const char *L[3]={f->l1,f->l2,f->l3};for(int i=0;i<3;i++)if(L[i])Sm(L[i],18+i*9,1);Sm(f->a,55,1);}

// ---------------------------------------------------------------- developing: bits pour into a frame and swirl into shape
static void draw_dev(void){   // slow and cheap: the frame fills with pixel blocks one at a time, then empties, while the photo is decoded
    int fx=6,fy=4;card(fx-2,fy-2,48,60,0,1);
    int step=tick/3,n=11*14,ph=step%(2*n),k=ph<n?ph:2*n-ph;   // how many blocks are showing
    for(int i=0;i<n;i++){if((int)(hsh(i*2654435761u)%n)>=k&&!(k>=n))continue;int bx=i%11,by=i/11;box(fx+bx*4,fy+by*4,3,3,1);}
    J("Developing",56,4,1,1);
    int dots=(tick/30)%4;for(int i=0;i<3;i++)box(58+i*5,22,2,2,i<dots);
}
// ---------------------------------------------------------------- passport number: a keyboard of capitals and digits
static const char KEYS[]="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\b\n";
static int ki,num_msg;
#define KCOLS 13
static void key_draw(char q,int x,int y,int w,int h,bool on){int c=on?0:1;if(on)sel1(x,y,w,h);int cx=x+(w>>1),cy=y+(h>>1);
    if(q=='\n'){line(cx-3,cy,cx-1,cy+2,c);line(cx-1,cy+2,cx+3,cy-2,c);}
    else if(q=='\b'){line(cx-3,cy,cx+3,cy,c);line(cx-3,cy,cx-1,cy-2,c);line(cx-3,cy,cx-1,cy+2,c);}
    else{char s[2]={q,0};S(s,cx-(Sw(s)>>1),cy-2,c);}}
static void draw_num(void){
    if(num_msg){card(2,2,124,18,1,1);Sm(num_msg==1?"Type at least 6 characters":"9 characters at most",8,0);}
    else{S("Passport number",4,2,1);Sr("1 of 3",123,2,1);
        card(2,9,124,11,0,1);int e=mono(docno,5,12,1,-1);if(tick&16)box(e+1,17,5,1,1);
        char cnt[12];snprintf(cnt,sizeof cnt,"%d of 9",(int)strlen(docno));Sr(cnt,121,12,1);}
    int n=strlen(KEYS),cw=124/KCOLS,x0=2+((124-cw*KCOLS)>>1);for(int i=0;i<n;i++)key_draw(KEYS[i],x0+(i%KCOLS)*cw,23+(i/KCOLS)*13,cw,13,i==ki);
}

// ---------------------------------------------------------------- dates: day, month and year, changed with up and down
static int fld;
static void draw_date(const char *t,const int d[3],const char *hint){
    title(t,scr==S_DOB?"2 of 3":"3 of 3");
    char s[3][8];snprintf(s[0],8,"%d",d[0]);snprintf(s[1],8,"%s",MON[d[1]-1]);snprintf(s[2],8,"%d",d[2]);
    int w[3],gap=10,tot=0;for(int i=0;i<3;i++){w[i]=Jw(s[i],1)+8;tot+=w[i];}tot+=2*gap;int x=(128-tot)/2;
    for(int i=0;i<3;i++){bool on=i==fld;if(on)sel1(x,21,w[i],15);else card(x,21,w[i],15,0,1);J(s[i],x+4,23,on?0:1,1);
        if(on){int cx=x+w[i]/2;for(int k=0;k<3;k++){box(cx-k,18-k+1,2*k+1,1,1);box(cx-k,38+k,2*k+1,1,1);}}   // little arrows above and below
        x+=w[i]+gap;}
    Sm(hint,47,1);Sm("A  next      B  back",55,1);
}
static void date_key(int *d,int k,int ylo,int yhi){
    int mv=k=='u'?1:k=='d'?-1:0;
    if(k=='l'&&fld>0){fld--;click();}else if(k=='r'&&fld<2){fld++;click();}
    else if(mv){click();if(fld==0){d[0]+=mv;int md=mdays(d[1],d[2]);if(d[0]<1)d[0]=md;if(d[0]>md)d[0]=1;}
        else if(fld==1){d[1]+=mv;if(d[1]<1)d[1]=12;if(d[1]>12)d[1]=1;}
        else{d[2]+=mv;if(d[2]<ylo)d[2]=yhi;if(d[2]>yhi)d[2]=ylo;}
        int md=mdays(d[1],d[2]);if(d[0]>md)d[0]=md;}
}

// ---------------------------------------------------------------- checking what you typed
static void date_str(const int d[3],char *o){snprintf(o,16,"%d %s %d",d[0],MON[d[1]-1],d[2]);}
static void draw_check(void){title("Check these",NULL);char a[16],b[16];date_str(dob,a);date_str(exp_,b);
    const char *L[3]={"Passport number","Birth date","Expiry date"},*V[3]={docno,a,b};
    for(int i=0;i<3;i++){int y=16+i*11;S(L[i],4,y+2,1);Sr(V[i],123,y+2,1);if(i<2)box(4,y+9,120,1,1);}
    Sm("A  scan      B  change",55,1);}

// ---------------------------------------------------------------- which way up: turn the POOM on its side for a bigger photo
// The motion chip's Y points to the top of the screen. Which way its Z faces (out of the screen or into it) is learned when the POOM
// lies flat on the passport, and the screen's right then follows (right = up x out). If the POOM is held some other way while you
// type, that's learned too.
static float G[3];static bool g_have;static int zsign=1,up_axis=1,up_sign=1,orient,ot_cand,ot_n,up_n,up_cand=-1;
static void feel(void){
    float a[3];if(!imu_read(a))return;
    if(!g_have){memcpy(G,a,sizeof G);g_have=true;}for(int i=0;i<3;i++)G[i]+=(a[i]-G[i])*0.35f;
    float m=sqrtf(G[0]*G[0]+G[1]*G[1]+G[2]*G[2]);if(m<700||m>1300)return;   // being swung about: wait
    bool flat=fabsf(G[2])>0.75f*m;
    if(fabsf(G[2])>0.85f*m)zsign=G[2]>0?1:-1;
    if(!flat&&(scr==S_NUM||scr==S_DOB||scr==S_EXP||scr==S_CHECK)){   // held to type: whichever way is up now is the top of the screen
        int ax=fabsf(G[0])>fabsf(G[1])?0:1;float big=fabsf(G[ax]),other=fabsf(G[1-ax]);
        if(big>600&&big>2*other){int c=ax*2+(G[ax]<0);if(c==up_cand){if(++up_n>45){up_axis=ax;up_sign=G[ax]<0?-1:1;up_n=0;}}else{up_cand=c;up_n=0;}}}
    float U[3]={0,0,0},O[3]={0,0,(float)zsign},R[3];U[up_axis]=(float)up_sign;
    R[0]=U[1]*O[2]-U[2]*O[1];R[1]=U[2]*O[0]-U[0]*O[2];R[2]=U[0]*O[1]-U[1]*O[0];
    float u=G[0]*U[0]+G[1]*U[1]+G[2]*U[2],r=G[0]*R[0]+G[1]*R[1]+G[2]*R[2];
    int want=orient;
    if(flat)want=orient;
    else if(fabsf(r)>600&&fabsf(r)>1.6f*fabsf(u))want=r<0?1:2;   // the edge that's lowest reads minus 1 g
    else if(fabsf(u)>600&&fabsf(u)>1.6f*fabsf(r))want=0;
    if(want!=orient){if(want==ot_cand){if(++ot_n>=5){orient=want;ot_n=0;redraw=true;}}else{ot_cand=want;ot_n=1;}}else ot_n=0;
}
static int PW=44,PH=56;
static int reveal=999;   // frames since the photo came up
#define REVEAL 70
static void render(void){PW=orient?60:44;PH=orient?80:56;if(photo&&photo->ok)img_render(photo,PW,PH,pic);}
static void wrap(const char *s,int x,int y,int w,int lines,int lh,bool big){   // words onto at most a few lines, cut with ... if it runs over
    char buf[48];int n=strlen(s),p=0,ln=0;
    while(p<n&&ln<lines){while(s[p]==' ')p++;int e=p,best=-1;while(e<=n){if(s[e]==' '||s[e]==0){char t[48];int l=e-p;if(l>46)l=46;memcpy(t,s+p,l);t[l]=0;if((big?Jw(t,1):Sw(t))<=w)best=e;else break;}if(!s[e])break;e++;}
        if(best<0){best=p;while(best<n&&s[best]!=' ')best++;}
        int l=best-p;if(l>46)l=46;memcpy(buf,s+p,l);buf[l]=0;
        if(ln==lines-1&&best<n){while(l>0&&(big?Jw(buf,1):Sw(buf))+(big?Jw("...",1):Sw("..."))>w)buf[--l]=0;strcat(buf,"...");}
        while(l>0&&(big?Jw(buf,1):Sw(buf))>w)buf[--l]=0;
        if(big)J(buf,x,y,1,1);else S(buf,x,y,1);y+=lh;ln++;p=best;}
}
// ---------------------------------------------------------------- the pages: photo, then right for the rest, round and back to the photo
enum{PG_PHOTO,PG_DOC,PG_YOU,PG_ISSUE,PG_MORE,PG_SIG,PG_CHECK};
static int pages[8];
static bool any(const char *s){return s&&s[0];}
static void make_pages(void){npages=0;pages[npages++]=PG_PHOTO;pages[npages++]=PG_DOC;pages[npages++]=PG_YOU;
    if(any(P.d.issue_date)||any(P.d.authority)||any(P.d.endorse))pages[npages++]=PG_ISSUE;
    if(any(P.d.other_names)||any(P.d.address)||any(P.d.phone)||any(P.d.profession)||any(P.d.title)||any(P.d.personal_no))pages[npages++]=PG_MORE;
    if(has_sig)pages[npages++]=PG_SIG;pages[npages++]=PG_CHECK;page=0;scroll=0;}
static void fmt_date(const int d[3],char *o){snprintf(o,16,"%d %s %d",d[0],MON[d[1]-1],d[2]);}
static void fmt_ymd(const char *s,char *o){   // 20020415 -> 15 APR 2002 (DG12 and DG11 dates); anything else as it is
    int n=strlen(s);if(n==8){int y=atoi((char[]){s[0],s[1],s[2],s[3],0}),m=atoi((char[]){s[4],s[5],0}),d=atoi((char[]){s[6],s[7],0});if(m>=1&&m<=12&&d>=1&&d<=31){snprintf(o,16,"%d %s %d",d,MON[m-1],y);return;}}
    snprintf(o,40,"%s",s);}
static const char *doc_kind(void){const char *d=P.d.doc;if(d[0]=='P'){switch(d[1]){case 'D':return "Diplomatic passport";case 'S':return "Service passport";case 'O':return "Official passport";case 'E':return "Emergency passport";default:return "Passport";}}
    if(d[0]=='I'||d[0]=='A'||d[0]=='C')return "ID card";return "Travel document";}
// one page's lines: a label and its value on one line, or the label and the value underneath when it's long
typedef struct{char a[24];char b[96];}kv_t;static kv_t KV[10];static int nkv;
#ifdef HOST
int sim_redact;   // for the README pictures: every detail crossed out
static void kv(const char *a,const char *b){if(!any(b)||nkv>=10)return;snprintf(KV[nkv].a,24,"%s",a);
    bool keep=!strcmp(a,"Data unchanged")||!strcmp(a,"Signature")||!strcmp(a,"Unlocked with")||!strcmp(a,"About this")||!strcmp(a,"Type");
    if(sim_redact&&!keep){int n=strlen(b);if(n>12)n=12;if(n<4)n=4;memset(KV[nkv].b,'X',n);KV[nkv].b[n]=0;}else snprintf(KV[nkv].b,96,"%s",b);nkv++;}
#else
static void kv(const char *a,const char *b){if(!any(b)||nkv>=10)return;snprintf(KV[nkv].a,24,"%s",a);snprintf(KV[nkv].b,96,"%s",b);nkv++;}
#endif
typedef struct{const char *l;char t[40];bool right;}ln_t;static ln_t LN[24];static int nln;
static void lay_out(void){nln=0;for(int i=0;i<nkv&&nln<23;i++){const char *a=KV[i].a,*b=KV[i].b;
    if(Sw(a)+Sw(b)+8<=119){LN[nln].l=a;snprintf(LN[nln].t,40,"%s",b);LN[nln].right=true;nln++;continue;}
    LN[nln].l=a;LN[nln].t[0]=0;LN[nln].right=true;nln++;
    int n=strlen(b),p=0;while(p<n&&nln<23){while(b[p]==' ')p++;int e=p,best=-1;while(e<=n){if(b[e]==' '||!b[e]){char t[40];int l=e-p;if(l>38)l=38;memcpy(t,b+p,l);t[l]=0;if(Sw(t)<=112)best=e;else break;}if(!b[e])break;e++;}
        if(best<0){best=p+1;while(best<n){char t[40];int l=best-p;if(l>38)break;memcpy(t,b+p,l);t[l]=0;if(Sw(t)>112)break;best++;}best--;if(best<=p)best=p+1;}
        int l=best-p;if(l>38)l=38;LN[nln].l=NULL;memcpy(LN[nln].t,b+p,l);LN[nln].t[l]=0;LN[nln].right=false;nln++;p=best;}}}
static const char *page_title(int k){switch(k){case PG_DOC:return "Passport";case PG_YOU:return "You";case PG_ISSUE:return "Issued";case PG_MORE:return "More about you";case PG_SIG:return "Signature";case PG_CHECK:return "Chip check";}return "";}
static void fill_page(int k){nkv=0;char t[40];
    switch(k){
    case PG_DOC:kv("Type",doc_kind());kv("Number",P.d.number);kv("Issued by",country_name(P.d.issuer));{fmt_date(exp_,t);kv("Expires",t);}break;
    case PG_YOU:{fmt_date(dob,t);kv("Born",t);}kv("Sex",P.d.sex=='F'?"Female":P.d.sex=='M'?"Male":"X");kv("Nationality",country_name(P.d.nat));kv("Place of birth",P.d.place_birth);
        kv("Personal number",any(P.d.personal_no)?P.d.personal_no:P.d.optional);break;
    case PG_ISSUE:{if(any(P.d.issue_date)){fmt_ymd(P.d.issue_date,t);kv("Issued on",t);}}kv("Office",P.d.authority);kv("Notes",P.d.endorse);break;
    case PG_MORE:kv("Full name",P.d.full_name);kv("Other names",P.d.other_names);kv("Title",P.d.title);kv("Job",P.d.profession);kv("Address",P.d.address);kv("Phone",P.d.phone);break;
    case PG_CHECK:
        if(!P.has_sod){kv("Signed data","Not on this chip");}
        else{int h=P.check.hashes,g=P.check.signature;
            kv("Data unchanged",h==SOD_OK?"Yes":h==SOD_BAD?"NO, CHANGED":"Can't tell");
            kv("Signature",g==SOD_OK?"Matches":g==SOD_BAD?"DOESN'T MATCH":"Can't check");
            if(P.check.signer[0]&&g==SOD_OK)kv("Signed by",country_cc(P.check.signer));}
        kv("Unlocked with",P.lock==LOCK_PACE?"PACE (newer lock)":"BAC");
        if(P.has_sod&&P.check.signature==SOD_OK)kv("About this","The chip's own certificate signed it. The POOM can't check that certificate against the country's master key.");
        break;}
    lay_out();}
static void page_foot(void){   // little arrows at the sides and dots for where you are
    int w=npages*5-2,x=(128-w)/2;for(int i=0;i<npages;i++){if(i==page)box(x+i*5,56,3,3,1);else{dot(x+i*5+1,57,1);}}
    for(int k=0;k<3;k++){box(5+k,57-k,1,2*k+1,1);box(122-k,57-k,1,2*k+1,1);}   // < and >
    S("B",14,55,1);S("done",20,55,1);}
static void draw_info(void){int k=pages[page];char st[12];snprintf(st,sizeof st,"%d of %d",page+1,npages);title(page_title(k),st);
    if(k==PG_SIG){card(4,16,120,34,0,1);for(int y=0;y<SGH;y++)for(int x=0;x<SGW;x++)if(sigpic[y*SGW+x])dot(6+x,18+y,1);
#ifdef HOST
        if(sim_redact){box(6,18,116,30,0);line(6,18,121,47,1);line(121,18,6,47,1);}
#endif
        page_foot();return;}
    fill_page(k);int vis=4;if(scroll>nln-vis)scroll=nln-vis;if(scroll<0)scroll=0;
    for(int i=0;i<vis&&scroll+i<nln;i++){const ln_t *l=&LN[scroll+i];int y=16+i*9;
        if(l->l){S(l->l,4,y,1);if(l->t[0])Sr(l->t,nln>vis?121:123,y,1);}else S(l->t,10,y,1);}
    if(nln>vis){int h=34*vis/nln,y=15+(34-h)*scroll/(nln-vis);box(125,y,1,h,1);}   // a thin bar when it scrolls (up and down)
    page_foot();}
static void draw_pic(int x0,int y0){
    if(reveal<REVEAL){float q=reveal/(float)(REVEAL-10);settle(pic,PW,PH,x0,y0,q>1?1:q,tick);int bl=(int)(PH*(reveal/(float)REVEAL));box(x0,y0+bl,PW,1,1);}
    else for(int y=0;y<PH;y++)for(int x=0;x<PW;x++)if(pic[y*PW+x])dot(x0+x,y0+y,1);}
static void draw_photo(void){
    if(page){draw_info();return;}
    card(2,2,PW+4,PH+4,0,1);draw_pic(4,4);
#ifdef HOST
    if(sim_redact){box(4,4,PW,PH,0);line(4,4,3+PW,3+PH,1);line(3+PW,4,4,3+PH,1);J("XXXXXXX",54,4,1,1);S("XXXX XXXXX",54,16,1);S("XXXXXX",54,27,1);
        {int ax=54,ay=49;for(int k=0;k<3;k++)box(ax+k,ay+k-2,1,5-2*k,1);S("more",ax+6,47,1);}Sr("B  done",123,55,1);return;}
#endif
    int x=54,w=124-54;
    if(P.d.surname[0])wrap(P.d.surname,x,4,w,2,11,true);else J("-",x,4,1,1);
    int ys=P.d.surname[0]&&(Jw(P.d.surname,1)>w)?27:16;
    if(P.d.given[0])wrap(P.d.given,x,ys,w,2,8,false);
    const char *cn=country_name(P.d.issuer);if(cn[0])wrap(cn,x,ys+(Sw(P.d.given)>w?19:11),w,1,8,false);
    // more pages: an arrow and a word
    {int ax=x,ay=49;for(int k=0;k<3;k++)box(ax+k,ay+k-2,1,5-2*k,1);S("more",ax+6,47,1);}
    Sr("B  done",123,55,1);}
static void draw_tall(void){   // on its side: just the photo, as big as the screen allows
    gfx_rotate(orient);draw_pic(2,24);gfx_rotate(0);}
static void draw_leave(void){title("Done with it?",NULL);Sm("The photo, name and details",22,1);Sm("are wiped from the POOM.",31,1);Sm("A  wipe      B  keep looking",55,1);}
static void draw_about(void){Jm("Just for fun",2,1,1);
    Sm("A novelty app. It only shows",15,1);Sm("what's printed in the passport",23,1);Sm("in your hand. The POOM has to",31,1);Sm("touch it and you type its details,",39,1);Sm("so it can't read one from afar.",47,1);Sm("A  next      B  back",55,1);}
static void draw_priv(void){Jm("Your privacy",2,1,1);Sm("Your passport details and photo",15,1);Sm("are only viewable while the app",23,1);Sm("is open. Nothing is ever saved",31,1);Sm("or sent anywhere. No Wi-Fi needed.",39,1);Sm("Reading never changes the chip.",47,1);Sm("A  got it      B  back",55,1);}

// ---------------------------------------------------------------- input
static void press(int k){
    redraw=true;idle=0;if(rest){rest=0;oled_contrast(0xFF);return;}   // the first press only wakes a dimmed screen
    switch(scr){
    case S_TITLE:if(tick<T_END){tick=T_END;break;}if(k=='a'){click();go(S_ABOUT);}else if(k=='b'){click();exit_to_poom();}break;
    case S_ABOUT:if(k=='a'){click();go(S_PRIV);}else if(k=='b'){click();go(S_TITLE);tick=T_END;}break;
    case S_PRIV:if(k=='a'){click();ki=0;go(S_NUM);}else if(k=='b'){click();go(S_ABOUT);}break;
    case S_NUM:{int n=strlen(KEYS),c=KCOLS;num_msg=0;
        if(k=='a'){char q=KEYS[ki];click();int l=strlen(docno);
            if(q=='\b'){if(l)docno[l-1]=0;}
            else if(q=='\n'){if(l<6)num_msg=1;else{fld=0;go(S_DOB);}}
            else if(l<9){docno[l]=q;docno[l+1]=0;}else num_msg=2;}
        else if(k=='b'){int l=strlen(docno);if(l)docno[l-1]=0;else go(S_PRIV);}
        else if(k=='l')ki=ki%c?ki-1:(ki+c-1<n-1?ki+c-1:n-1);
        else if(k=='r')ki=(ki%c==c-1||ki==n-1)?ki-ki%c:ki+1;
        else{int mv=k=='u'?-1:1,R=(n+c-1)/c,y=ki/c,x=ki%c;do y=(y+mv+R)%R;while(y*c+x>=n);ki=y*c+x;}
        if(num_msg)tick=0;break;}
    case S_DOB:if(k=='a'){click();fld=0;go(S_EXP);}else if(k=='b'){click();go(S_NUM);}else date_key(dob,k,1900,2026);break;
    case S_EXP:if(k=='a'){click();go(S_CHECK);}else if(k=='b'){click();fld=0;go(S_DOB);}else date_key(exp_,k,2000,2045);break;
    case S_CHECK:if(k=='a'){click();if(!nfc_ready){fail_err=-99;play(SND_NO,3);go(S_FAIL);break;}r_cancel=false;if(r_phase==R_IDLE){r_err=0;r_lost=0;r_go=true;}last_phase=-1;go(S_SCAN);}else if(k=='b'){click();ki=0;go(S_NUM);}break;
    case S_SCAN:if(k=='b'){click();r_cancel=true;M.stop=true;go(S_CHECK);}break;
    case S_FAIL:if(k=='a'||k=='b'){click();if(fail_err==MRTD_WRONG){ki=0;go(S_NUM);}else go(S_CHECK);}break;
    case S_PHOTO:
        if(reveal<REVEAL){reveal=REVEAL;break;}
        if(k=='b'){click();go(S_LEAVE);break;}
        if(orient)break;   // on its side it's only the photo
        if(k=='r'||k=='a'){page=(page+1)%npages;scroll=0;click();if(pages[page]==PG_CHECK&&P.check.hashes==SOD_OK&&P.check.signature==SOD_OK)play(SND_STAMP,4);}
        else if(k=='l'){page=(page+npages-1)%npages;scroll=0;click();}
        else if(k=='d'){scroll++;}else if(k=='u'){if(scroll)scroll--;}
        break;
    case S_LEAVE:if(k=='a'){wipe_all();play(SND_WIPE,5);go(S_TITLE);tick=T_END;}else if(k=='b'){click();go(S_PHOTO);reveal=REVEAL;tick=999;}break;
    }
}

// ---------------------------------------------------------------- screen task (the I2C screen is slow, so it gets its own task)
static uint8_t s_front[1024];static SemaphoreHandle_t s_fmx;static TaskHandle_t s_disp;
static void disp_task(void *a){static uint8_t buf[1024];for(;;){ulTaskNotifyTake(pdTRUE,portMAX_DELAY);xSemaphoreTake(s_fmx,portMAX_DELAY);memcpy(buf,s_front,1024);xSemaphoreGive(s_fmx);oled_flush(buf);}}
static void present(void){xSemaphoreTake(s_fmx,portMAX_DELAY);memcpy(s_front,fb,1024);xSemaphoreGive(s_fmx);xTaskNotifyGive(s_disp);}

static void draw(void){cls();
    switch(scr){case S_TITLE:title_screen(tick);break;case S_ABOUT:draw_about();break;case S_PRIV:draw_priv();break;case S_NUM:draw_num();break;
    case S_DOB:draw_date("Birth date",dob,"Day, month and year");break;case S_EXP:draw_date("Expiry date",exp_,"When the passport runs out");break;
    case S_CHECK:draw_check();break;case S_SCAN:draw_scan();break;case S_FAIL:draw_fail();break;case S_DEV:draw_dev();break;
    case S_PHOTO:if(orient)draw_tall();else draw_photo();break;case S_LEAVE:draw_leave();break;}}

static uint8_t prev;static int hT,chord;
void app_setup(void){
    hw_init();
    s_fmx=xSemaphoreCreateMutex();xTaskCreate(disp_task,"disp",3072,NULL,3,&s_disp);
    cryp_init();
    nfc_ready=nfc_init();
    imu_init();   // no motion chip: the photo just stays the usual way round
    xTaskCreate(reader,"reader",20480,NULL,2,&r_task);
}
void app_frame(void){
    {
        tick++;
        // buttons
        uint8_t b=buttons(),edge=b&~prev;prev=b;static const char KC[6]={'u','d','l','r','a','b'};
        for(int i=0;i<6;i++)if(edge&(1<<i)){hT=0;press(KC[i]);}
        int held=-1;for(int i=0;i<4;i++)if(b&(1<<i))held=i;
        if(held>=0&&++hT>18&&hT%5==0&&(scr==S_NUM||scr==S_DOB||scr==S_EXP))press(KC[held]);   // hold an arrow to move fast
        if((b&(K_L|K_A|K_B))==(K_L|K_A|K_B)){++chord;if(chord==20)wipe_all();if(chord==180)exit_to_poom();}else chord=0;   // the POOM's Left + A + B exit: wiped first
        // the reader's news
        if(scr==S_SCAN){int ph=r_phase;
            if(ph!=last_phase){if(ph==R_UNLOCK&&last_phase==R_SEARCH)play(SND_FOUND,3);last_phase=ph;}
            if(ph==R_SEARCH&&tick%90==1)tick_snd(1180);   // a soft ping while it looks
            if(ph==R_READ||ph==R_UNLOCK){if(r_total>0){r_phase=ph=R_READ;int q=r_done*10/r_total;if(q!=last_q){last_q=q;tick_snd(900+q*60);}}}else last_q=-1;
            if(ph==R_DEVELOP){go(S_DEV);}
            if(ph==R_DONE){go(S_DEV);}
            if(ph==R_FAIL){fail_err=r_err;play(SND_NO,3);r_phase=R_IDLE;go(S_FAIL);}
            redraw=true;}
        if(scr==S_DEV){if(r_phase==R_DONE&&tick>=90){r_phase=R_IDLE;make_pages();render();reveal=0;play(SND_SHUT,5);go(S_PHOTO);}   // at least a moment of developing, even when it's quick
            else if(r_phase==R_FAIL){fail_err=r_err;play(SND_NO,3);r_phase=R_IDLE;go(S_FAIL);}
            if(tick%30==0&&sq_t<0)tick_snd(420+((tick/30)%4)*60);}
        if(tick%4==0)feel();
        {static int was_o;if(orient!=was_o){was_o=orient;if(scr==S_PHOTO||scr==S_LEAVE){render();}}}
        if(scr==S_PHOTO){if(reveal<REVEAL){reveal++;if(reveal%6==0)tick_snd(1400+reveal*12);redraw=true;}}
        if(scr==S_TITLE){int f=title_sound(tick);static int was;if(f!=was){if(f)tone(f,40);else if(sq_t<0)tone(0,0);was=f;}else if(f)tone_hold(40);redraw=true;}
        if(scr==S_NUM&&num_msg&&tick>90){num_msg=0;redraw=true;}
        if(scr==S_NUM&&(tick&15)==0)redraw=true;
        sound_tick();buzzer_tick();
        // privacy: left alone for 5 minutes with passport details on screen, it wipes itself and goes back to the start
        if(scr!=S_TITLE&&scr!=S_SCAN&&scr!=S_DEV){++idle;if(!rest&&idle>FPS*60){rest=1;oled_contrast(0x01);}if(idle>FPS*300){rest=0;oled_contrast(0xFF);wipe_all();play(SND_WIPE,5);go(S_TITLE);tick=T_END;idle=0;}}
        if(tick%2==0){lights();leds_show(LED);}
        if(redraw||tick%4==0){redraw=false;draw();present();}
    }
}
int app_screen(void){return scr;}
int app_page(void){return page;}
#ifndef HOST
void app_main(void){app_setup();TickType_t wake=xTaskGetTickCount();for(;;){app_frame();vTaskDelayUntil(&wake,pdMS_TO_TICKS(16));}}
#endif
