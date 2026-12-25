// Passport Pixels: reading one passport. Tries PACE when the chip offers it (the newer lock), and BAC if PACE doesn't
// finish or isn't offered, then reads the files and checks them against the chip's signed hashes.
#include "pass.h"
#include <string.h>
#include <stdlib.h>
static void wipe(void *p,int n){volatile uint8_t *v=p;while(n--)*v++=0;}
static void drop(uint8_t **b,int *n){if(*b){wipe(*b,*n);free(*b);*b=NULL;}*n=0;}
void pass_free(pass_t *p){drop(&p->dg2,&p->n2);drop(&p->dg7,&p->n7);wipe(p,sizeof *p);}

static int unlock(mrtd_t *m,const char key24[25],pass_reset_fn reset,void *rctx,pass_t *p,const uint8_t rnd24[24]){
    uint8_t ca[256];int can=mrtd_read_cardaccess(m,ca,sizeof ca);
    if(can==MRTD_LOST)return can;
    bool pace=can>0&&mrtd_pace_supported(ca,can);
    int e=MRTD_NEEDS_PACE;
    if(pace){
        e=mrtd_pace(m,key24,ca,can);
        if(!e){e=mrtd_select_app_sm(m);if(!e){p->lock=LOCK_PACE;p->pace_param=m->pace_param;return 0;}}
        if(e==MRTD_STOPPED||e==MRTD_LOST)return e;
        mrtd_wipe(m);                                    // PACE didn't finish: fresh start for BAC
        if(reset){int r=reset(rctx);if(r<0)return MRTD_LOST;}
    }
    int pe=e;
    e=mrtd_select_app(m);if(e)return e;
    e=mrtd_bac(m,key24,rnd24,rnd24+8);
    if(!e){p->lock=LOCK_BAC;return 0;}
    if(e==MRTD_NEEDS_PACE&&pace)return pe==MRTD_WRONG?MRTD_WRONG:pe;   // a PACE-only chip: PACE's answer is the answer
    return e;}

int pass_read(mrtd_t *m,const char key24[25],pass_reset_fn reset,void *rctx,pass_t *p,const uint8_t rnd24[24]){
    memset(p,0,sizeof *p);
    int e=unlock(m,key24,reset,rctx,p,rnd24);if(e)return e;
    // which files: EF.COM says; the face and the name are always there
    uint8_t *com=NULL;int ncom=0;
    if(mrtd_read_file(m,0x011E,&com,&ncom,512)==0){lds_com(com,ncom,&p->d);drop(&com,&ncom);}
    else{p->d.has_dg[1]=p->d.has_dg[2]=true;p->d.has_dg[11]=p->d.has_dg[12]=true;}
    if(m->stop)return MRTD_STOPPED;
    static const int want[6]={1,2,7,11,12,0};int sizes[6]={0},total=0;
    for(int i=0;i<5;i++){if(!p->d.has_dg[want[i]])continue;int l=0;int r=mrtd_file_size(m,0x0100|want[i],&l);
        if(r==MRTD_LOST||r==MRTD_STOPPED||r==MRTD_SM_BAD)return r;if(r==0)sizes[i]=l;else if(i<2)return r;total+=sizes[i];}
    int ls=0;{int r=mrtd_file_size(m,0x011D,&ls);if(r==MRTD_LOST||r==MRTD_STOPPED||r==MRTD_SM_BAD)return r;if(r)ls=0;}total+=ls;
    m->total=total;m->done=0;
    uint8_t *f[5]={0};int fn[5]={0};
    for(int i=0;i<5;i++){if(!sizes[i])continue;int r=mrtd_read_file(m,0x0100|want[i],&f[i],&fn[i],i==1?250000:i==2?60000:4096);
        if(r){for(int k=0;k<5;k++)drop(&f[k],&fn[k]);if(r==MRTD_NO_FILE&&i>=2)continue;return r;}}
    uint8_t *sod=NULL;int nsod=0;if(ls&&mrtd_read_file(m,0x011D,&sod,&nsod,32768)==0)p->has_sod=true;
    if(!f[0]||!lds_dg1(f[0],fn[0],&p->d)){for(int k=0;k<5;k++)drop(&f[k],&fn[k]);drop(&sod,&nsod);return MRTD_NO_FILE;}
    if(f[3])lds_dg11(f[3],fn[3],&p->d);
    if(f[4])lds_dg12(f[4],fn[4],&p->d);
    if(p->has_sod){int dg[5];const uint8_t *data[5];int len[5],k=0;for(int i=0;i<5;i++)if(f[i]){dg[k]=want[i];data[k]=f[i];len[k]=fn[i];k++;}
        sod_check(sod,nsod,dg,data,len,k,&p->check);}
    drop(&sod,&nsod);drop(&f[0],&fn[0]);drop(&f[3],&fn[3]);drop(&f[4],&fn[4]);
    p->dg2=f[1];p->n2=fn[1];p->face_kind=lds_find_image(p->dg2,p->n2,&p->face_off,&p->face_len);
    if(f[2]){p->dg7=f[2];p->n7=fn[2];p->sig_kind=lds_find_image(p->dg7,p->n7,&p->sig_off,&p->sig_len);if(!p->sig_kind)drop(&p->dg7,&p->n7);}
    return p->face_kind?0:MRTD_NO_FILE;}
