// Passport Pixels: photo decoding (JPEG with stb_image, JPEG 2000 with OpenJPEG) and dithering
#include "img.h"
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include "des.h"
#ifdef ESP_PLATFORM
#include "esp_heap_caps.h"
static void *bigalloc(size_t n){void *p=heap_caps_malloc(n,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);return p?p:malloc(n);}
static void *bigrealloc(void *p,size_t n){void *q=heap_caps_realloc(p,n,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);return q?q:realloc(p,n);}
static void wipefree(void *p){if(!p)return;des_wipe(p,heap_caps_get_allocated_size(p));free(p);}   // nothing of the photo is left behind in memory
#else
#define bigalloc malloc
#define bigrealloc realloc
#define wipefree free
#endif
#define STBI_ONLY_JPEG
#define STBI_NO_STDIO
#define STBI_NO_LINEAR
#define STBI_NO_HDR
#define STBI_MALLOC(sz) bigalloc(sz)
#define STBI_REALLOC(p,sz) bigrealloc(p,sz)
#define STBI_FREE(p) wipefree(p)
#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#include "openjpeg.h"


// box-filter the grey picture (w x h) down into the master, cropping to 3:4 around the middle
static void to_master(const uint8_t *g,int w,int h,void *u){master_t *m=u;
    double cw=w,ch=h;if(cw*4>ch*3)cw=ch*3/4;else ch=cw*4/3;double x0=(w-cw)/2,y0=(h-ch)/2;
    for(int y=0;y<MH;y++)for(int x=0;x<MW;x++){
        double sx0=x0+x*cw/MW,sx1=x0+(x+1)*cw/MW,sy0=y0+y*ch/MH,sy1=y0+(y+1)*ch/MH;double acc=0,wt=0;
        for(int yy=(int)sy0;yy<(int)ceil(sy1)&&yy<h;yy++){double fy=fmin(yy+1,sy1)-fmax(yy,sy0);if(fy<=0)continue;
            for(int xx=(int)sx0;xx<(int)ceil(sx1)&&xx<w;xx++){double fx=fmin(xx+1,sx1)-fmax(xx,sx0);if(fx<=0)continue;acc+=g[yy*w+xx]*fx*fy;wt+=fx*fy;}}
        m->g[y*MW+x]=(uint8_t)(wt>0?acc/wt+0.5:0);}
    m->ok=true;
}
// ---- JPEG 2000: OpenJPEG reading from memory
typedef struct{const uint8_t *d;OPJ_SIZE_T n,p;}mem_t;
static OPJ_SIZE_T m_read(void *b,OPJ_SIZE_T n,void *u){mem_t *m=u;if(m->p>=m->n)return (OPJ_SIZE_T)-1;if(n>m->n-m->p)n=m->n-m->p;memcpy(b,m->d+m->p,n);m->p+=n;return n;}
static OPJ_OFF_T m_skip(OPJ_OFF_T n,void *u){mem_t *m=u;if(n<0)return -1;if((OPJ_SIZE_T)n>m->n-m->p)n=m->n-m->p;m->p+=n;return n;}
static OPJ_BOOL m_seek(OPJ_OFF_T n,void *u){mem_t *m=u;if(n<0||(OPJ_SIZE_T)n>m->n)return OPJ_FALSE;m->p=n;return OPJ_TRUE;}
typedef void (*sink_fn)(const uint8_t *g,int w,int h,void *u);
static int j2k(const uint8_t *d,int n,sink_fn sink,void *mm){
    bool jp2=n>12&&d[4]==0x6A&&d[5]==0x50;opj_codec_t *c=opj_create_decompress(jp2?OPJ_CODEC_JP2:OPJ_CODEC_J2K);if(!c)return 10;
    opj_dparameters_t p;opj_set_default_decoder_parameters(&p);if(!opj_setup_decoder(c,&p)){opj_destroy_codec(c);return 11;}
    mem_t m={d,(OPJ_SIZE_T)n,0};opj_stream_t *s=opj_stream_create(4096,OPJ_TRUE);if(!s){opj_destroy_codec(c);return 12;}
    opj_stream_set_user_data(s,&m,NULL);opj_stream_set_user_data_length(s,n);opj_stream_set_read_function(s,m_read);opj_stream_set_skip_function(s,m_skip);opj_stream_set_seek_function(s,m_seek);
    opj_image_t *im=NULL;int err=0;
    if(!opj_read_header(s,c,&im)){err=13;goto done;}
    {int H=im->y1-im->y0,r=0;while(r<5&&(H>>(r+1))>=MH*2)r++;   // decode only as much detail as the small portrait needs
     opj_set_decoded_resolution_factor(c,r);}
    if(!opj_decode(c,s,im)||!opj_end_decompress(c,s)){err=14;goto done;}
    {opj_image_comp_t *c0=&im->comps[0];int w=c0->w,h=c0->h;if(w<8||h<8||!c0->data){err=15;goto done;}
     uint8_t *g=bigalloc((size_t)w*h);if(!g){err=16;goto done;}
     bool ycc=im->numcomps>=3&&(im->color_space==OPJ_CLRSPC_SYCC||im->comps[1].dx>c0->dx);   // luma is already the first part
     int sh=c0->prec>8?c0->prec-8:0,up=c0->prec<8?8-c0->prec:0;
     for(int y=0;y<h;y++)for(int x=0;x<w;x++){int v;
        if(im->numcomps>=3&&!ycc&&(int)im->comps[1].w==w&&(int)im->comps[2].w==w){int r=im->comps[0].data[y*w+x],gg=im->comps[1].data[y*w+x],b=im->comps[2].data[y*w+x];v=(r*77+gg*150+b*29)>>8;}
        else v=c0->data[y*w+x];
        if(c0->sgnd)v+=1<<(c0->prec-1);v=(v>>sh)<<up;g[y*w+x]=v<0?0:v>255?255:v;}
     sink(g,w,h,mm);des_wipe(g,(size_t)w*h);free(g);
     for(unsigned k=0;k<im->numcomps;k++)if(im->comps[k].data)des_wipe(im->comps[k].data,(size_t)im->comps[k].w*im->comps[k].h*sizeof(OPJ_INT32));}
done:if(im)opj_image_destroy(im);opj_stream_destroy(s);opj_destroy_codec(c);return err;
}
int img_decode(const uint8_t *d,int n,int kind,master_t *m){
    m->ok=false;
    if(kind==1){int w,h,ch;uint8_t *g=stbi_load_from_memory(d,n,&w,&h,&ch,1);if(!g)return 2;to_master(g,w,h,m);des_wipe(g,(size_t)w*h);stbi_image_free(g);return 0;}
    if(kind==2)return j2k(d,n,to_master,m);
    return 1;
}
void img_wipe(master_t *m){des_wipe(m,sizeof *m);}

// ---- rendering: crop, scale, even out the light, sharpen a little, then dither
void img_render(const master_t *m,int w,int h,uint8_t *out){
    const int look=1,bright=0;
    double sx0=0,sy0=0,sw=MW,sh=MH;
    {double a=(double)w/h;if(a<(double)MW/MH){sw=MH*a;sx0=(MW-sw)/2;}else{sh=MW/a;sy0=(MH-sh)/2;}}
    float *f=malloc(sizeof(float)*w*h);if(!f){memset(out,0,w*h);return;}
    for(int y=0;y<h;y++)for(int x=0;x<w;x++){double a0=sx0+x*sw/w,a1=sx0+(x+1)*sw/w,b0=sy0+y*sh/h,b1=sy0+(y+1)*sh/h,acc=0,wt=0;
        for(int yy=(int)b0;yy<(int)ceil(b1)&&yy<MH;yy++){double fy=fmin(yy+1,b1)-fmax(yy,b0);if(fy<=0)continue;
            for(int xx=(int)a0;xx<(int)ceil(a1)&&xx<MW;xx++){double fx=fmin(xx+1,a1)-fmax(xx,a0);if(fx<=0)continue;acc+=m->g[yy*MW+xx]*fx*fy;wt+=fx*fy;}}
        f[y*w+x]=wt>0?acc/wt:0;}
    // levels: stretch so the darkest 2% are black and the brightest 2% white (passport photos are often flat and pale)
    int hist[256]={0};for(int i=0;i<w*h;i++)hist[(int)f[i]]++;int lo=0,hi=255,c=0,cut=w*h/50;
    while(lo<255&&(c+=hist[lo])<=cut)lo++;c=0;while(hi>0&&(c+=hist[hi])<=cut)hi--;if(hi-lo<16){lo=0;hi=255;}
    float gam=bright<0?1.0f+0.18f*-bright:1.0f/(1.0f+0.18f*bright);
    for(int i=0;i<w*h;i++){float v=(f[i]-lo)/(float)(hi-lo);v=v<0?0:v>1?1:v;f[i]=powf(v,gam);}
    // a light unsharp mask so eyes and mouth survive the tiny size
    float *g2=malloc(sizeof(float)*w*h);
    if(g2){memcpy(g2,f,sizeof(float)*w*h);for(int y=1;y<h-1;y++)for(int x=1;x<w-1;x++){float bl=(g2[(y-1)*w+x]+g2[(y+1)*w+x]+g2[y*w+x-1]+g2[y*w+x+1])*0.25f;float v=g2[y*w+x]+0.6f*(g2[y*w+x]-bl);f[y*w+x]=v<0?0:v>1?1:v;}free(g2);}
    memset(out,0,w*h);
    {bool atk=look==1;
        for(int y=0;y<h;y++){bool rev=y&1;for(int k=0;k<w;k++){int x=rev?w-1-k:k;float o=f[y*w+x];int b=o>0.5f;out[y*w+x]=b;float e=o-b;int d=rev?-1:1;
            #define ADD(dx,dy,q) do{int X=x+(dx),Y=y+(dy);if(X>=0&&X<w&&Y<h)f[Y*w+X]+=e*(q);}while(0)
            if(atk){ADD(d,0,.125f);ADD(2*d,0,.125f);ADD(-d,1,.125f);ADD(0,1,.125f);ADD(d,1,.125f);ADD(0,2,.125f);}   // Atkinson: keeps contrast, like a pen drawing
            else{ADD(d,0,7/16.f);ADD(-d,1,3/16.f);ADD(0,1,5/16.f);ADD(d,1,1/16.f);}                                   // Floyd-Steinberg, back and forth
            #undef ADD
        }}}
    des_wipe(f,sizeof(float)*w*h);free(f);
}

// ---- the signature picture: fitted into w x h, ink drawn as lit pixels
typedef struct{uint8_t *out;int w,h;}sig_t;
static void to_sig(const uint8_t *g,int W,int H,void *u){sig_t *s=u;int w=s->w,h=s->h;memset(s->out,0,w*h);
    // trim the paper around the ink first
    int hist[256]={0};for(int i=0;i<W*H;i++)hist[g[i]]++;int c=0,paper=255;while(paper>0&&(c+=hist[paper])<W*H/3)paper--;int thr=paper*2/3;
    int x0=W,x1=-1,y0=H,y1=-1;for(int y=0;y<H;y++)for(int x=0;x<W;x++)if(g[y*W+x]<thr){if(x<x0)x0=x;if(x>x1)x1=x;if(y<y0)y0=y;if(y>y1)y1=y;}
    if(x1<0)return;int cw=x1-x0+1,ch=y1-y0+1;double k=fmin((double)w/cw,(double)h/ch);int ow=(int)(cw*k),oh=(int)(ch*k),ox=(w-ow)/2,oy=(h-oh)/2;
    for(int y=0;y<oh;y++)for(int x=0;x<ow;x++){int a0=x0+(int)(x/k),a1=x0+(int)((x+1)/k),b0=y0+(int)(y/k),b1=y0+(int)((y+1)/k);if(a1<=a0)a1=a0+1;if(b1<=b0)b1=b0+1;
        int mn=255;for(int yy=b0;yy<b1&&yy<H;yy++)for(int xx=a0;xx<a1&&xx<W;xx++)if(g[yy*W+xx]<mn)mn=g[yy*W+xx];
        s->out[(oy+y)*w+ox+x]=mn<thr;}}
int img_decode_sig(const uint8_t *d,int n,int kind,uint8_t *out,int w,int h){sig_t s={out,w,h};
    if(kind==1){int W,H,ch;uint8_t *g=stbi_load_from_memory(d,n,&W,&H,&ch,1);if(!g)return 2;to_sig(g,W,H,&s);des_wipe(g,(size_t)W*H);stbi_image_free(g);return 0;}
    if(kind==2)return j2k(d,n,to_sig,&s);return 1;}
