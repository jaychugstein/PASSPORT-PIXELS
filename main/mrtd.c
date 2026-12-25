// Passport Pixels: e-passport reading. Follows ICAO Doc 9303 part 10 (files) and part 11 (BAC and Secure Messaging).
#include "mrtd.h"
#include "sha1.h"
#include "cryp.h"
#include <string.h>
#include <stdlib.h>

static const uint8_t AID[7]={0xA0,0x00,0x00,0x02,0x47,0x10,0x01};

static int cval(char c){if(c>='0'&&c<='9')return c-'0';if(c>='A'&&c<='Z')return c-'A'+10;return 0;}   // '<' counts 0
char mrz_check(const char *s,int n){static const int W[3]={7,3,1};int t=0;for(int i=0;i<n;i++)t+=cval(s[i])*W[i%3];return (char)('0'+t%10);}
void mrtd_key_seed(const char *docno,const char *dob6,const char *exp6,char out[25]){
    int l=strlen(docno);if(l>9)l=9;for(int i=0;i<9;i++)out[i]=i<l?docno[i]:'<';out[9]=mrz_check(out,9);
    memcpy(out+10,dob6,6);out[16]=mrz_check(out+10,6);memcpy(out+17,exp6,6);out[23]=mrz_check(out+17,6);out[24]=0;
}
static void parity(uint8_t *k,int n){for(int i=0;i<n;i++){uint8_t b=k[i]&0xFE;int c=__builtin_popcount(b);k[i]=b|((c&1)?0:1);}}
void mrtd_derive(const uint8_t *seed16,uint32_t c,uint8_t out16[16]){uint8_t d[20],h[20];memcpy(d,seed16,16);d[16]=c>>24;d[17]=c>>16;d[18]=c>>8;d[19]=c;
    sha1(d,20,h);memcpy(out16,h,16);parity(out16,16);des_wipe(d,20);des_wipe(h,20);}

static int pad8(uint8_t *b,int n){b[n++]=0x80;while(n&7)b[n++]=0;return n;}
static int unpad(const uint8_t *b,int n){while(n>0&&b[n-1]==0)n--;if(n>0&&b[n-1]==0x80)return n-1;return -1;}
static void inc_ssc(uint8_t *s,int n){for(int i=n-1;i>=0;i--)if(++s[i])break;}
static int put_len(uint8_t *p,int l){if(l<128){p[0]=l;return 1;}if(l<256){p[0]=0x81;p[1]=l;return 2;}p[0]=0x82;p[1]=l>>8;p[2]=l;return 3;}
// reads a BER-TLV length at p (at most n bytes there); returns bytes used or -1
static int get_len(const uint8_t *p,int n,int *l){if(n<1)return -1;if(p[0]<0x80){*l=p[0];return 1;}if(p[0]==0x81&&n>=2){*l=p[1];return 2;}
    if(p[0]==0x82&&n>=3){*l=(p[1]<<8)|p[2];return 3;}if(p[0]==0x83&&n>=4){*l=(p[1]<<16)|(p[2]<<8)|p[3];return 4;}return -1;}

static uint8_t tx[600],rx[600];
static int raw(mrtd_t *m,const uint8_t *t,int tn,uint16_t *sw,uint8_t *out,int omax){
    if(m->stop)return MRTD_STOPPED;
    int r=m->xfer(m->ctx,t,tn,rx,sizeof rx);if(r<2)return MRTD_LOST;
    *sw=(rx[r-2]<<8)|rx[r-1];m->last_sw=*sw;int d=r-2;if(d>omax)d=omax;if(out&&d>0)memcpy(out,rx,d);return d;}

int mrtd_select_app(mrtd_t *m){uint8_t c[5+7]={0x00,0xA4,0x04,0x0C,7};memcpy(c+5,AID,7);uint16_t sw;int r=raw(m,c,sizeof c,&sw,NULL,0);
    if(r<0)return r;return sw==0x9000?MRTD_OK:MRTD_NOT_PASSPORT;}

int mrtd_bac(mrtd_t *m,const char key24[25],const uint8_t rnd_ifd[8],const uint8_t k_ifd[16]){
    uint8_t h[20],seed[16],kenc[16],kmac[16],rnd_ic[8],s[32],buf[48],mac[8];uint16_t sw;int r;
    sha1((const uint8_t*)key24,24,h);memcpy(seed,h,16);mrtd_derive(seed,1,kenc);mrtd_derive(seed,2,kmac);
    static const uint8_t gc[5]={0x00,0x84,0x00,0x00,0x08};
    r=raw(m,gc,5,&sw,rnd_ic,8);if(r<0)goto out;
    if(sw!=0x9000||r!=8){r=MRTD_NEEDS_PACE;goto out;}
    memcpy(s,rnd_ifd,8);memcpy(s+8,rnd_ic,8);memcpy(s+16,k_ifd,16);
    tdes_t t;tdes_setkey(&t,kenc);tdes_cbc_enc(&t,s,32);
    uint8_t ma[40];memcpy(ma,s,32);int ml=pad8(ma,32);retail_mac(kmac,ma,ml,mac);
    uint8_t c[5+40+1]={0x00,0x82,0x00,0x00,40};memcpy(c+5,s,32);memcpy(c+37,mac,8);c[45]=40;
    r=raw(m,c,46,&sw,buf,40);if(r<0)goto out;
    if(sw!=0x9000||r!=40){r=MRTD_WRONG;goto out;}   // 6300 or 6982: the details didn't match
    memcpy(ma,buf,32);ml=pad8(ma,32);retail_mac(kmac,ma,ml,mac);
    if(memcmp(mac,buf+32,8)){r=MRTD_SM_BAD;goto out;}
    tdes_cbc_dec(&t,buf,32);
    if(memcmp(buf,rnd_ic,8)||memcmp(buf+8,rnd_ifd,8)){r=MRTD_SM_BAD;goto out;}
    for(int i=0;i<16;i++)seed[i]=k_ifd[i]^buf[16+i];
    mrtd_derive(seed,1,m->ksenc);mrtd_derive(seed,2,m->ksmac);tdes_setkey(&m->te,m->ksenc);
    memcpy(m->ssc,rnd_ic+4,4);memcpy(m->ssc+4,rnd_ifd+4,4);m->sm=SM_3DES;m->klen=16;m->pace_param=0;r=MRTD_OK;
    des_wipe(&t,sizeof t);
out:des_wipe(h,20);des_wipe(seed,16);des_wipe(kenc,16);des_wipe(kmac,16);des_wipe(s,32);des_wipe(buf,48);des_wipe(ma,40);
    return r;}

// one block of the session cipher
static int bs(const mrtd_t *m){return m->sm==SM_AES?16:8;}
static int padb(uint8_t *b,int n,int k){b[n++]=0x80;while(n%k)b[n++]=0;return n;}
static void sm_mac(mrtd_t *m,const uint8_t *d,int n,uint8_t mac[8]){   // d already padded
    if(m->sm==SM_AES){uint8_t t[16];aes_cmac(m->ksmac,m->klen,d,n,t);memcpy(mac,t,8);des_wipe(t,16);}else retail_mac(m->ksmac,d,n,mac);}
static void sm_crypt(mrtd_t *m,uint8_t *d,int n,bool enc){
    if(m->sm==SM_AES){uint8_t iv[16];aes_ecb_enc(m->ksenc,m->klen,m->ssc,iv);aes_cbc(m->ksenc,m->klen,iv,d,n,enc);des_wipe(iv,16);}
    else if(enc)tdes_cbc_enc(&m->te,d,n);else tdes_cbc_dec(&m->te,d,n);}
int mrtd_sm_apdu(mrtd_t *m,const uint8_t hdr[4],const uint8_t *data,int dn,int le,uint8_t *resp,int rmax,uint16_t *sw){
    bool odd=hdr[1]&1;int B=bs(m),sl=B;uint8_t mb[640],dob[320];int ml=0,dl=0;
    inc_ssc(m->ssc,sl);
    if(dn>0){uint8_t e[288];if(dn>250)return MRTD_NOMEM;memcpy(e,data,dn);int el=padb(e,dn,B);sm_crypt(m,e,el,true);
        dob[dl++]=odd?0x85:0x87;dl+=put_len(dob+dl,el+(odd?0:1));if(!odd)dob[dl++]=0x01;memcpy(dob+dl,e,el);dl+=el;des_wipe(e,sizeof e);}
    if(le>=0){dob[dl++]=0x97;dob[dl++]=1;dob[dl++]=(uint8_t)le;}
    memcpy(mb,m->ssc,sl);ml=sl;mb[ml++]=hdr[0]|0x0C;mb[ml++]=hdr[1];mb[ml++]=hdr[2];mb[ml++]=hdr[3];ml=padb(mb,ml,B);
    memcpy(mb+ml,dob,dl);ml+=dl;if(dl)ml=padb(mb,ml,B);uint8_t mac[8];sm_mac(m,mb,ml,mac);
    int n=0,lc=dl+10;if(lc>255)return MRTD_NOMEM;
    tx[n++]=hdr[0]|0x0C;tx[n++]=hdr[1];tx[n++]=hdr[2];tx[n++]=hdr[3];tx[n++]=lc;memcpy(tx+n,dob,dl);n+=dl;tx[n++]=0x8E;tx[n++]=8;memcpy(tx+n,mac,8);n+=8;tx[n++]=0x00;
    uint8_t r[600];int rn=raw(m,tx,n,sw,r,sizeof r);if(rn<0)return rn;
    inc_ssc(m->ssc,sl);
    int p=0,d87=-1,d99=-1,d8e=-1,cut=0;bool r85=false;
    while(p<rn){uint8_t tg=r[p];int l,u=get_len(r+p+1,rn-p-1,&l);if(u<0||p+1+u+l>rn)return MRTD_SM_BAD;
        if(tg==0x87||tg==0x85){d87=p;r85=tg==0x85;}else if(tg==0x99)d99=p;else if(tg==0x8E){d8e=p+1+u;cut=p;if(l!=8)return MRTD_SM_BAD;}
        p+=1+u+l;}
    if(d8e<0)return rn==0?0:MRTD_SM_BAD;   // no MAC: the chip answered in plain, with an error status in sw
    memcpy(mb,m->ssc,sl);ml=sl;memcpy(mb+ml,r,cut);ml+=cut;ml=padb(mb,ml,B);sm_mac(m,mb,ml,mac);
    if(memcmp(mac,r+d8e,8))return MRTD_SM_BAD;
    if(d99>=0)*sw=(r[d99+2]<<8)|r[d99+3];
    int out=0;
    if(d87>=0){int l,u=get_len(r+d87+1,rn-d87-1,&l);const uint8_t *c=r+d87+1+u;int cl=l;if(!r85){if(cl<1||c[0]!=1)return MRTD_SM_BAD;c++;cl--;}
        if(cl%B||cl>(int)sizeof dob)return MRTD_SM_BAD;uint8_t *pl=dob;memcpy(pl,c,cl);
        // AES: the reply's IV comes from the reply's own counter, which is the one in m->ssc now
        sm_crypt(m,pl,cl,false);int u2=unpad(pl,cl);if(u2<0)return MRTD_SM_BAD;
        out=u2>rmax?rmax:u2;memcpy(resp,pl,out);des_wipe(pl,cl);}
    des_wipe(mb,sizeof mb);return out;}

static int sel_ef(mrtd_t *m,uint16_t fid){uint8_t h[4]={0x00,0xA4,0x02,0x0C},d[2]={fid>>8,fid&0xFF},r[8];uint16_t sw=0;
    int n=mrtd_sm_apdu(m,h,d,2,-1,r,sizeof r,&sw);if(n<0)return n;return sw==0x9000?MRTD_OK:MRTD_NO_FILE;}
// READ BINARY: B0 with the offset in P1-P2 up to 32767, B1 with DO'54' beyond (ISO 7816-4)
static int rd(mrtd_t *m,int off,int want,uint8_t *dst){uint8_t r[300];uint16_t sw=0;int n;
    if(off<=0x7FFF){uint8_t h[4]={0x00,0xB0,(uint8_t)(off>>8),(uint8_t)off};n=mrtd_sm_apdu(m,h,NULL,0,want&0xFF,r,sizeof r,&sw);
        if(n<0)return n;if(sw!=0x9000&&sw!=0x6282)return MRTD_NO_FILE;memcpy(dst,r,n);des_wipe(r,sizeof r);return n;}
    uint8_t h[4]={0x00,0xB1,0,0},d[5]={0x54,0x03,(uint8_t)(off>>16),(uint8_t)(off>>8),(uint8_t)off};n=mrtd_sm_apdu(m,h,d,5,(want+4)&0xFF,r,sizeof r,&sw);
    if(n<0)return n;if(sw!=0x9000&&sw!=0x6282)return MRTD_NO_FILE;if(n<2||r[0]!=0x53)return MRTD_SM_BAD;int l,u=get_len(r+1,n-1,&l);if(u<0||1+u+l>n)return MRTD_SM_BAD;
    memcpy(dst,r+1+u,l);des_wipe(r,sizeof r);return l;}
int mrtd_file_size(mrtd_t *m,uint16_t fid,int *len){int e=sel_ef(m,fid);if(e)return e;uint8_t h[8];int n=rd(m,0,6,h);if(n<0)return n;if(n<2)return MRTD_NO_FILE;
    int l,u=get_len(h+1,n-1,&l);if(u<0)return MRTD_NO_FILE;*len=1+u+l;return MRTD_OK;}
#define CHUNK 0xDF
int mrtd_read_file(mrtd_t *m,uint16_t fid,uint8_t **out,int *len,int maxlen){
    *out=NULL;*len=0;int tot,e=mrtd_file_size(m,fid,&tot);if(e)return e;if(tot>maxlen)return MRTD_NOMEM;
    uint8_t *b=m->alloc(tot);if(!b)return MRTD_NOMEM;int got=0,tries=0;
    while(got<tot){int want=tot-got;if(want>CHUNK)want=CHUNK;int n=rd(m,got,want,b+got);
        if(n<0){des_wipe(b,tot);free(b);return n;}if(n==0){if(++tries>3){des_wipe(b,tot);free(b);return MRTD_NO_FILE;}continue;}
        got+=n;m->done+=n;if(m->prog)m->prog(m->ctx,m->done,m->total);}
    *out=b;*len=tot;return MRTD_OK;}
void mrtd_wipe(mrtd_t *m){des_wipe(m->ksenc,32);des_wipe(m->ksmac,32);des_wipe(m->ssc,16);des_wipe(&m->te,sizeof m->te);m->sm=SM_NONE;des_wipe(tx,sizeof tx);des_wipe(rx,sizeof rx);}

