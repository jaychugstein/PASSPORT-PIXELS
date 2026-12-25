// Passport Pixels: PACE (ICAO Doc 9303 part 11, section 4.4), the newer way to unlock a passport chip.
// Elliptic curve Diffie-Hellman with the Generic Mapping, then 3DES or AES secure messaging. The curves are the standard
// ones the passport says it uses: NIST P-256, P-384, P-521 and Brainpool P256r1, P384r1, P512r1.
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include "mrtd.h"
#include "cryp.h"
#include "sha1.h"
#include <string.h>
#include <stdlib.h>
#include "mbedtls/private/ecp.h"
#include "mbedtls/private/bignum.h"

// id-PACE-ECDH-GM-* : 0.4.0.127.0.7.2.2.4.2.{1 3DES, 2 AES-128, 3 AES-192, 4 AES-256}
static const uint8_t OID_ECDH_GM[9]={0x04,0x00,0x7F,0x00,0x07,0x02,0x02,0x04,0x02};
static int curve(int param){switch(param){case 12:return MBEDTLS_ECP_DP_SECP256R1;case 13:return MBEDTLS_ECP_DP_BP256R1;case 15:return MBEDTLS_ECP_DP_SECP384R1;
    case 16:return MBEDTLS_ECP_DP_BP384R1;case 17:return MBEDTLS_ECP_DP_BP512R1;case 18:return MBEDTLS_ECP_DP_SECP521R1;default:return MBEDTLS_ECP_DP_NONE;}}
static int rng(void *p,unsigned char *b,size_t n){cryp_random(b,n);return 0;}

static int der(const uint8_t *p,int n,int *tag,int *len){if(n<2)return -1;*tag=p[0];int l=p[1],u=2;if(l==0x81){if(n<3)return -1;l=p[2];u=3;}else if(l==0x82){if(n<4)return -1;l=(p[2]<<8)|p[3];u=4;}else if(l>0x82)return -1;if(u+l>n)return -1;*len=l;return u;}
static int dint(const uint8_t *p,int l){int v=0;for(int i=0;i<l&&i<4;i++)v=(v<<8)|p[i];return v;}
// finds the first PACEInfo this app can do: SET { SEQUENCE { OID, INTEGER version, INTEGER parameterId }, ... }
static bool pick(const uint8_t *ca,int n,int *cipher,int *param){
    int t,l,u=der(ca,n,&t,&l);if(u<0||t!=0x31)return false;const uint8_t *p=ca+u,*e=p+l;
    while(p<e){int st,sl,su=der(p,e-p,&st,&sl);if(su<0)return false;const uint8_t *q=p+su,*qe=q+sl;p=q+sl;if(st!=0x30)continue;
        int ot,ol,ou=der(q,qe-q,&ot,&ol);if(ou<0||ot!=0x06)continue;const uint8_t *oid=q+ou;q+=ou+ol;
        if(ol!=10||memcmp(oid,OID_ECDH_GM,9)||oid[9]<1||oid[9]>4)continue;
        int vt,vl,vu=der(q,qe-q,&vt,&vl);if(vu<0||vt!=0x02)continue;q+=vu+vl;
        int pt,pl,pu=der(q,qe-q,&pt,&pl);if(pu<0||pt!=0x02)continue;int pr=dint(q+pu,pl);
        if(curve(pr)==MBEDTLS_ECP_DP_NONE)continue;*cipher=oid[9];*param=pr;return true;}
    return false;}
bool mrtd_pace_supported(const uint8_t *ca,int n){int c,p;return pick(ca,n,&c,&p);}

// KDF (ICAO 9303-11 9.7.1): SHA-1 for 3DES and AES-128, SHA-256 for AES-192 and -256
static void kdf(const uint8_t *k,int kl,uint32_t c,int cipher,uint8_t *out,int *olen){uint8_t d[80],h[64];memcpy(d,k,kl);d[kl]=c>>24;d[kl+1]=c>>16;d[kl+2]=c>>8;d[kl+3]=c;
    if(cipher<=2){sha1(d,kl+4,h);memcpy(out,h,16);*olen=16;if(cipher==1){for(int i=0;i<16;i++){uint8_t b=out[i]&0xFE;out[i]=b|((__builtin_popcount(b)&1)?0:1);}}}
    else{hash_any(H_SHA256,d,kl+4,h);*olen=cipher==3?24:32;memcpy(out,h,*olen);}
    des_wipe(d,sizeof d);des_wipe(h,sizeof h);}

static uint8_t buf[600];
static int ga(mrtd_t *m,bool last,uint8_t tag,const uint8_t *d,int dl,uint8_t want,uint8_t *out,int omax){   // General Authenticate, plain
    int n=0;buf[n++]=last?0x00:0x10;buf[n++]=0x86;buf[n++]=0;buf[n++]=0;int inner=dl+(dl<128?2:3),outer=inner+(inner<128?2:3);buf[n++]=outer;   // Lc
    buf[n++]=0x7C;if(inner<128)buf[n++]=inner;else{buf[n++]=0x81;buf[n++]=inner;}
    buf[n++]=tag;if(dl<128)buf[n++]=dl;else{buf[n++]=0x81;buf[n++]=dl;}if(dl)memcpy(buf+n,d,dl);n+=dl;buf[n++]=0x00;
    if(tag==0x80&&dl==0){n=0;buf[n++]=0x10;buf[n++]=0x86;buf[n++]=0;buf[n++]=0;buf[n++]=2;buf[n++]=0x7C;buf[n++]=0;buf[n++]=0;}
    static uint8_t r[600];if(m->stop)return MRTD_STOPPED;int rn=m->xfer(m->ctx,buf,n,r,sizeof r);if(rn<2)return MRTD_LOST;
    uint16_t sw=(r[rn-2]<<8)|r[rn-1];m->last_sw=sw;if(sw!=0x9000)return MRTD_PACE_FAIL;rn-=2;
    int t,l,u=der(r,rn,&t,&l);if(u<0||t!=0x7C)return MRTD_PACE_FAIL;const uint8_t *p=r+u;
    int it,il,iu=der(p,l,&it,&il);if(iu<0||it!=want||il>omax)return MRTD_PACE_FAIL;memcpy(out,p+iu,il);return il;}

int mrtd_read_cardaccess(mrtd_t *m,uint8_t *b,int max){
    static const uint8_t sel[7]={0x00,0xA4,0x02,0x0C,0x02,0x01,0x1C};static uint8_t r[300];
    int rn=m->xfer(m->ctx,sel,7,r,sizeof r);if(rn<2)return MRTD_LOST;if(((r[rn-2]<<8)|r[rn-1])!=0x9000)return MRTD_NO_FILE;
    int got=0;while(got<max){int want=max-got;if(want>0xDF)want=0xDF;uint8_t rb[5]={0x00,0xB0,(uint8_t)(got>>8),(uint8_t)got,(uint8_t)want};
        rn=m->xfer(m->ctx,rb,5,r,sizeof r);if(rn<2)return MRTD_LOST;uint16_t sw=(r[rn-2]<<8)|r[rn-1];rn-=2;
        if(sw!=0x9000&&sw!=0x6282)break;if(rn<=0)break;memcpy(b+got,r,rn);got+=rn;
        int t,l,u=der(b,got,&t,&l);if(u>0&&got>=u+l)return u+l;if(rn<want)break;}
    return got>0?got:MRTD_NO_FILE;}

static int pkdo(uint8_t *o,const uint8_t *oid,const uint8_t *pt,int pl){int n=0,in=2+10+2+(pl>=128?1:0)+pl;o[n++]=0x7F;o[n++]=0x49;if(in<128)o[n++]=in;else{o[n++]=0x81;o[n++]=in;}
    o[n++]=0x06;o[n++]=10;memcpy(o+n,oid,10);n+=10;o[n++]=0x86;if(pl<128)o[n++]=pl;else{o[n++]=0x81;o[n++]=pl;}memcpy(o+n,pt,pl);n+=pl;return n;}
static void token(int cipher,const uint8_t *k,int kl,const uint8_t *d,int dn,uint8_t t[8]){
    if(cipher==1){uint8_t p[200];memcpy(p,d,dn);p[dn++]=0x80;while(dn&7)p[dn++]=0;retail_mac(k,p,dn,t);}
    else{uint8_t f[16];aes_cmac(k,kl,d,dn,f);memcpy(t,f,8);}}

int mrtd_pace(mrtd_t *m,const char key24[25],const uint8_t *ca,int can){
    int cipher,param;if(!pick(ca,can,&cipher,&param))return MRTD_NEEDS_PACE;
    uint8_t oid[10];memcpy(oid,OID_ECDH_GM,9);oid[9]=(uint8_t)cipher;
    int r=MRTD_PACE_FAIL;mbedtls_ecp_group g;mbedtls_ecp_point pmap,pc,H,Gh,pe,pce,K;mbedtls_mpi skm,ske,s,one;
    mbedtls_ecp_group_init(&g);mbedtls_ecp_point_init(&pmap);mbedtls_ecp_point_init(&pc);mbedtls_ecp_point_init(&H);mbedtls_ecp_point_init(&Gh);
    mbedtls_ecp_point_init(&pe);mbedtls_ecp_point_init(&pce);mbedtls_ecp_point_init(&K);mbedtls_mpi_init(&skm);mbedtls_mpi_init(&ske);mbedtls_mpi_init(&s);mbedtls_mpi_init(&one);
    uint8_t kpi[32],z[64],sb[64],pt[140],ptc[140],tmp[220],t1[8],t2[8],kx[70],fp[20];int kpl,zl,pl,pcl;size_t ol;
    if(mbedtls_ecp_group_load(&g,curve(param)))goto out;
    // 1. say which PACE: MSE:Set AT
    {uint8_t c[5+12+3+3]={0x00,0x22,0xC1,0xA4,0};int n=5;c[n++]=0x80;c[n++]=10;memcpy(c+n,oid,10);n+=10;c[n++]=0x83;c[n++]=1;c[n++]=1;c[n++]=0x84;c[n++]=1;c[n++]=(uint8_t)param;c[4]=n-5;
     static uint8_t rr[64];int rn=m->xfer(m->ctx,c,n,rr,sizeof rr);if(rn<2){r=MRTD_LOST;goto out;}if(((rr[rn-2]<<8)|rr[rn-1])!=0x9000)goto out;}
    // 2. the chip's nonce, decrypted with the key from the passport number and dates
    sha1((const uint8_t*)key24,24,fp);kdf(fp,20,3,cipher,kpi,&kpl);
    zl=ga(m,false,0x80,NULL,0,0x80,z,sizeof z);if(zl<0){r=zl==MRTD_LOST?zl:MRTD_PACE_FAIL;goto out;}if(zl%(cipher==1?8:16))goto out;
    memcpy(sb,z,zl);if(cipher==1){tdes_t t;tdes_setkey(&t,kpi);tdes_cbc_dec(&t,sb,zl);des_wipe(&t,sizeof t);}else{uint8_t iv[16]={0};aes_cbc(kpi,kpl,iv,sb,zl,false);}
    if(mbedtls_mpi_read_binary(&s,sb,zl))goto out;
    // 3. mapping: a new generator G^ = s*G + H, where H comes from a throwaway key pair
    if(mbedtls_ecp_gen_keypair(&g,&skm,&pmap,rng,NULL))goto out;
    if(mbedtls_ecp_point_write_binary(&g,&pmap,MBEDTLS_ECP_PF_UNCOMPRESSED,&ol,pt,sizeof pt))goto out;pl=(int)ol;
    pcl=ga(m,false,0x81,pt,pl,0x82,ptc,sizeof ptc);if(pcl<0){r=pcl==MRTD_LOST?pcl:MRTD_PACE_FAIL;goto out;}
    if(mbedtls_ecp_point_read_binary(&g,&pc,ptc,pcl)||mbedtls_ecp_check_pubkey(&g,&pc))goto out;
    if(mbedtls_ecp_mul(&g,&H,&skm,&pc,rng,NULL))goto out;
    if(mbedtls_mpi_lset(&one,1)||mbedtls_ecp_muladd(&g,&Gh,&s,&g.G,&one,&H))goto out;
    // 4. the real key agreement on the new generator
    if(mbedtls_ecp_gen_privkey(&g,&ske,rng,NULL)||mbedtls_ecp_mul(&g,&pe,&ske,&Gh,rng,NULL))goto out;
    if(mbedtls_ecp_point_write_binary(&g,&pe,MBEDTLS_ECP_PF_UNCOMPRESSED,&ol,pt,sizeof pt))goto out;pl=(int)ol;
    pcl=ga(m,false,0x83,pt,pl,0x84,ptc,sizeof ptc);if(pcl<0){r=pcl==MRTD_LOST?pcl:MRTD_PACE_FAIL;goto out;}
    if(mbedtls_ecp_point_read_binary(&g,&pce,ptc,pcl)||mbedtls_ecp_check_pubkey(&g,&pce)||(pcl==pl&&!memcmp(pt,ptc,pl)))goto out;
    if(mbedtls_ecp_mul(&g,&K,&ske,&pce,rng,NULL))goto out;
    {int fl=(int)mbedtls_mpi_size(&g.P);if(mbedtls_mpi_write_binary(&K.MBEDTLS_PRIVATE(X),kx,fl))goto out;
     int l1,l2;kdf(kx,fl,1,cipher,m->ksenc,&l1);kdf(kx,fl,2,cipher,m->ksmac,&l2);m->klen=l1;des_wipe(kx,sizeof kx);}
    // 5. both sides prove they got the same keys
    {int n=pkdo(tmp,oid,ptc,pcl);token(cipher,m->ksmac,m->klen,tmp,n,t1);}
    {int tl=ga(m,true,0x85,t1,8,0x86,t2,8);if(tl<0){r=tl==MRTD_LOST?tl:(m->last_sw==0x6300||m->last_sw==0x6982)?MRTD_WRONG:MRTD_PACE_FAIL;goto out;}if(tl!=8)goto out;}
    {int n=pkdo(tmp,oid,pt,pl);uint8_t want[8];token(cipher,m->ksmac,m->klen,tmp,n,want);if(memcmp(want,t2,8)){r=MRTD_SM_BAD;goto out;}}
    m->sm=cipher==1?SM_3DES:SM_AES;memset(m->ssc,0,16);if(cipher==1)tdes_setkey(&m->te,m->ksenc);m->pace_param=param;r=MRTD_OK;
out:
    if(r!=MRTD_OK){des_wipe(m->ksenc,32);des_wipe(m->ksmac,32);}
    des_wipe(kpi,sizeof kpi);des_wipe(sb,sizeof sb);des_wipe(z,sizeof z);des_wipe(fp,sizeof fp);
    mbedtls_mpi_free(&skm);mbedtls_mpi_free(&ske);mbedtls_mpi_free(&s);mbedtls_mpi_free(&one);mbedtls_ecp_point_free(&pmap);mbedtls_ecp_point_free(&pc);mbedtls_ecp_point_free(&H);
    mbedtls_ecp_point_free(&Gh);mbedtls_ecp_point_free(&pe);mbedtls_ecp_point_free(&pce);mbedtls_ecp_point_free(&K);mbedtls_ecp_group_free(&g);
    return r;}

// after PACE the passport application is selected through secure messaging
int mrtd_select_app_sm(mrtd_t *m){static const uint8_t AID[7]={0xA0,0x00,0x00,0x02,0x47,0x10,0x01};uint8_t h[4]={0x00,0xA4,0x04,0x0C},rr[8];uint16_t sw=0;
    int n=mrtd_sm_apdu(m,h,AID,7,-1,rr,sizeof rr,&sw);if(n<0)return n;return sw==0x9000?MRTD_OK:MRTD_NOT_PASSPORT;}
