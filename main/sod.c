// Passport Pixels: the genuine check. The chip's EF.SOD holds a hash of every file, signed by the passport office's
// certificate (which is also in the file). This checks the files match the hashes, the hashes match the signature, and the
// signature matches that certificate. It can't check the certificate itself against the country's root without a list
// of every country's roots, which the POOM doesn't have, so the result says "signed by" rather than "genuine".
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include "sod.h"
#include "cryp.h"
#include "lds.h"
#include <string.h>
#include <stdlib.h>
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"

typedef struct{const uint8_t *p;int n;}span_t;
static int der(const uint8_t *p,int n,int *tag,int *len){if(n<2)return -1;*tag=p[0];int l=p[1],u=2;
    if(l==0x80){l=n-2;if(l>=2&&p[n-1]==0&&p[n-2]==0)l-=2;*len=l;return 2;}   // BER indefinite length (US passports): runs to its end-of-contents, the end of its parent here
    if(l&0x80){int k=l&0x7F;if(k<1||k>3||n<2+k)return -1;l=0;for(int i=0;i<k;i++)l=(l<<8)|p[2+i];u=2+k;}if(u+l>n)return -1;*len=l;return u;}
static bool next(span_t *s,int want,span_t *out,span_t *whole){int t,l,u=der(s->p,s->n,&t,&l);if(u<0||(want>=0&&t!=want))return false;if(out){out->p=s->p+u;out->n=l;}if(whole){whole->p=s->p;whole->n=u+l;}s->p+=u+l;s->n-=u+l;return true;}
static bool oid_is(span_t o,const uint8_t *v,int n){return o.n==n&&!memcmp(o.p,v,n);}
static const uint8_t O_SHA1[5]={0x2B,0x0E,0x03,0x02,0x1A},O_SHA2[8]={0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02};
static int hash_of(span_t o){if(oid_is(o,O_SHA1,5))return H_SHA1;if(o.n==9&&!memcmp(o.p,O_SHA2,8)){int k=o.p[8];return k==1?H_SHA256:k==2?H_SHA384:k==3?H_SHA512:k==4?H_SHA224:H_NONE;}return H_NONE;}
static mbedtls_md_type_t md_of(int h){return h==H_SHA1?MBEDTLS_MD_SHA1:h==H_SHA224?MBEDTLS_MD_SHA224:h==H_SHA256?MBEDTLS_MD_SHA256:h==H_SHA384?MBEDTLS_MD_SHA384:h==H_SHA512?MBEDTLS_MD_SHA512:MBEDTLS_MD_NONE;}
// signature algorithm: returns the kind and fills the hash it uses (0 = use the digest algorithm)
static const uint8_t O_PKCS1[8]={0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01},O_ECDSA[6]={0x2A,0x86,0x48,0xCE,0x3D,0x04};
static mbedtls_pk_sigalg_t sigalg(span_t alg,int *h){
    span_t a=alg,o;if(!next(&a,0x06,&o,NULL))return MBEDTLS_PK_SIGALG_NONE;*h=H_NONE;
    if(o.n==9&&!memcmp(o.p,O_PKCS1,8)){int k=o.p[8];switch(k){case 1:return MBEDTLS_PK_SIGALG_RSA_PKCS1V15;case 5:*h=H_SHA1;return MBEDTLS_PK_SIGALG_RSA_PKCS1V15;
        case 11:*h=H_SHA256;return MBEDTLS_PK_SIGALG_RSA_PKCS1V15;case 12:*h=H_SHA384;return MBEDTLS_PK_SIGALG_RSA_PKCS1V15;case 13:*h=H_SHA512;return MBEDTLS_PK_SIGALG_RSA_PKCS1V15;
        case 14:*h=H_SHA224;return MBEDTLS_PK_SIGALG_RSA_PKCS1V15;
        case 10:{span_t p;if(next(&a,0x30,&p,NULL)){span_t q;if(next(&p,0xA0,&q,NULL)){span_t ai,ho;if(next(&q,0x30,&ai,NULL)&&next(&ai,0x06,&ho,NULL))*h=hash_of(ho);}else *h=H_SHA1;}return MBEDTLS_PK_SIGALG_RSA_PSS;}}}
    if(o.n==7&&!memcmp(o.p,O_ECDSA,6)&&o.p[6]==1){*h=H_SHA1;return MBEDTLS_PK_SIGALG_ECDSA;}
    if(o.n==8&&!memcmp(o.p,O_ECDSA,6)&&o.p[6]==3){int k=o.p[7];*h=k==1?H_SHA224:k==2?H_SHA256:k==3?H_SHA384:k==4?H_SHA512:H_NONE;return MBEDTLS_PK_SIGALG_ECDSA;}
    return MBEDTLS_PK_SIGALG_NONE;}
static void country(const uint8_t *c,int n,char o[4]){static const uint8_t C[5]={0x06,0x03,0x55,0x04,0x06};
    for(int i=0;i+7<n;i++)if(!memcmp(c+i,C,5)){int t=c[i+5],l=c[i+6];if((t==0x13||t==0x0C)&&l==2&&i+9<=n){o[0]=c[i+7];o[1]=c[i+8];o[2]=0;}return;}}

void sod_check(const uint8_t *sod,int n,const int *dg,const uint8_t *const *data,const int *len,int files,sod_result_t *r){
    memset(r,0,sizeof *r);r->hashes=SOD_CANT;r->signature=SOD_CANT;
    span_t s={sod,n},x,ci,sd,v,encap,eoid,ectx,econt,certs,sis,si,tmp;
    if(!next(&s,0x77,&x,NULL)||!next(&x,0x30,&ci,NULL)||!next(&ci,0x06,NULL,NULL)||!next(&ci,0xA0,&tmp,NULL)||!next(&tmp,0x30,&sd,NULL))return;
    if(!next(&sd,0x02,&v,NULL)||!next(&sd,0x31,NULL,NULL)||!next(&sd,0x30,&encap,NULL))return;
    if(!next(&encap,0x06,&eoid,NULL)||!next(&encap,0xA0,&ectx,NULL)||!next(&ectx,0x04,&econt,NULL))return;
    // the hashes of the files
    {span_t lso=econt,l,ver,alg,ao,list;if(!next(&lso,0x30,&l,NULL)||!next(&l,0x02,&ver,NULL)||!next(&l,0x30,&alg,NULL)||!next(&alg,0x06,&ao,NULL)||!next(&l,0x30,&list,NULL))return;
     int h=hash_of(ao);if(!h)return;static const char *HN[6]={"","SHA-1","SHA-224","SHA-256","SHA-384","SHA-512"};strcpy(r->hash_name,HN[h]);
     int checked=0,bad=0;
     while(list.n>0){span_t e,num,hv;if(!next(&list,0x30,&e,NULL)||!next(&e,0x02,&num,NULL)||!next(&e,0x04,&hv,NULL))return;int d=num.p[num.n-1];
        for(int i=0;i<files;i++)if(dg[i]==d&&data[i]){uint8_t got[64];if(!hash_any(h,data[i],len[i],got))return;checked++;if(hv.n!=hash_len(h)||memcmp(got,hv.p,hv.n))bad++;}}
     r->hashes=checked==0?SOD_CANT:bad?SOD_BAD:SOD_OK;}
    // the signer's certificate and the signature
    if(sd.n>0&&sd.p[0]==0xA0){if(!next(&sd,0xA0,&certs,NULL))return;}else certs.n=0;
    if(sd.n>0&&sd.p[0]==0xA1)next(&sd,0xA1,NULL,NULL);
    if(!next(&sd,0x31,&sis,NULL)||!next(&sis,0x30,&si,NULL))return;
    span_t sver,sid,dalg,dao,attrs,attrs_whole,salg,sig;
    if(!next(&si,0x02,&sver,NULL)||!next(&si,-1,&sid,NULL)||!next(&si,0x30,&dalg,NULL)||!next(&dalg,0x06,&dao,NULL))return;
    if(!next(&si,0xA0,&attrs,&attrs_whole)||!next(&si,0x30,&salg,NULL)||!next(&si,0x04,&sig,NULL))return;
    int dh=hash_of(dao),sh;mbedtls_pk_sigalg_t kind=sigalg(salg,&sh);if(!sh)sh=dh;if(!dh||!sh||kind==MBEDTLS_PK_SIGALG_NONE)return;
    // messageDigest in the signed attributes must be the hash of the hashes
    {static const uint8_t O_MD[9]={0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x09,0x04};span_t a=attrs;bool found=false;uint8_t want[64];if(!hash_any(dh,econt.p,econt.n,want))return;
     while(a.n>0){span_t at,ao2,set,val;if(!next(&a,0x30,&at,NULL)||!next(&at,0x06,&ao2,NULL)||!next(&at,0x31,&set,NULL))return;
        if(oid_is(ao2,O_MD,9)){if(!next(&set,0x04,&val,NULL))return;found=true;if(val.n!=hash_len(dh)||memcmp(val.p,want,val.n)){r->signature=SOD_BAD;return;}}}
     if(!found)return;}
    if(certs.n<=0)return;
    span_t cert;span_t cc=certs;if(!next(&cc,0x30,NULL,&cert))return;
    country(cert.p,cert.n,r->signer);
    mbedtls_x509_crt crt;mbedtls_x509_crt_init(&crt);
    if(mbedtls_x509_crt_parse_der(&crt,cert.p,cert.n)==0){
        uint8_t *sa=malloc(attrs_whole.n);if(sa){memcpy(sa,attrs_whole.p,attrs_whole.n);sa[0]=0x31;uint8_t hh[64];   // the signature covers the attributes as a SET
            if(hash_any(sh,sa,attrs_whole.n,hh)){int e=mbedtls_pk_verify_ext(kind,&crt.pk,md_of(sh),hh,hash_len(sh),sig.p,sig.n);r->signature=e==0?SOD_OK:SOD_BAD;}
            free(sa);}}
    mbedtls_x509_crt_free(&crt);
}
