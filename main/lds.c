// Passport Pixels: reading the chip's files
#include "lds.h"
#include <string.h>
#include <stdio.h>
int lds_ber(const uint8_t *p,int n,int *tag,int *len){int i=0;if(n<2)return -1;int t=p[i++];if((t&0x1F)==0x1F){if(i>=n)return -1;t=(t<<8)|p[i++];if((p[i-1]&0x80)&&i<n)t=(t<<8)|p[i++];}
    if(i>=n)return -1;int l=p[i++];if(l&0x80){int k=l&0x7F;if(k<1||k>3||i+k>n)return -1;l=0;while(k--)l=(l<<8)|p[i++];}
    *tag=t;*len=l;return i;}
// looks for a tag anywhere inside (one level of nesting per call is enough for these small files)
static const uint8_t *find(const uint8_t *d,int n,int tag,int *len){
    for(int i=0;i<n;){int t,l,u=lds_ber(d+i,n-i,&t,&l);if(u<0||i+u+l>n)return NULL;if(t==tag){*len=l;return d+i+u;}
        if(t&0x20||(t>0xFF&&((t>>8)&0x20))){const uint8_t *r=find(d+i+u,l,tag,len);if(r)return r;}i+=u+l;}
    return NULL;}
static void cpy(char *o,int on,const uint8_t *s,int n){int k=0;for(int i=0;i<n&&k<on-1;i++){char c=(char)s[i];if(c=='<'){if(k&&o[k-1]!=' ')o[k++]=' ';}else if(c>=32&&c<127)o[k++]=c;}while(k&&o[k-1]==' ')k--;o[k]=0;}
bool lds_com(const uint8_t *d,int n,lds_t *o){int l;const uint8_t *v=find(d,n,0x5C,&l);if(!v)return false;
    static const uint8_t TAG[17]={0,0x61,0x75,0x63,0x76,0x65,0x66,0x67,0x68,0x69,0x6A,0x6B,0x6C,0x6D,0x6E,0x6F,0x70};
    for(int i=0;i<l;i++)for(int k=1;k<17;k++)if(v[i]==TAG[k])o->has_dg[k]=true;
    const uint8_t *ver=find(d,n,0x5F01,&l);if(ver&&l==4)snprintf(o->lds_version,sizeof o->lds_version,"%c.%c",ver[1],ver[3]);
    return true;}
bool lds_dg1(const uint8_t *d,int n,lds_t *o){
    int l;const uint8_t *z=find(d,n,0x5F1F,&l);if(!z)return false;const char *m=(const char*)z;
    char doc[3]={m[0],m[1]!='<'?m[1]:0,0};memcpy(o->doc,doc,3);
    memcpy(o->issuer,m+2,3);o->issuer[3]=0;for(int i=0;i<3;i++)if(o->issuer[i]=='<')o->issuer[i]=0;
    const char *nm;int nl;
    if(l==90){o->td1=true;cpy(o->number,sizeof o->number,z+5,9);cpy(o->optional,sizeof o->optional,z+15,15);memcpy(o->dob,m+30,6);o->sex=m[37];memcpy(o->expiry,m+38,6);
        memcpy(o->nat,m+45,3);nm=m+60;nl=30;}
    else if(l==72){cpy(o->number,sizeof o->number,z+36,9);memcpy(o->nat,m+46,3);memcpy(o->dob,m+49,6);o->sex=m[56];memcpy(o->expiry,m+57,6);cpy(o->optional,sizeof o->optional,z+64,7);nm=m+5;nl=31;}
    else if(l>=88){cpy(o->number,sizeof o->number,z+44,9);memcpy(o->nat,m+54,3);memcpy(o->dob,m+57,6);o->sex=m[64];memcpy(o->expiry,m+65,6);cpy(o->optional,sizeof o->optional,z+72,14);nm=m+5;nl=39;}
    else return false;
    o->dob[6]=o->expiry[6]=0;o->nat[3]=0;for(int i=0;i<3;i++)if(o->nat[i]=='<')o->nat[i]=0;
    int sep=-1;for(int k=0;k+1<nl;k++)if(nm[k]=='<'&&nm[k+1]=='<'){sep=k;break;}
    if(sep<0)cpy(o->surname,sizeof o->surname,(const uint8_t*)nm,nl);else{cpy(o->surname,sizeof o->surname,(const uint8_t*)nm,sep);cpy(o->given,sizeof o->given,(const uint8_t*)nm+sep+2,nl-sep-2);}
    return true;}
static void field(const uint8_t *d,int n,int tag,char *o,int on){int l;const uint8_t *v=find(d,n,tag,&l);if(v)cpy(o,on,v,l);}
// a date stored as packed digits (Belgium, France: 20 20 12 31) instead of text (20201231)
static void date_field(const uint8_t *d,int n,int tag,char *o,int on){int l;const uint8_t *v=find(d,n,tag,&l);if(!v)return;
    bool text=true;for(int i=0;i<l;i++)if(v[i]<'0'||v[i]>'9')text=false;
    if(!text&&l==4){int k=0;for(int i=0;i<4&&k<on-2;i++){o[k++]='0'+(v[i]>>4);o[k++]='0'+(v[i]&15);}o[k]=0;return;}
    cpy(o,on,v,l);}
void lds_dg11(const uint8_t *d,int n,lds_t *o){
    field(d,n,0x5F0E,o->full_name,sizeof o->full_name);field(d,n,0x5F0F,o->other_names,sizeof o->other_names);field(d,n,0x5F10,o->personal_no,sizeof o->personal_no);
    date_field(d,n,0x5F2B,o->dob_full,sizeof o->dob_full);field(d,n,0x5F11,o->place_birth,sizeof o->place_birth);field(d,n,0x5F42,o->address,sizeof o->address);
    field(d,n,0x5F12,o->phone,sizeof o->phone);field(d,n,0x5F13,o->profession,sizeof o->profession);field(d,n,0x5F14,o->title,sizeof o->title);}
void lds_dg12(const uint8_t *d,int n,lds_t *o){
    field(d,n,0x5F19,o->authority,sizeof o->authority);date_field(d,n,0x5F26,o->issue_date,sizeof o->issue_date);field(d,n,0x5F1B,o->endorse,sizeof o->endorse);field(d,n,0x5F55,o->personalized,sizeof o->personalized);}
int lds_find_image(const uint8_t *d,int n,int *off,int *len){
    static const uint8_t JP2[12]={0,0,0,0x0C,0x6A,0x50,0x20,0x20,0x0D,0x0A,0x87,0x0A};
    for(int i=0;i+12<=n;i++){
        if(d[i]==0xFF&&d[i+1]==0xD8&&d[i+2]==0xFF){*off=i;*len=n-i;return 1;}
        if(!memcmp(d+i,JP2,12)||(d[i]==0xFF&&d[i+1]==0x4F&&d[i+2]==0xFF&&d[i+3]==0x51)){*off=i;*len=n-i;return 2;}}
    return 0;}
