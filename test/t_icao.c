// Checks the reader against the worked example in ICAO Doc 9303 part 11, appendix D (BAC and Secure Messaging).
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "../main/mrtd.h"
#include "../main/sha1.h"
static int hex(const char *h,uint8_t *o){int n=0;while(h[0]&&h[1]){unsigned v;sscanf(h,"%2x",&v);o[n++]=v;h+=2;}return n;}
static void ph(const char *l,const uint8_t *b,int n){printf("%s ",l);for(int i=0;i<n;i++)printf("%02X",b[i]);printf("\n");}
static int fails;
static void eq(const char *l,const uint8_t *b,int n,const char *want){uint8_t w[300];int wn=hex(want,w);if(wn!=n||memcmp(w,b,n)){printf("FAIL %s\n",l);ph(" got ",b,n);printf("  want %s\n",want);fails++;}else printf("ok   %s\n",l);}
// a pretend chip that gives the appendix's answers in order
static const char *ANS[8];static const char *EXPECT[8];static int step;
static int xfer(void *c,const uint8_t *tx,int tn,uint8_t *rx,int rmax){char h[700];for(int i=0;i<tn;i++)sprintf(h+2*i,"%02X",tx[i]);
    if(EXPECT[step]&&strcmp(EXPECT[step],h)){printf("FAIL command %d\n  got  %s\n  want %s\n",step,h,EXPECT[step]);fails++;}
    else if(EXPECT[step])printf("ok   command %d matches\n",step);
    return hex(ANS[step++],rx);}
int main(void){
    char key[25];mrtd_key_seed("L898902C","690806","940623",key);printf("key string %s\n",key);
    if(strcmp(key,"L898902C<369080619406236")){printf("FAIL key string\n");fails++;}
    uint8_t h[20],seed[16],k[16];sha1((uint8_t*)key,24,h);memcpy(seed,h,16);eq("Kseed",seed,16,"239AB9CB282DAF66231DC5A4DF6BFBAE");
    mrtd_derive(seed,1,k);eq("Kenc",k,16,"AB94FDECF2674FDFB9B391F85D7F76F2");mrtd_derive(seed,2,k);eq("Kmac",k,16,"7962D9ECE03D1ACD4C76089DCE131543");
    uint8_t rnd_ifd[8],k_ifd[16];hex("781723860C06C226",rnd_ifd);hex("0B795240CB7049B01C19B33E32804F0B",k_ifd);
    EXPECT[0]="0084000008";ANS[0]="4608F919887022129000";
    EXPECT[1]="008200002872C29C2371CC9BDB65B779B8E8D37B29ECC154AA56A8799FAE2F498F76ED92F25F1448EEA8AD90A728";
    ANS[1]="46B9342A41396CD7386BF5803104D7CEDC122B9132139BAF2EEDC94EE178534F2F2D235D074D74499000";
    EXPECT[2]="0CA4020C158709016375432908C044F68E08BF8B92D635FF24F800";ANS[2]="990290008E08FA855A5D4C50A8ED9000";
    EXPECT[3]="0CB000000D9701048E08ED6705417E96BA5500";ANS[3]="8709019FF0EC34F9922651990290008E08AD55CC17140B2DED9000";
    EXPECT[4]="0CB000040D9701128E082EA28A70F3C7B53500";ANS[4]="871901FB9235F4E4037F2327DCC8964F1F9B8C30F42C8E2FFF224A990290008E08C8B2787EAEA07D749000";
    mrtd_t m={.xfer=xfer};int r=mrtd_bac(&m,key,rnd_ifd,k_ifd);printf("bac -> %d\n",r);if(r)fails++;
    eq("KSenc",m.ksenc,16,"979EC13B1CBFE9DCD01AB0FED307EAE5");eq("KSmac",m.ksmac,16,"F1CB1F1FB5ADF208806B89DC579DC1F8");eq("SSC",m.ssc,8,"887022120C06C226");
    uint8_t hd[4]={0x00,0xA4,0x02,0x0C},d[2]={0x01,0x1E},resp[64];uint16_t sw=0;
    int n=mrtd_sm_apdu(&m,hd,d,2,-1,resp,64,&sw);printf("select -> %d sw %04X\n",n,sw);if(n!=0||sw!=0x9000)fails++;
    uint8_t rb[4]={0x00,0xB0,0x00,0x00};n=mrtd_sm_apdu(&m,rb,NULL,0,4,resp,64,&sw);eq("read 4",resp,n<0?0:n,"60145F01");
    uint8_t rb2[4]={0x00,0xB0,0x00,0x04};n=mrtd_sm_apdu(&m,rb2,NULL,0,0x12,resp,64,&sw);eq("read 18",resp,n<0?0:n,"04303130365F36063034303030305C026175");
    printf(fails?"%d FAILED\n":"all passed\n",fails);return fails?1:0;}
