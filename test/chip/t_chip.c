// Runs the app's passport reader against the pretend chip in chip.py and prints what it got.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "pass.h"
#include "cryp.h"
static FILE *to,*from;static int nap;
static int xfer(void *c,const uint8_t *tx,int n,uint8_t *rx,int max){nap++;for(int i=0;i<n;i++)fprintf(to,"%02x",tx[i]);fputc('\n',to);fflush(to);
    static char line[300000];if(!fgets(line,sizeof line,from))return -1;int k=0;for(char *p=line;p[0]&&p[1]&&p[0]!='\n'&&k<max;p+=2){unsigned v;sscanf(p,"%2x",&v);rx[k++]=v;}return k;}
static int reset(void *c){fprintf(to,"RESET\n");fflush(to);char l[16];fgets(l,sizeof l,from);return 0;}
static void *al(int n){return malloc(n);}
int main(int argc,char **argv){
    int a[2],b[2];pipe(a);pipe(b);pid_t pid=fork();
    if(!pid){dup2(a[0],0);dup2(b[1],1);close(a[1]);close(b[0]);char *args[12]={"python3","-I","test/chip/chip.py",argv[1]};for(int i=2;i<argc&&i<11;i++)args[i+2]=argv[i];execvp(args[0],args);_exit(9);}
    close(a[0]);close(b[1]);to=fdopen(a[1],"w");from=fdopen(b[0],"r");
    cryp_init();
    const char *key=getenv("KEY")?getenv("KEY"):"L898902C<369080619406236";
    mrtd_t m={0};m.xfer=xfer;m.alloc=al;pass_t p;uint8_t rnd[24];cryp_random(rnd,24);
    int e=pass_read(&m,key,reset,NULL,&p,rnd);
    printf("result %d lock %d param %d apdus %d\n",e,p.lock,p.pace_param,nap);
    if(!e){printf("name [%s] [%s] doc %s issuer %s nat %s no %s dob %s sex %c exp %s opt [%s]\n",p.d.surname,p.d.given,p.d.doc,p.d.issuer,p.d.nat,p.d.number,p.d.dob,p.d.sex,p.d.expiry,p.d.optional);
        printf("dg11 full [%s] place [%s] dob [%s]  dg12 auth [%s] issued [%s]  lds %s\n",p.d.full_name,p.d.place_birth,p.d.dob_full,p.d.authority,p.d.issue_date,p.d.lds_version);
        printf("face kind %d len %d  sig kind %d len %d\n",p.face_kind,p.face_len,p.sig_kind,p.sig_len);
        printf("sod %d hashes %d sig %d signer %s hash %s\n",p.has_sod,p.check.hashes,p.check.signature,p.check.signer,p.check.hash_name);}
    pass_free(&p);mrtd_wipe(&m);fclose(to);waitpid(pid,NULL,0);return 0;}
