// Passport Pixels: NFC glue for ST's RFAL library on the POOM (the library comes from THE POOM's nfcal component)
#include "nfc.h"
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "rfal_nfc.h"
#include "rfal_platform.h"
#include "st25r3916.h"
#include "i2c.h"

SemaphoreHandle_t rfal_sem=NULL;   // the platform layer expects these two
TaskHandle_t irq_task_h=NULL;
static bool s_ok;static rfalNfcDiscoverParam s_dp;static bool s_disc;

static void irq_task(void *a){for(;;){ulTaskNotifyTake(pdTRUE,portMAX_DELAY);if(s_ok)platformIsr();}}

bool nfc_init(void){
    if(s_ok)return true;
    if(!rfal_sem)rfal_sem=xSemaphoreCreateBinary();
    if(i2c_register_device(0xA0>>1)!=I2C_STATUS_OK)return false;
    if(!irq_task_h)xTaskCreate(irq_task,"st25_irq",4096,NULL,20,&irq_task_h);
    platformIrqST25R3916PinInitialize();
    if(rfalNfcInitialize()!=RFAL_ERR_NONE)return false;
    rfalNfcDefaultDiscParams(&s_dp);
    s_dp.compMode=RFAL_COMPLIANCE_MODE_NFC;
    s_dp.techs2Find=RFAL_NFC_POLL_TECH_A|RFAL_NFC_POLL_TECH_B;   // passports are NFC-A or NFC-B
    s_dp.totalDuration=300;s_dp.devLimit=1;
    s_dp.maxBR=RFAL_BR_106;            // the slowest speed is the steadiest with a small antenna
    s_dp.isoDepFS=RFAL_ISODEP_FSXI_256;
    s_dp.notifyCb=NULL;s_dp.wakeupEnabled=false;
    s_ok=true;return true;
}
static void pump(void){rfalNfcWorker();}
int nfc_find(int ms){
    if(!s_ok)return NFC_NONE;
    if(!s_disc){if(rfalNfcDiscover(&s_dp)!=RFAL_ERR_NONE)return NFC_NONE;s_disc=true;}
    TickType_t end=xTaskGetTickCount()+pdMS_TO_TICKS(ms);
    while((int)(end-xTaskGetTickCount())>0){
        pump();rfalNfcState st=rfalNfcGetState();
        if(st==RFAL_NFC_STATE_ACTIVATED){rfalNfcDevice *d=NULL;rfalNfcGetActiveDevice(&d);
            if(d&&d->rfInterface==RFAL_NFC_INTERFACE_ISODEP)return NFC_ISODEP;
            nfc_off();return NFC_OTHER;}
        if(st==RFAL_NFC_STATE_IDLE){s_disc=false;if(rfalNfcDiscover(&s_dp)!=RFAL_ERR_NONE)return NFC_NONE;s_disc=true;}
        vTaskDelay(1);
    }
    return NFC_NONE;
}
int nfc_xfer(void *ctx,const uint8_t *tx,int txn,uint8_t *rx,int rmax){
    uint8_t *rd=NULL;uint16_t *rl=NULL;
    if(rfalNfcDataExchangeStart((uint8_t*)tx,(uint16_t)txn,&rd,&rl,RFAL_FWT_NONE)!=RFAL_ERR_NONE)return -1;
    ReturnCode e;TickType_t end=xTaskGetTickCount()+pdMS_TO_TICKS(6000);   // passports can take seconds over their crypto: the chip's own wait time (FWT) applies first
    do{pump();e=rfalNfcDataExchangeGetStatus();if(e==RFAL_ERR_BUSY){if((int)(end-xTaskGetTickCount())<=0)return -1;vTaskDelay(1);}}while(e==RFAL_ERR_BUSY);
    if(e!=RFAL_ERR_NONE||!rd||!rl)return -1;
    int n=*rl;if(n>rmax)n=rmax;memcpy(rx,rd,n);memset(rd,0,*rl);return n;
}
void nfc_off(void){if(!s_ok)return;rfalNfcDeactivate(RFAL_NFC_DEACTIVATE_IDLE);rfalFieldOff();s_disc=false;}
