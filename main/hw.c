#include <math.h>
// Passport Pixels (from Lucky Little Lottery): POOM hardware. Pin map and screen setup follow the POOM firmware (MIT, (c) 2026 THE POOM).
#include "hw.h"
#include <string.h>
#include "driver/i2c_master.h"
#include "driver/gpio.h"
#include "driver/rmt_tx.h"
#include "driver/ledc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#include "heap_memory_layout.h"
#include "i2c.h"

// The POOM's Left + A + B exit watcher lives at the top of LP RAM while a game slot app runs.
// Keep our heap out of it so the watcher always keeps working.
SOC_RESERVE_MEMORY_REGION(0x50003E00, 0x50003FC0, poom_exit_watcher);

static i2c_master_dev_handle_t s_oled;
static uint8_t s_sent[1024];
static bool s_sent_valid;

static i2c_master_bus_handle_t s_bus;static bool s_fast=true;
// The screen runs at 400 kHz, the SH1106's own rated speed. If it ever errors there, drop back to the POOM firmware's 100 kHz for good.
static void oled_slow(void){if(!s_fast)return;s_fast=false;i2c_master_bus_rm_device(s_oled);
    i2c_device_config_t dc={.dev_addr_length=I2C_ADDR_BIT_LEN_7,.device_address=0x3C,.scl_speed_hz=100000};i2c_master_bus_add_device(s_bus,&dc,&s_oled);s_sent_valid=false;}
static void oled_tx(const uint8_t *b,int n){if(i2c_master_transmit(s_oled,b,n,100)!=ESP_OK&&s_fast){oled_slow();i2c_master_transmit(s_oled,b,n,100);}}
bool oled_fast(void){return s_fast;}
static void oled_cmds(const uint8_t *c, int n){uint8_t b[32];b[0]=0x00;memcpy(b+1,c,n);oled_tx(b,n+1);}
static void oled_init(void){
    i2c_master_bus_config_t bc={.i2c_port=0,.sda_io_num=PIN_SDA,.scl_io_num=PIN_SCL,.clk_source=I2C_CLK_SRC_DEFAULT,.glitch_ignore_cnt=7,.flags.enable_internal_pullup=true};
    i2c_new_master_bus(&bc,&s_bus);
    i2c_device_config_t dc={.dev_addr_length=I2C_ADDR_BIT_LEN_7,.device_address=0x3C,.scl_speed_hz=400000};
    i2c_master_bus_add_device(s_bus,&dc,&s_oled);
    static const uint8_t init[]={0xAE,0xA8,0x3F,0xD3,0x00,0x40,0xA1,0xC8,0xD5,0x80,0xDA,0x12,0x81,0xFF,0xA4,0xDB,0x40,0x20,0x02,0x00,0x10,0x8D,0x14,0x2E,0xA6,0xAF};
    oled_cmds(init,sizeof init);
}
void oled_contrast(uint8_t c){uint8_t m[2]={0x81,c};oled_cmds(m,2);}
void oled_power(bool on){uint8_t m[1]={on?0xAF:0xAE};oled_cmds(m,1);}
void oled_flush(const uint8_t fb[1024]){
    for(int p=0;p<8;p++){
        const uint8_t *row=fb+p*128;
        if(s_sent_valid&&!memcmp(row,s_sent+p*128,128))continue;   // only pages that changed
        uint8_t pos[3]={(uint8_t)(0xB0|p),0x02,0x10};                // SH1106: columns start at 2
        oled_cmds(pos,3);
        uint8_t d[129];d[0]=0x40;memcpy(d+1,row,128);oled_tx(d,129);
        memcpy(s_sent+p*128,row,128);
    }
    s_sent_valid=true;
}

// ---------------- buttons (active low, like the POOM's button driver)
static const int BTN_PINS[6]={PIN_UP,PIN_DOWN,PIN_LEFT,PIN_RIGHT,PIN_A,PIN_B};
uint8_t buttons(void){uint8_t m=0;for(int i=0;i<6;i++)if(!gpio_get_level(BTN_PINS[i]))m|=1<<i;return m;}

// ---------------- the 9 lights (WS2812, GRB)
static rmt_channel_handle_t s_rmt;static rmt_encoder_handle_t s_enc;
static void leds_init(void){
    rmt_tx_channel_config_t tc={.gpio_num=PIN_LEDS,.clk_src=RMT_CLK_SRC_DEFAULT,.resolution_hz=10000000,.mem_block_symbols=48,.trans_queue_depth=2};
    rmt_new_tx_channel(&tc,&s_rmt);
    rmt_bytes_encoder_config_t ec={.bit0={.level0=1,.duration0=3,.level1=0,.duration1=9},.bit1={.level0=1,.duration0=9,.level1=0,.duration1=3},.flags.msb_first=1};
    rmt_new_bytes_encoder(&ec,&s_enc);rmt_enable(s_rmt);
}
void leds_show(const uint8_t rgb[NUM_LEDS][3]){
    static uint8_t buf[NUM_LEDS*3];
    if(rmt_tx_wait_all_done(s_rmt,0)!=ESP_OK)return;   // still sending the last frame
    static uint8_t acc[NUM_LEDS][3];
    for(int i=0;i<NUM_LEDS;i++){   // capped at a quarter of full power: less current, less heat near the battery
        uint8_t o[3];for(int c=0;c<3;c++){int v=rgb[i][c]+acc[i][c];o[c]=v>>2;acc[i][c]=v&3;}   // the quarter left over carries to the next update, so dim fades are smooth
        buf[i*3]=o[1];buf[i*3+1]=o[0];buf[i*3+2]=o[2];
    }
    static uint8_t sent[NUM_LEDS*3];static bool have;
    if(have&&!memcmp(sent,buf,sizeof buf))return;   // the same colours as last time: nothing to send
    memcpy(sent,buf,sizeof buf);have=true;
    rmt_transmit_config_t t={.loop_count=0};rmt_transmit(s_rmt,s_enc,buf,sizeof buf,&t);
}

// ---------------- buzzer
static int64_t s_tone_end;static esp_timer_handle_t s_tone_t;
static void quiet(void){ledc_set_duty(LEDC_LOW_SPEED_MODE,LEDC_CHANNEL_0,0);ledc_update_duty(LEDC_LOW_SPEED_MODE,LEDC_CHANNEL_0);}
static void tone_off(void *a){s_tone_end=0;quiet();}   // its own timer ends every note on time, even if the app is busy (joining Wi-Fi, say)
static void buzzer_init(void){
    ledc_timer_config_t t={.speed_mode=LEDC_LOW_SPEED_MODE,.timer_num=LEDC_TIMER_0,.duty_resolution=LEDC_TIMER_10_BIT,.freq_hz=2000,.clk_cfg=LEDC_AUTO_CLK};ledc_timer_config(&t);
    ledc_channel_config_t c={.gpio_num=PIN_BUZZER,.speed_mode=LEDC_LOW_SPEED_MODE,.channel=LEDC_CHANNEL_0,.timer_sel=LEDC_TIMER_0,.duty=0};ledc_channel_config(&c);
    esp_timer_create_args_t ta={.callback=tone_off,.name="tone"};esp_timer_create(&ta,&s_tone_t);
}
void tone(int hz,int ms){
    if(s_tone_t)esp_timer_stop(s_tone_t);
    if(hz<=0){s_tone_end=0;quiet();return;}
    ledc_set_freq(LEDC_LOW_SPEED_MODE,LEDC_TIMER_0,hz);ledc_set_duty(LEDC_LOW_SPEED_MODE,LEDC_CHANNEL_0,176);ledc_update_duty(LEDC_LOW_SPEED_MODE,LEDC_CHANNEL_0);   // 176 of 1024: a notch quieter than before
    s_tone_end=esp_timer_get_time()+ms*1000LL;if(s_tone_t)esp_timer_start_once(s_tone_t,ms*1000ULL);
}
void tone_hold(int ms){s_tone_end=esp_timer_get_time()+ms*1000LL;if(s_tone_t){esp_timer_stop(s_tone_t);esp_timer_start_once(s_tone_t,ms*1000ULL);}}
void buzzer_tick(void){if(s_tone_end&&esp_timer_get_time()>s_tone_end){s_tone_end=0;tone(0,0);}}

// ---------------- the motion chip (LSM6DS3, on the same two wires): only which way up the POOM is held
#define IMU_ADDR 0x6B
static i2c_master_dev_handle_t s_imu;static bool s_imu_ok;
static bool imu_w(uint8_t r,uint8_t v){uint8_t b[2]={r,v};return i2c_master_transmit(s_imu,b,2,50)==ESP_OK;}
static bool imu_r(uint8_t r,uint8_t *o,int n){return i2c_master_transmit_receive(s_imu,&r,1,o,n,50)==ESP_OK;}
bool imu_init(void){
    i2c_device_config_t dc={.dev_addr_length=I2C_ADDR_BIT_LEN_7,.device_address=IMU_ADDR,.scl_speed_hz=400000};
    if(i2c_master_bus_add_device(s_bus,&dc,&s_imu)!=ESP_OK)return false;
    uint8_t v=0;bool ok=imu_w(0x01,0x00)&&imu_w(0x12,0x01);   // normal registers, then a reset (other apps leave it in all sorts of states)
    for(int i=0;ok&&i<25;i++){vTaskDelay(pdMS_TO_TICKS(2));ok=imu_r(0x12,&v,1);if(ok&&!(v&1))break;}
    ok=ok&&imu_r(0x0F,&v,1)&&v==0x6A;
    ok=ok&&imu_w(0x0A,0x00)&&imu_w(0x12,0x44)&&imu_w(0x11,0x00)&&imu_w(0x10,0x40);   // no store, whole readings, turning sensor off, movement 104 a second up to 2 g
    s_imu_ok=ok;return ok;}
bool imu_read(float a[3]){if(!s_imu_ok)return false;int16_t r[3];if(!imu_r(0x28,(uint8_t*)r,6))return false;for(int i=0;i<3;i++)a[i]=r[i]*0.061f;return true;}   // in thousandths of g
void hw_init(void){
    gpio_config_t g={.mode=GPIO_MODE_INPUT,.pull_up_en=GPIO_PULLUP_ENABLE};
    for(int i=0;i<6;i++){g.pin_bit_mask=1ULL<<BTN_PINS[i];gpio_config(&g);}
    oled_init();leds_init();buzzer_init();i2c_use_bus(s_bus);   // the NFC chip is on the same two wires as the screen
}

