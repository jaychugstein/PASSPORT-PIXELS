// Passport Pixels: POOM hardware (pins from the POOM's bsp_pong.h, ESP32-C5)
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define PIN_SDA     0
#define PIN_SCL     1
#define PIN_LEDS    27
#define PIN_A       28   // select
#define PIN_B       9    // back
#define PIN_LEFT    3
#define PIN_RIGHT   23
#define PIN_UP      7
#define PIN_DOWN    24
#define PIN_BUZZER  26
#define NUM_LEDS    9

enum { K_U=1, K_D=2, K_L=4, K_R=8, K_A=16, K_B=32 };

void hw_init(void);
void oled_flush(const uint8_t fb[1024]);       // 128x64 in SH1106 page order: fb[page*128+x], bit = y&7
void oled_contrast(uint8_t c);
void oled_power(bool on);                       // screen on or off (it remembers what it shows)
uint8_t buttons(void);                         // bitmask of buttons held right now
void leds_show(const uint8_t rgb[NUM_LEDS][3]); // brightness capped inside at a quarter of full power
void tone(int hz, int ms);                     // non-blocking short beep (0 = silence)
void tone_hold(int ms);                         // keep the current note going
bool oled_fast(void);                           // screen bus still at 400 kHz
void buzzer_tick(void);                        // call every frame to end beeps
bool imu_init(void);           // the motion chip, for which way up the POOM is held
bool imu_read(float a[3]);     // movement in thousandths of g
