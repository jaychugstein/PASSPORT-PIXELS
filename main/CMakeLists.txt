idf_component_register(SRCS "app.c" "gfx.c" "hw.c" "nfc.c" "mrtd.c" "des.c" "sha1.c" "img.c" "pass.c" "pace.c" "sod.c" "lds.c" "cryp.c"
                       INCLUDE_DIRS "."
                       REQUIRES esp_driver_i2c esp_driver_gpio esp_driver_rmt esp_driver_ledc esp_timer heap esp_hw_support
                                nfcal i2c openjpeg stb mbedtls)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-misleading-indentation -Wno-format-truncation -Wno-error=unused-const-variable)
set_source_files_properties(img.c PROPERTIES COMPILE_OPTIONS "-O2;-Wno-unused-function;-Wno-unused-but-set-variable")
