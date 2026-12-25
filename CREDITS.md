# Credits

**PASSPORT PIXELS** by Jay Chugstein.

This app stands on other people's work. Thank you.

## Inside the app

| Part | By | Licence | Where |
| --- | --- | --- | --- |
| RFAL (NFC library and ST25R3916 driver), as packaged for the POOM in the [POOM firmware](https://github.com/The-POOM/the_poom)'s `nfcal` component | STMicroelectronics; packaging by THE POOM | ST's licence, stated at the top of each file (for use with ST's NFC chips, like the POOM's ST25R3916) | `components.zip`, `nfcal` |
| [OpenJPEG](https://github.com/uclouvain/openjpeg) 2.5.4, the JPEG 2000 decoder | the OpenJPEG authors (Université catholique de Louvain and others) | [BSD-2-Clause](licences/openjpeg.txt) | `components.zip`, `openjpeg` (the decoder only; it wipes memory as it frees it) |
| [stb_image](https://github.com/nothings/stb), the JPEG decoder | Sean Barrett | [MIT or public domain](licences/stb.txt) | `components.zip`, `stb` |
| [Mbed TLS](https://github.com/Mbed-TLS/mbedtls), for AES, the elliptic curves in PACE and checking the signature | Mbed TLS contributors, via ESP-IDF | Apache-2.0 | part of ESP-IDF |
| [ESP-IDF](https://github.com/espressif/esp-idf), with FreeRTOS | Espressif Systems | Apache-2.0 (FreeRTOS: MIT) | the framework the app is built with |
| [POOM firmware](https://github.com/The-POOM/the_poom) | THE POOM | MIT | the pin map, screen setup, the I2C bus's behaviour (copied in `components.zip`, `i2c`) and the Left + A + B exit watcher's memory area |
| **Jersey 10** lettering | The Soft Type Project Authors, [soft-type-jersey](https://github.com/scfried/soft-type-jersey) | [SIL Open Font License 1.1](licences/OFL.txt) | `main/fonts.h` |
| **Tiny5** lettering, with w, W and % redrawn to read clearly on the POOM | The Tiny5 Project Authors, [font_tiny5](https://github.com/Gissio/font_tiny5) | [SIL Open Font License 1.1](licences/OFL.txt) | `main/fonts.h` |
| Flag colours for the lights, worked out from the [flag-icons](https://github.com/lipis/flag-icons) drawings | Panayiotis Lipiridis and contributors | [MIT](licences/flag-icons.txt) | `main/flags.h` (colours only; no drawings are included) |
| Country names, from the ISO 3166 list in [iso-codes](https://salsa.debian.org/iso-codes-team/iso-codes) via [pycountry](https://github.com/pycountry/pycountry), shortened, with the extra codes from ICAO Doc 9303 part 3 | the iso-codes and pycountry teams | names only, no code used | `main/countries.h` |

Everything else (reading the chip, BAC, PACE, Secure Messaging, the chip check, the pictures and the screens) was written for this app, and is under the MIT licence in [LICENSE](LICENSE).

## What it follows and learned from

- **ICAO Doc 9303**, Machine Readable Travel Documents, parts 3, 10 and 11, by the International Civil Aviation Organization: the standard every e-passport follows. The test `test/t_icao.c` uses the worked BAC example from part 11.
- **BSI TR-03110**, by Germany's Federal Office for Information Security: the background to PACE.
- **"eMRTD data quirks"**, in the aves-tech-notes at wf.lavatech.top: notes on real passports that don't quite follow the standard. Because of it, the chip check handles US passports' signed data and the app reads Belgian and French passports' dates.
- **[NFCPassportReader](https://github.com/AndyQ/NFCPassportReader)** by AndyQ (MIT): its reported problems with real passports showed what to guard against. None of its code is used.

## Tests

The pretend chip in `test/chip/chip.py` uses [PyCryptodome](https://github.com/Legrandin/pycryptodome) (BSD-2-Clause and public domain), [python-ecdsa](https://github.com/tlsfuzzer/python-ecdsa) (MIT), [cryptography](https://github.com/pyca/cryptography) (Apache-2.0 or BSD-3-Clause), [asn1crypto](https://github.com/wbond/asn1crypto) (MIT) and [Pillow](https://github.com/python-pillow/Pillow) (MIT-CMU). They aren't part of the app.

## Font licence

Jersey 10: Copyright 2023 The Soft Type Project Authors (https://github.com/scfried/soft-type-jersey). Tiny5: Copyright 2026 The Tiny5 Project Authors (https://github.com/Gissio/font_tiny5). Both are under the SIL Open Font License 1.1, in full in [licences/OFL.txt](licences/OFL.txt).
