# PASSPORT PIXELS

<p align="center">
  <img src="pictures/title.gif" alt="PASSPORT PIXELS title screen on a real POOM, with its lights glowing blue">
</p>

**A novelty app for the [POOM](https://github.com/The-POOM/the_poom).** Hold your own passport, type the details from its photo page, lay the POOM on it, and the POOM shows the photo stored on the passport's chip as a pixel portrait, with the name and details next to it.

It only shows what's already printed in the passport you're holding literally in your hand. Nothing is saved, nothing is sent anywhere, no Wi-Fi is used, and nothing on the passport is changed.

<p align="center">
  <a href="https://jaychugstein.github.io/POOM-Apps/#PassportPixels"><img src="https://raw.githubusercontent.com/jaychugstein/POOM-Apps/main/images/install.png" alt="Install on your POOM" width="200"></a>
</p>

<p align="center">
  <img src="pictures/on-my-poom.jpg" alt="PASSPORT PIXELS showing a passport photo and name on the POOM" width="600">
</p>

## What it does

- **The photo:** reads the face photo from the passport's chip (JPEG or JPEG 2000) and turns it into a 1-bit pixel portrait.
- **Turn it on its side:** hold the POOM like a phone and the photo fills the whole screen.
- **The details:** press right to go through the pages: Passport, You, Issued, the Signature (if the chip has one) and Chip check, then back to the photo.
- **Chip check:** checks the files against the government's digital signature in the chip, so you can see they haven't been changed.
- **Flag lights:** the POOM's lights glow in the colours of the country that issued the passport.
- **Both locks:** opens passports that use BAC and the newer lock, PACE.

<p align="center">
  <img src="pictures/side-by-side.jpg" alt="The photo printed in a passport, next to the same photo on the POOM turned on its side" width="600">
</p>

<p align="center"><i>The photo in my passport, and the same photo read from its chip on the POOM turned on its side.</i></p>

### The screens

<p align="center">
  <img src="pictures/screens.png" alt="Title, privacy, typing the details, scanning, reading and developing screens" width="900">
</p>

The pages after the photo (details crossed out):

<p align="center">
  <img src="pictures/pages.png" alt="The photo page and the Passport, You, Issued, Signature and Chip check pages, with details crossed out" width="900">
</p>

## How to use it

1. Install it. [Here's how](#put-it-on-your-poom).
2. Press **A** on the title, then read the two screens about what the app is and your privacy.
3. Type the **passport number** with the arrows and **A**, then the **birth date** and **expiry date** (up and down change a number, left and right move between day, month and year).
4. Lay the POOM flat on the passport and slide it slowly over the covers until it finds the chip. Hold still while it reads.
5. The photo develops, then shows with the name. Press **right** (or **A**) for the other pages. Turn the POOM on its side for the full-screen photo.
6. Press **B** when you're done, then **A** to wipe everything.

## Put it on your POOM

<p align="center">
  <a href="https://jaychugstein.github.io/POOM-Apps/#PassportPixels"><img src="https://jaychugstein.github.io/POOM-Apps/images/install.png" alt="Install on your POOM" width="200"></a>
</p>

1. Open **[the install page](https://jaychugstein.github.io/POOM-Apps/#PassportPixels)** in **Chrome or Edge** on a computer.
2. Switch your POOM off and plug it in, using its right-side port. Hold **A** while you switch it on.
3. Click **Install** under PASSPORT PIXELS, and pick **USB JTAG/serial debug unit**.
4. Switch the POOM off and on. PASSPORT PIXELS starts.

To open it again later: **THE GAMER**, then **GAME SLOT**, then **PLAY CURRENT GAME**. Your POOM needs firmware 1.0.19 or newer.

**To keep it on your SD card**, click **Put it on my SD card** on the install page instead. It goes in the **JC Collection** folder. Then open **THE GAMER**, **GAME SLOT**, **LOAD NEW BIN**, then **JC Collection**, and pick it.

**Got an SD card reader?** [Download PassportPixels.bin](https://github.com/jaychugstein/POOM-Apps/raw/main/apps/PassportPixels.bin) and copy it into the card's `apps` folder, then open **THE GAMER**, **GAME SLOT**, **LOAD NEW BIN** and pick it.

## Is this safe?

Yes. This is plain NFC, the same short-range radio as a tap-to-pay card, and it can only read what the passport itself agrees to show.

**It can't read anyone's passport from a distance.** The chip has no battery: it only wakes up when the POOM is lying right on it, a few centimetres away at most. Even then the chip stays locked until it's given the passport number, birth date and expiry date printed on its own photo page. So you need the passport open in your hand to use it at all. Walking past someone, or holding the POOM near a closed passport in a bag, gets nothing.

**It only reads.** Passport chips are written once, when the passport is made, and locked for good. No app can change, erase or add anything on them, and this one never tries. It only sends the "read" commands from the passport standard.

**Nothing is kept or sent.**
- What you type and what the chip gives back stay in the POOM's memory (RAM) only, and only while the app is open.
- Nothing is written to the SD card, the POOM's flash memory or any log, and nothing is printed to the USB port.
- Wi-Fi and Bluetooth are never switched on: they aren't even built into the app.
- Everything is wiped when you press B and A, when you leave the app, when the POOM goes back to its menu, and after 5 minutes left alone. Turning the POOM off wipes it too.

**What it never reveals:** anything that isn't already printed in the passport. It doesn't read fingerprints or iris data (those chips refuse anyone but border officials), it doesn't look anything up online, and it doesn't keep a copy of anything it showed.

## How it works

This follows ICAO Doc 9303, the international standard every e-passport uses.

1. **Finding the chip:** the POOM's NFC chip (an ST25R3916) looks for a card that speaks ISO 14443-4, which is how passport chips talk.
2. **Unlocking:** the passport number, birth date and expiry date, with their check digits, make a key. The app tries PACE first if the chip offers it, and BAC if not. Both prove that the reader knows the printed details without ever sending them, and both set up an encrypted link (Secure Messaging, with 3DES or AES) for everything after.
3. **Reading:** over that encrypted link it reads the chip's files: the list of files (EF.COM), the printed details (DG1), the face photo (DG2), and, when the chip has them, the signature (DG7), extra personal details (DG11) and extra document details (DG12).
4. **Checking:** it reads the Document Security Object (EF.SOD). That holds a hash of every file, signed by the passport office's certificate, which is in the chip too. The app checks every file it read against its hash, checks the hashes against the signature, and checks the signature against that certificate. The POOM doesn't hold every country's master key, so it can't check the certificate itself: the Chip check page says so.
5. **Developing:** the photo is decoded, cropped to a portrait, evened out and sharpened, then dithered into pixels (Atkinson dithering, which keeps faces clear at this size).

## Build it yourself

You need [ESP-IDF](https://github.com/espressif/esp-idf) 6.1 for the ESP32-C5.

1. Unzip `components.zip` here, so there's a `components` folder next to `main`.
2. Run `idf.py build`.
3. The app is `build/passport_pixels.bin`. It goes in the POOM's game slot. The [install page](https://jaychugstein.github.io/POOM-Apps/) does that for you.

The `test` folder has a pretend passport chip (`test/chip/chip.py`), written separately with its own encryption code. It does BAC, PACE in all 24 kinds this app handles, AES and 3DES Secure Messaging and a signed EF.SOD, so the reading code can be checked on a computer. `test/t_icao.c` checks BAC against the worked example in ICAO Doc 9303 part 11.

## Credits

Made by Jay Chugstein. See [CREDITS.md](CREDITS.md) for everything this app builds on.

## Licence

MIT. See [LICENSE](LICENSE). The parts by others keep their own licences, listed in [CREDITS.md](CREDITS.md).
