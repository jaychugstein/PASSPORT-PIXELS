# Changes

## 1.0 (December 25, 2026)

The first release.

- Reads the face photo, the printed details, and, when the chip has them, the signature and extra details from an e-passport's chip, after you type the passport number, birth date and expiry date.
- Unlocks passports with BAC and with the newer PACE (elliptic curves P-256, P-384, P-521 and Brainpool 256, 384 and 512, with 3DES or AES).
- Chip check: compares every file read with the government's signed hashes, checks the signature, and says which country's certificate signed it.
- The photo as a dithered pixel portrait, with the name and country next to it. Press right for the other pages, round and back to the photo.
- Turn the POOM on its side for a full-screen photo.
- The lights glow in the colours of the issuing country's flag.
- Everything stays in memory only, and is wiped when you're done, when you leave, and after 5 minutes left alone. No Wi-Fi or Bluetooth.
- Handles US passports' signed data and Belgian and French passports' dates, which don't quite follow the standard.
