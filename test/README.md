# Tests

These run on a computer, not on the POOM.

- `t_icao.c` checks BAC and Secure Messaging against the worked example in ICAO Doc 9303 part 11, appendix D. Build it with `main/mrtd.c`, `main/des.c`, `main/sha1.c` and `main/cryp.c` and Mbed TLS 4.1, with `-DHOST`.
- `chip/chip.py` is a pretend passport chip, written separately from the app with its own encryption code (PyCryptodome, python-ecdsa, cryptography and asn1crypto). It answers one command per line, in hex, on its standard input. Its options set the lock (`mode=bac`, `pace` or `baconly`), the PACE kind (`cipher=1` to `4`, `param=12`, `13` or `15` to `18`), the signature (`sig=rsa`, `pss`, `ecdsa` or `ecdsa-p256`), a changed file or signature (`tamper=dg1` or `sig`), and the quirks of real passports (`ber=1`, `bcd=1`).
- `chip/t_chip.c` runs the app's whole reading code (`main/pass.c` and the files it uses) against the pretend chip and prints what it read and what the chip check found. Give it a JPEG or JPEG 2000 picture to use as the photo, then any chip options.

The test pictures used for the screens in the README are a drawing, not a real person.
