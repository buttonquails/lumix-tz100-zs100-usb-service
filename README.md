# Lumix ZS100 / TZ100 firmware key recovery

Dec 14, 2026 · [buttonquails](https://github.com/buttonquails)

**Disclaimer:** For research on your own hardware. Not affiliated with or endorsed by Panasonic. Use at your own risk.

I pulled the AES firmware key for the Lumix ZS100 / TZ100 (Ver. 1.2) out of the camera's RAM over USB, using read commands only. It decrypts the whole update file, and every part matches Panasonic's own checksums. The key isn't published.

| Item | Value |
| --- | --- |
| Camera | ZS100 / TZ100 / TZ101 / TZ110 / ZS110 (same firmware) |
| Firmware | Ver. 1.2, SHA-256 `17a5b903ecd7d67f8e85bdeb85ab7f1a216ce6650bd09e70524b48413e5cac90` |
| Cipher | 5-round AES-128-CBC |
| Key fingerprint (SHA-256) | `499758f7a708f7986ac3bd180ac5d9a9363f0216df99ed0886ce94f7b203f362` |
| Previously published | Nothing found as of 14 December 2026 |

## How it works

In factory test mode the camera exposes a service USB device (04DA:2370) that can read RAM. The firmware sits decrypted in RAM, so I dumped 8 MiB and tried every 16 bytes as the key. One worked, at 0x807A619C. Two parts of the update file hold the same data, so the right key is the one that decrypts both to the same thing.

## Reproduce

You need Windows, Python 3.12, Zadig and a micro-USB data cable. Run everything from `tools/`.

1. Download firmware Ver. 1.2 from [Panasonic](https://av.jpn.support.panasonic.com/support/global/cs/dsc/download/TZ100_TZ101_TZ110_ZS100_ZS110/index.html) and put `ZS100V12.bin` in `tools/`.
2. Enter test mode: dial on P, hold DISP + AF/AE LOCK + Right and power on, press Playback, then hold AF/AE LOCK + Up and power off. A yellow triangle appears at startup.
3. In Zadig, install WinUSB for 04DA:2370, then run `py -m pip install pyusb libusb-package`.
4. `py -3.12 zs100_probe.py dump 0x80000000 8192 ram_80000000.bin --send` (tap the screen every 2 minutes so it doesn't sleep).
5. On Linux, macOS or WSL: `gcc -O3 -o keyscan keyscan.c`, then `python3 zs100_keys.py scan ZS100V12.bin ram_80000000.bin 0x80000000`.
6. `python3 zs100_keys.py decrypt ZS100V12.bin <key> out/` should report 22/22 verified.

To leave test mode: dial on P, hold MENU/SET + Right and power off, then press DISP, Right, Right. This resets your settings.

## Notes

- The probe only reads, and refuses addresses known to freeze Lumix cameras. If it freezes anyway, pull the battery.
- The firmware, key and RAM dumps aren't published.
- Only tested on firmware 1.2. The update is signed, so this doesn't enable custom firmware.

## Credits

Builds on [flickering-star](https://github.com/flickering-star/lumix-firmware-research), [gavenomix](https://github.com/gavenomix/lumix-gx8-usb-service) (GX8), [HNGSeries](https://github.com/HNGSeries/lumix-g97-reverse), [HBHManagement](https://github.com/HBHManagement/lumix-g81-volatile-ram-unlock) and [iampaulc](https://github.com/iampaulc/lumix-tz100-firmware-tools). Test-mode steps from [this guide](https://iuseful.com/panasonic-tz100-change-30-60fps-increase-4k-recording-time/). Firmware from [Panasonic](https://av.jpn.support.panasonic.com/support/global/cs/dsc/download/TZ100_TZ101_TZ110_ZS100_ZS110/index.html).
