# Tools

| File | Where it runs | What it does |
| --- | --- | --- |
| `zs100_probe.py` | Windows PC with the camera in test mode | Read-only service-USB probe: `check`, `ping`, `peek`, `scout`, `dump` |
| `zs100_keys.py` | Any PC with Python 3 and gcc | `match`, `scan`, `decrypt` against the update file |
| `aes5.py` | (library) | 5-round AES-128-CBC; `python3 aes5.py` runs the self-tests |
| `keyscan.c` | (used by `zs100_keys.py scan`) | Fast key search over a RAM dump |
| `aes5dec.c` | Optional | Fast decryption of one component |

Build the C helpers once, in this folder:

    gcc -O3 -o keyscan keyscan.c
    gcc -O3 -o aes5dec aes5dec.c

On Windows, run the offline tools under WSL, or use any Linux or macOS machine.
The probe needs `py -m pip install pyusb libusb-package` and the WinUSB driver
bound to 04DA:2370 with Zadig. It is a dry run unless you add `--send`.
