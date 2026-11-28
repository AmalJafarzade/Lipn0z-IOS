# Lipn0z

**palera1n fork with auto-DFU, purple TUI, and full Lipn0z branding**

> Educational/pentest jailbreak tool for checkm8-vulnerable iOS devices (A8–A11, iOS 15.0+)

![License](https://img.shields.io/badge/license-MIT-purple)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-blue)

## Features

- **Auto-DFU mode** (`-A` flag) — skips manual "Press Enter" prompt, auto-starts DFU countdown
- **Extended timeout** — download-mode timeout patched from 20s to 60s (critical for A11)
- **Purple/magenta TUI** — custom themed terminal interface with Lipn0z branding
- **On-device branding** — Lipn0z loader app with custom purple icon on the jailbroken device
- **Passcode bypass** — `PALERA1N_BYPASS_PASSCODE_CHECK=1` env var works in both CLI and TUI modes
- **Clean logs** — checkra1n output redirected to log file, keeps terminal/TUI clean

## Supported Devices

| Chip | Devices | Notes |
|------|---------|-------|
| A8 | iPhone 6, iPad mini 4 | |
| A8X | iPad Air 2 | |
| A9 | iPhone 6s/SE, iPad (2017) | |
| A9X | iPad Pro (1st gen) | |
| A10 | iPhone 7, iPad (6th/7th gen) | |
| A10X | iPad Pro (2nd gen), Apple TV 4K | |
| A11 | iPhone 8/X | USB-A cable recommended, Linux preferred |

**iOS 15.0 – 17.x** supported (semi-tethered)

## Quick Start

### macOS

```bash
# Install dependencies
brew install libimobiledevice libirecovery usbmuxd libplist mbedtls readline openssl

# Build
cd src
make TARGET_OS=Darwin TUI=1

# Run (A11 devices need passcode bypass)
sudo PALERA1N_BYPASS_PASSCODE_CHECK=1 ./lipn0z -A
```

### Linux (recommended for A11)

```bash
# Install dependencies (Ubuntu/Debian)
sudo apt install libimobiledevice-dev libirecovery-dev usbmuxd libplist-dev \
  libmbedtls-dev libreadline-dev libusb-1.0-0-dev

# Build
cd src
make TARGET_OS=Linux TUI=1

# Run
sudo ./lipn0z -A
```

## Usage

```
Lipn0z (based on palera1n)

Usage: lipn0z [-AdDEfhlnOpRsSvV] [-e boot-args] [-k pongo] [-o overlay] [-r ramdisk] [-K kpf]

Options:
  -A, --auto-dfu          Auto-DFU mode (skip Enter prompt, auto-countdown)
  -d, --demote            Set nonce and demote device
  -D, --dfuhelper-only    Exit after entering DFU
  -e, --boot-args <args>  XNU boot arguments
  -E, --enter-recovery    Enter recovery mode
  -f, --fakefs            Boot with fakefs (rootful)
  -h, --help              Show help
  -k, --override-pongo    Override PongoOS image
  -K, --override-kpf      Override KPF
  -l, --rootless           Boot rootless (default)
  -n, --no-colors          Disable colors
  -o, --override-overlay   Override overlay
  -O, --device-info        Print device info and exit
  -p, --pongo-exit         Exit after PongoOS
  -r, --override-ramdisk   Override ramdisk
  -R, --reboot-device      Reboot device
  -s, --safe-mode           Enable safe mode
  -S, --no-install          Skip bootstrap install
  -v, --verbose             Increase verbosity (use -v -v for more)
  -V, --version             Print version
  --cli                     Force CLI mode (disable TUI)
  --tui                     Force TUI mode
```

## A11 Notes (iPhone 8/X)

A11 devices on iOS 16+ have SEP passcode restrictions:

- **Must factory reset** before jailbreaking
- **Never set a passcode** after reset
- Use `PALERA1N_BYPASS_PASSCODE_CHECK=1` if the check fires incorrectly
- **USB-A cable strongly recommended** on macOS (USB-C has timing issues)
- **Linux is more reliable** for A11 due to libusb vs IOKit differences

## Troubleshooting

### Exploit timeout on macOS
```
Timed out waiting for download mode (error code: -status_exploit_timeout_error)
```
- Use a **USB-A to Lightning** cable (not USB-C)
- Try a different USB port
- Lipn0z has 60s timeout (checkra1n default is 20s)
- If still failing, **use Linux**

### Device stuck after failed exploit
Force restart: **Volume Up** (tap) → **Volume Down** (tap) → **Side button** (hold until Apple logo)

### Check exploit logs
```bash
cat /tmp/lipn0z_checkra1n.log
```

## Credits

- **Lipn0z fork** by godfuzzer (educational/pentest fork)
- **palera1n** by Nick Chan, Ploosh, Khcrysalis, Mineek, staturnz, kok3shidoll, HAHALOSAH
- **checkra1n** team (Siguza, axi0mx, littlelailo et al.)
- **Procursus** Team (Hayden Seay, Cameron Katri, Keto et al.)
- Based on the checkm8 bootrom exploit

## License

This project is for **educational and authorized security testing purposes only**. Use responsibly.

Based on palera1n, licensed under MIT.
