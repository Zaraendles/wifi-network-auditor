# Wi-Fi & Network Auditor

A real, usable security-testing tool for **your own network** — built for
Termux on Android, pure Python standard library, no root, no pip installs.

> ⚠️ **Authorized testing only.** This tool scans only private/local
> networks. Public IP targets are refused in code. Only test networks
> and devices you own or have permission to test.

## Features

- **Wi-Fi scan** — SSID, BSSID, signal (dBm), channel/frequency,
  encryption; flags open networks, WEP, WPA1, TKIP and WPS.
- **Device discovery** — finds alive devices on your own subnet and
  their open common ports.
- **Port scanner** — one private/loopback target, common ports or a
  custom range, with banner grabbing and risky-port warnings.
- **Security report** — score out of 100, findings, and plain fixes
  (router password, WPS off, WPA3/WPA2-AES, firmware, guest network).
- **Web UI** — local dashboard at http://127.0.0.1:8965/

No deauth, no handshake capture, no password cracking. Auditor only.

## Install (Termux)

```bash
pkg install python
# For Wi-Fi scanning also:
pkg install termux-api
# …and install the Termux:API app (F-Droid / Play Store),
# then grant it location permission.
```

On Linux, Wi-Fi scanning uses `nmcli` or `iwlist` if present.

## Run

```bash
python auditor.py wifi            # scan nearby Wi-Fi + weak flags
python auditor.py scan            # devices on your own subnet
python auditor.py ports 192.168.1.1          # common ports
python auditor.py ports 192.168.1.1 1-1024   # custom range
python auditor.py report          # score + findings + fixes
python auditor.py serve           # web UI on 127.0.0.1:8965
```

## Tests

```bash
python test_auditor.py
```

Covers target validation (public IPs refused), encryption flagging,
report scoring, and a live localhost port scan.
