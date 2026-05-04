# Simple WiFi Scanner

Passive 5 GHz Wi-Fi spectrum analyzer. Puts up to two adapters into monitor mode and sweeps 5 GHz channels, showing per-channel RSSI and packet counts in a live terminal table.

Tested with RTL8812AU, RTL8812EU2, RTL8733BU. Supports up to two Wi-Fi adapters simultaneously.

> The script auto-detects adapters whose interface names are **10+ characters long** (e.g. `wlx001122334455`). Short names like `wlan0` are ignored.

---

## Requirements

**System packages**
```
sudo apt install iw wireless-tools
```

**Python packages**
```
pip install scapy rich
```

---

## Usage

```
sudo python3 spec.py [start_channel [end_channel [bw]]]
```

| Argument        | Description                                                              |
|-----------------|--------------------------------------------------------------------------|
| `start_channel` | First channel to scan. Snaps to nearest smaller real channel if not exact. |
| `end_channel`   | Last channel to scan. Snaps to nearest larger real channel if not exact.  |
| `bw`            | Channel bandwidth in MHz: `20` or `40` (default: `40`).                  |

**Examples**

```bash
# Full 5 GHz range, 40 MHz bandwidth
sudo python3 spec.py

# Channels 100 through maximum, 40 MHz bandwidth
sudo python3 spec.py 100

# Channels 100–136, 40 MHz bandwidth
sudo python3 spec.py 100 136

# Channels 100–136, 20 MHz bandwidth
sudo python3 spec.py 100 136 20
```

**Runtime keys**

| Key     | Action                                    |
|---------|-------------------------------------------|
| `Space` | Toggle bandwidth between HT20 and HT40+  |
| `Ctrl+C`| Exit                                      |

**Display columns**

| Column    | Description                                                                 |
|-----------|-----------------------------------------------------------------------------|
| Channel   | Channel number. Highlighted = currently tuned. Green = no traffic seen yet. |
| Freq      | Center frequency in MHz.                                                    |
| Pkts      | Packets captured during the last dwell window on this channel.              |
| Avg RSSI  | Average signal level in dBm. Red > −60, yellow > −75, white ≤ −75.         |
| Activity  | Bar chart scaled to packet rate.                                            |

---

## Pre-built binary

Download `build/wifiscan` and run directly (no Python required):

```bash
sudo ./build/wifiscan [start_channel [end_channel [bw]]]
```

---

# 8812EU2 Built-in Radio Scanner

Hardware-level RF scanner using the RTL8812EU2 chip's built-in scanning capability.

```bash
sudo python3 8812eu.py
```
