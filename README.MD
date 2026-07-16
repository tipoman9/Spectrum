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

# Active Two-Adapter Spectrum Analyzer (`spectrum.py`)

Active RF channel quality scanner using one adapter as a transmitter and a second as a receiver. For each channel, it injects a burst of known packets on the Tx adapter and measures RSSI on the Rx adapter, then plots the results in a live-updating matplotlib chart.

```bash
sudo python3 spectrum.py
```

**How it works**

1. Auto-detects two adapters with interface names ≥ 10 characters and assigns one as Tx, one as Rx.
2. Sets both adapters to monitor mode.
3. Queries `iw list` to discover all supported channels and their frequencies.
4. Enters a continuous scan loop: for each channel, both adapters are tuned to that channel, a burst of 10 × 1400-byte packets is injected at MCS0, and RSSI stats are collected by the Rx sniffer thread.
5. After each full sweep, the chart is redrawn.

**Requirements**

```
pip install scapy matplotlib
```

*matplotlib with TkAgg backend is required for the live chart.*

**Display**

| Series | Color | Meaning |
|--------|-------|---------|
| Avg RSSI (known) | Blue | Average RSSI of packets injected by the Tx adapter |
| Max RSSI (unknown) | Orange (dashed) | Highest RSSI seen from ambient/third-party traffic |
| Packet loss | Red dot | Channel where fewer than 10 injected packets were received |

Press `Ctrl+C` to exit.

**Key parameters** (top of `spectrum.py`)

| Variable | Default | Description |
|----------|---------|-------------|
| `PACKET_COUNT` | `10` | Packets injected per channel per sweep |
| `PACKET_LEN` | `1400` | Payload size in bytes |
| `DELAY_BETWEEN_CHANNELS` | `0.02 s` | Dwell time after injection before reading stats |

---

# 8812EU2 Built-in Radio Scanner

Hardware-level RF scanner using the RTL8812EU2 chip's built-in scanning capability.

```bash
sudo python3 8812eu.py
```
