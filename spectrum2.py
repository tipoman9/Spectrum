import subprocess
import re
import time
from scapy.all import RadioTap, Dot11, sendp, sniff
import threading
import signal
import sys
import numpy as np

from pyqtgraph.Qt import QtWidgets
import pyqtgraph as pg

# ──────────────────────────────────────────────
# WiFi adapter enumeration (unchanged)
# ──────────────────────────────────────────────
def enumerate_long_wifi_adapters():
    result = subprocess.check_output(
        "iwconfig 2>&1 | grep '^[a-zA-Z0-9]' | awk 'length($1) >= 10 {print $1}' | sort",
        shell=True,
        text=True
    )
    adapters = [line.strip() for line in result.strip().splitlines() if line.strip()]
    return adapters

adapters = enumerate_long_wifi_adapters()
if len(adapters) < 2:
    print("ERROR: Less than two wifi adapters found with >=10 character names. Exiting.")
    sys.exit(1)

print("Available wifi adapters (>=10 char names):")
for idx, name in enumerate(adapters):
    print(f"  [{idx}] {name}")

TX_WLAN = adapters[1]
RX_WLAN = adapters[0]
print(f"Using TX_WLAN: {TX_WLAN}, RX_WLAN: {RX_WLAN}")

# ──────────────────────────────────────────────
# Parameters
# ──────────────────────────────────────────────
PACKET_COUNT = 10
PACKET_LEN = 1400
PACKET_PAYLOAD = b'z' * PACKET_LEN
ZZZ_PREFIX = b'z' * 16
DELAY_BETWEEN_CHANNELS = 0.02
REFRESH_INTERVAL = 0.02

# ──────────────────────────────────────────────
# RSSI Stats (unchanged)
# ──────────────────────────────────────────────
class RssiStats:
    def __init__(self):
        self.min_rssi = None
        self.max_rssi = None
        self.total_rssi = 0
        self.packet_count = 0
        self.unknown_count = 0
        self.unknown_max_rssi = None
        self.running = True
        self.lock = threading.Lock()
    def update(self, rssi, known):
        with self.lock:
            if known:
                if self.min_rssi is None or rssi < self.min_rssi:
                    self.min_rssi = rssi
                if self.max_rssi is None or rssi > self.max_rssi:
                    self.max_rssi = rssi
                self.total_rssi += rssi
                self.packet_count += 1
            else:
                self.unknown_count += 1
                if self.unknown_max_rssi is None or rssi > self.unknown_max_rssi:
                    self.unknown_max_rssi = rssi
    def get_stats_and_reset(self):
        with self.lock:
            avg = self.total_rssi / self.packet_count if self.packet_count > 0 else None
            stats = {
                'matching_packets': self.packet_count,
                'min_rssi': self.min_rssi,
                'max_rssi': self.max_rssi,
                'avg_rssi': avg,
                'unknown_packets': self.unknown_count,
                'unknown_max_rssi': self.unknown_max_rssi,
            }
            self.min_rssi = None
            self.max_rssi = None
            self.total_rssi = 0
            self.packet_count = 0
            self.unknown_count = 0
            self.unknown_max_rssi = None
            return stats

# ──────────────────────────────────────────────
# Helper functions (unchanged)
# ──────────────────────────────────────────────
def set_monitor_mode(wifi_id):
    subprocess.run(['sudo', 'ip', 'link', 'set', wifi_id, 'down'], check=True)
    subprocess.run(['sudo', 'iw', 'dev', wifi_id, 'set', 'monitor', 'otherbss'], check=True)
    subprocess.run(['sudo', 'ip', 'link', 'set', wifi_id, 'up'], check=True)

def get_supported_channels_and_freqs(wifi_id):
    iw_list = subprocess.check_output(['sudo', 'iw', 'list'], text=True)
    seen = set()
    channel_info = []
    for line in iw_list.splitlines():
        freq_match = re.match(r'\s*\*\s*(\d+) MHz \[([0-9]+)\]', line)
        if freq_match:
            freq = int(freq_match.group(1))
            channel = int(freq_match.group(2))
            if channel not in seen:
                seen.add(channel)
                channel_info.append({'channel': channel, 'freq': freq})
    return channel_info

def set_channel(wifi_id, channel):
    subprocess.run(['sudo', 'iw', 'dev', wifi_id, 'set', 'channel', str(channel), 'HT20'], check=True)

def inject_packets_mcs0(wifi_id, count, payload):
    radiotap_mcs = b'\x07\x00\x00'
    packet = (
        RadioTap(notdecoded=radiotap_mcs) /
        Dot11(
            type=2,
            addr1='ff:ff:ff:ff:ff:ff',
            addr2='02:00:00:00:00:00',
            addr3='02:00:00:00:00:00'
        ) /
        payload
    )
    sendp(packet, iface=wifi_id, count=count, inter=0.00, verbose=0)

def rx_sniffer(stats: RssiStats, rx_iface: str):
    def handle_packet(pkt):
        if pkt.haslayer(RadioTap):
            if hasattr(pkt[RadioTap], 'dBm_AntSignal') and pkt[RadioTap].dBm_AntSignal is not None:
                rssi = pkt[RadioTap].dBm_AntSignal
                payload = None
                if pkt.haslayer(Dot11):
                    raw = bytes(pkt[Dot11].payload)
                    if len(raw) >= 16:
                        payload = raw[:16]
                known = (payload == ZZZ_PREFIX)
                stats.update(rssi, known)
    while stats.running:
        sniff(iface=rx_iface, prn=handle_packet, store=0, timeout=1)

# ──────────────────────────────────────────────
# Main (PyQtGraph version)
# ──────────────────────────────────────────────
def main():
    app = QtWidgets.QApplication([])
    win = pg.GraphicsLayoutWidget(title="WiFi Channel RSSI Scan")
    win.resize(1000, 500)
    plot = win.addPlot(title="Per-channel RSSI (Blue: known, Red: loss)")
    plot.setLabel('left', 'RSSI (dBm)')
    plot.setLabel('bottom', 'Frequency (MHz)')
    plot.showGrid(x=True, y=True, alpha=0.4)
    win.show()

    # Plot elements (persistent lines)
    blue_line = plot.plot([], [], pen=pg.mkPen('b', width=2), symbol='o', symbolBrush='b', name='Avg RSSI (known)')
    red_scatter = pg.ScatterPlotItem(size=14, brush=pg.mkBrush('r'), pen=pg.mkPen('r'), name='Packet loss')
    plot.addItem(red_scatter)

    def signal_handler(sig, frame):
        print("\n[*] Exiting...")
        stats.running = False
        rx_thread.join(timeout=2)
        app.quit()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    print(f"[*] Setting {TX_WLAN} and {RX_WLAN} to monitor mode...")
    set_monitor_mode(TX_WLAN)
    set_monitor_mode(RX_WLAN)

    print(f"[*] Extracting supported channels (from {TX_WLAN})...")
    channels = get_supported_channels_and_freqs(TX_WLAN)
    print(f"[*] Found {len(channels)} supported channels.")

    stats = RssiStats()
    stats.running = True
    rx_thread = threading.Thread(target=rx_sniffer, args=(stats, RX_WLAN), daemon=True)
    rx_thread.start()

    valid_channels = []
    channel_freq_map = {}
    for ch in channels:
        channel_num = ch['channel']
        freq = ch['freq']
        try:
            set_channel(TX_WLAN, channel_num)
            set_channel(RX_WLAN, channel_num)
            valid_channels.append(channel_num)
            channel_freq_map[channel_num] = freq
        except subprocess.CalledProcessError:
            continue

    if not valid_channels:
        print("No valid channels found. Exiting.")
        stats.running = False
        rx_thread.join(timeout=2)
        return

    print("[*] Starting channel scan loop. Press Ctrl+C to exit.")

    # ────────────────────────────────
    # MAIN SCAN LOOP (unchanged sniffing)
    # ────────────────────────────────
    while True:
        avg_rssi_per_channel = []
        freqs = []
        loss_indices = []

        # collect a full sweep first
        for idx, channel_num in enumerate(valid_channels[:]):
            freq = channel_freq_map[channel_num]
            try:
                set_channel(RX_WLAN, channel_num)
                set_channel(TX_WLAN, channel_num)
            except subprocess.CalledProcessError:
                valid_channels.remove(channel_num)
                continue

            inject_packets_mcs0(TX_WLAN, PACKET_COUNT, PACKET_PAYLOAD)
            time.sleep(DELAY_BETWEEN_CHANNELS)

            stats_dict = stats.get_stats_and_reset()
            avg = stats_dict['avg_rssi']
            avg_rssi_per_channel.append(avg if avg is not None else np.nan)
            freqs.append(freq)

            if stats_dict['matching_packets'] < PACKET_COUNT:
                loss_indices.append(len(freqs)-1)

            print(f"[*] Ch {channel_num} ({freq} MHz): "
                  f"match={stats_dict['matching_packets']} "
                  f"min={stats_dict['min_rssi']} "
                  f"max={stats_dict['max_rssi']} "
                  f"avg={avg:.2f}" if avg is not None else "avg=None",
                  f"| unknown={stats_dict['unknown_packets']} max={stats_dict['unknown_max_rssi']}")

        # ✅ Update the full line ONCE per sweep (no clearing!)
        blue_line.setData(freqs, avg_rssi_per_channel)

        # ✅ Draw loss points (red scatter)
        red_scatter.setData([freqs[i] for i in loss_indices],
                            [avg_rssi_per_channel[i] for i in loss_indices])

        QtWidgets.QApplication.processEvents()
        time.sleep(REFRESH_INTERVAL)

    app.exec()

if __name__ == '__main__':
    main()
