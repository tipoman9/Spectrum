# Configures one adapter for Tx and one for Rx, then continuously scans channels by switching both to each channel, 
# injecting packets on Tx, and measuring RSSI stats on Rx. 
# Displays results in a live-updating matplotlib chart. Press Ctrl+C to exit.

import subprocess
import re
import time
from scapy.all import RadioTap, Dot11, sendp, sniff
import threading
import matplotlib
matplotlib.use('TkAgg')
import matplotlib.pyplot as plt

plt.ion()
fig, ax = plt.subplots(figsize=(10, 4))
plt.show(block=False)

import signal
import sys

#TX_WLAN = 'wlxc8fe0f47c002'
#RX_WLAN = 'wlx7822884b26a7'


def enumerate_long_wifi_adapters():
    result = subprocess.check_output(
        "iwconfig 2>&1 | grep '^[a-zA-Z0-9]' | awk 'length($1) >= 10 {print $1}' | sort",
        shell=True,
        text=True
    )
    adapters = [line.strip() for line in result.strip().splitlines() if line.strip()]
    return adapters

# Get adapters
adapters = enumerate_long_wifi_adapters()

if len(adapters) < 2:
    print("ERROR: Less than two wifi adapters found with >=10 character names. Exiting.")
    sys.exit(1)

print("Available wifi adapters (>=10 char names):")
for idx, name in enumerate(adapters):
    print(f"  [{idx}] {name}")

# Optionally: prompt user to select, or just pick first two
# Uncomment this block for user prompt:
# tx_idx = int(input(f"Select Tx adapter (0-{len(adapters)-1}): "))
# rx_idx = int(input(f"Select Rx adapter (0-{len(adapters)-1}, not {tx_idx}): "))
# if tx_idx == rx_idx:
#     print("Tx and Rx must be different!")
#     sys.exit(1)
# TX_WLAN = adapters[tx_idx]
# RX_WLAN = adapters[rx_idx]

# Or simply auto-select:
TX_WLAN = adapters[1]
RX_WLAN = adapters[0]
print(f"Using TX_WLAN: {TX_WLAN}, RX_WLAN: {RX_WLAN}")


PACKET_COUNT = 10
PACKET_LEN = 1400
PACKET_PAYLOAD = b'z' * PACKET_LEN
ZZZ_PREFIX = b'z' * 16
DELAY_BETWEEN_CHANNELS = 0.02  # 50ms
REFRESH_INTERVAL = 0.02  # seconds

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
    sendp(packet, iface=wifi_id, count=count, inter=0.00, verbose=0) #inter=0.01

def rx_sniffer(stats: RssiStats, rx_iface: str):
    def handle_packet(pkt):
        if pkt.haslayer(RadioTap):
            rssi = None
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

def draw_full_chart(freqs, avgs, unknown_max, losses, ax):
    ax.clear()
    ax.set_xlabel('Frequency (MHz)')
    ax.set_ylabel('RSSI (dBm)')
    ax.set_title('Per-channel average RSSI (known, blue), unknown max (orange)')
    ax.grid(True, linestyle='--', alpha=0.6)
    ax.plot(freqs, avgs, marker='o', color='blue', label='Avg RSSI (known packets)')
    loss_freqs = [freqs[i] for i in losses]
    loss_avgs = [avgs[i] for i in losses]
    if loss_freqs:
        ax.scatter(loss_freqs, loss_avgs, color='red', zorder=5, s=80, label='Packet loss (known)')
    ax.plot(freqs, unknown_max, linestyle='dashed', color='orange', marker='x', label='Max RSSI (unknown packets)')
    ax.legend()
    plt.pause(0.01)

def overlay_green_dot(freq, avg, ax):
    ax.scatter([freq], [avg], color='green', zorder=7, s=40, label='_nolegend_')
    plt.pause(0.01)


def main():
    def signal_handler(sig, frame):
        print("\n[*] Exiting...")
        stats.running = False
        rx_thread.join(timeout=2)
        plt.close()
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
    channel_rssi_history = {}

    # Discover valid channels only once, update GUI after each
    for ch in channels:
        channel_num = ch['channel']
        freq = ch['freq']
        try:
            set_channel(TX_WLAN, channel_num)
            set_channel(RX_WLAN, channel_num)
            valid_channels.append(channel_num)
            channel_freq_map[channel_num] = freq
            channel_rssi_history[channel_num] = []
        except subprocess.CalledProcessError:
            continue
        plt.pause(0.01)  # Allow GUI to update during discovery

    if not valid_channels:
        print("No valid channels found. Exiting.")
        stats.running = False
        rx_thread.join(timeout=2)
        return

    print("[*] Starting channel scan loop. Press Ctrl+C to exit.")

    while True:
        avg_rssi_per_channel = []
        freqs = []
        unknown_max_per_channel = []
        loss_indices = []

        # Do NOT clear or redraw the chart during this scan!
        for idx, channel_num in enumerate(valid_channels[:]):
            freq = channel_freq_map[channel_num]
            try:
                set_channel(RX_WLAN, channel_num)
                set_channel(TX_WLAN, channel_num)
                #print("*")
            except subprocess.CalledProcessError:
                valid_channels.remove(channel_num)
                continue

            inject_packets_mcs0(TX_WLAN, PACKET_COUNT, PACKET_PAYLOAD)
            time.sleep(DELAY_BETWEEN_CHANNELS)

            stats_dict = stats.get_stats_and_reset()
            avg = stats_dict['avg_rssi']
            avg_rssi_per_channel.append(avg if avg is not None else float('nan'))
            freqs.append(freq)
            unknown_max_per_channel.append(
                stats_dict['unknown_max_rssi'] if stats_dict['unknown_max_rssi'] is not None else float('nan')
            )

            if stats_dict['matching_packets'] < PACKET_COUNT:
                loss_indices.append(len(freqs)-1)

            print(f"[*] Ch {channel_num} ({freq} MHz): "
                f"match={stats_dict['matching_packets']} "
                f"min={stats_dict['min_rssi']} "
                f"max={stats_dict['max_rssi']} "
                f"avg={avg:.2f}" if avg is not None else "avg=None",
                f"| unknown={stats_dict['unknown_packets']} max={stats_dict['unknown_max_rssi']}")

            # Only overlay the green dot for current channel
            # overlay_green_dot(freq, avg, ax)
            # plt.pause(0.01)

        # Now redraw the full chart (clear+plot)
        draw_full_chart(freqs, avg_rssi_per_channel, unknown_max_per_channel, loss_indices, ax)
        plt.pause(0.1)
        time.sleep(REFRESH_INTERVAL)




if __name__ == '__main__':
    main()
