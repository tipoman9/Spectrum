import subprocess
import re
import time
from scapy.all import RadioTap, Dot11, sendp, sniff
import threading

TX_WLAN = 'wlxc8fe0f47c002'
RX_WLAN = 'wlx7822884b26a7'

PACKET_COUNT = 10
PACKET_LEN = 1400
PACKET_PAYLOAD = b'z' * PACKET_LEN
ZZZ_PREFIX = b'z' * 16
DELAY_BETWEEN_CHANNELS = 0.05  # 50ms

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
    channel_info = []
    for line in iw_list.splitlines():
        freq_match = re.match(r'\s*\*\s*(\d+) MHz \[([0-9]+)\]', line)
        if freq_match:
            freq = int(freq_match.group(1))
            channel = int(freq_match.group(2))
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
    sendp(packet, iface=wifi_id, count=count, inter=0.01, verbose=0)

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

def main():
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
    for ch in channels:
        channel_num = ch['channel']
        freq = ch['freq']
        # Try both adapters, skip if either fails
        try:
            set_channel(TX_WLAN, channel_num)
            set_channel(RX_WLAN, channel_num)
        except subprocess.CalledProcessError:
            # Exclude this channel
            continue
        valid_channels.append((channel_num, freq))
        inject_packets_mcs0(TX_WLAN, PACKET_COUNT, PACKET_PAYLOAD)
        time.sleep(DELAY_BETWEEN_CHANNELS)
        stats_dict = stats.get_stats_and_reset()
        # Print in single line per channel
        print(f"[*] Ch {channel_num} ({freq} MHz): "
              f"match={stats_dict['matching_packets']} "
              f"min={stats_dict['min_rssi']} "
              f"max={stats_dict['max_rssi']} "
              f"avg={stats_dict['avg_rssi']:.2f}" if stats_dict['avg_rssi'] is not None else "avg=None",
              f"| unknown={stats_dict['unknown_packets']} max={stats_dict['unknown_max_rssi']}")
    stats.running = False
    rx_thread.join(timeout=2)
    print("[*] Valid channels enumerated:", [ch for ch, freq in valid_channels])
    print("[*] Done.")

if __name__ == '__main__':
    main()
