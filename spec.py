import subprocess
import re
import time
from scapy.all import RadioTap, Dot11, sniff
import threading
import matplotlib
matplotlib.use('TkAgg')
import matplotlib.pyplot as plt

plt.ion()
fig, ax = plt.subplots(figsize=(10, 4))
plt.show(block=False)

import signal
import sys

def enumerate_long_wifi_adapters():
    result = subprocess.check_output(
        "iwconfig 2>&1 | grep '^[a-zA-Z0-9]' | awk 'length($1) >= 10 {print $1}' | sort",
        shell=True,
        text=True
    )
    adapters = [line.strip() for line in result.strip().splitlines() if line.strip()]
    return adapters

#Current channels that is listened on
ch_num=0

freq_map = {}

# Get adapters
adapters = enumerate_long_wifi_adapters()
if len(adapters) < 1:
    print("ERROR: Less than one wifi adapters found with >=10 character names. Exiting.")
    sys.exit(1)

RX1 = adapters[0]
RX2 = adapters[1]
print(f"Using RX1: {RX1}, RX2: {RX2}")

# === RSSI Stats Class ===
class RssiStats:
    def __init__(self):
        self.total_rssi = 0
        self.packet_count = 0
        self.running = True
        self.lock = threading.Lock()

    def update(self, rssi):
        with self.lock:
            self.total_rssi += rssi
            self.packet_count += 1

    def get_stats_and_reset(self):
        with self.lock:
            avg = self.total_rssi / self.packet_count if self.packet_count > 0 else None
            stats = {
                'avg_rssi': avg,
                'packet_count': self.packet_count
            }
            self.total_rssi = 0
            self.packet_count = 0
            return stats

def set_monitor_mode(wifi_id):
    subprocess.run(['sudo', 'ip', 'link', 'set', wifi_id, 'down'], check=True)
    subprocess.run(['sudo', 'iw', 'dev', wifi_id, 'set', 'monitor', 'otherbss'], check=True)
    subprocess.run(['sudo', 'ip', 'link', 'set', wifi_id, 'up'], check=True)

def get_supported_channels_and_freqs(wifi_id):
    """Parses only the first real 5 GHz band channels from iw list."""
    #iw_list = subprocess.check_output(['sudo', 'iw', 'list'], text=True)
    
    phy = subprocess.check_output(
        f"iw dev {wifi_id} info | awk '/wiphy/ {{print \"phy\"$2}}'",
        shell=True, text=True
    ).strip()

    # Run iw for that specific phy
    iw_list = subprocess.check_output(
        ['sudo', 'iw', 'phy', phy, 'info'],
        text=True
    )
    
    seen = set()
    channel_info = []
    inside_5ghz_band = False

    for line in iw_list.splitlines():
        if line.strip().startswith("Band "):
            if inside_5ghz_band:
                break
            else:
                inside_5ghz_band = False

        freq_match = re.match(r'\s*\*\s*(\d+) MHz \[([0-9]+)\]', line)
        if freq_match:
            freq = int(freq_match.group(1))
            channel = int(freq_match.group(2))

            if 4900 <= freq <= 6000 and not inside_5ghz_band:
                inside_5ghz_band = True

            if inside_5ghz_band and 4900 <= freq <= 6000:
                if channel not in seen:
                    seen.add(channel)
                    channel_info.append({'channel': channel, 'freq': freq})

    return channel_info

def set_channel(wifi_id, channel):
    subprocess.run(['sudo', 'iw', 'dev', wifi_id, 'set', 'channel', str(channel), 'HT20'], check=True)

def rx_sniffer(stats: RssiStats, iface: str):
    global freq_map, ch_num
    """Sniff packets and log RSSI from RadioTap headers."""
    def handle_packet(pkt):
        if freq_map and pkt.ChannelFrequency != freq_map[ch_num]:
            return

        if ch_num>64 and ch_num<96:
            print("Forbidden channel : {ch_num}");
        if pkt.haslayer(RadioTap) and hasattr(pkt[RadioTap], 'dBm_AntSignal'):
            rssi = pkt[RadioTap].dBm_AntSignal
            if rssi is not None:
                stats.update(rssi)
    while stats.running:
        sniff(iface=iface, prn=handle_packet, store=0, timeout=1)

def draw_chart(freqs, counts, avg_rssis, ax):
    """
    Draw green dots for 0 packets, red dots for >0 packets.
    Red dot size depends on average RSSI:
        > -70 dBm -> big
        -80 to -70 -> medium
        < -80 dBm -> small
    Red lines only connect consecutive red points.
    """
    ax.clear()
    ax.set_xlabel('Frequency (MHz)')
    ax.set_ylabel('Packets per scan')
    ax.set_title('Packet counts (RSSI controls red dot size)')
    ax.grid(True, linestyle='--', alpha=0.6)

    green_freqs, green_counts = [], []

    # Process red points in segments
    red_block_freqs = []
    red_block_counts = []
    red_block_sizes = []

    for f, c, rssi in zip(freqs, counts, avg_rssis):
        if c == 0:
            # draw green later
            green_freqs.append(f)
            green_counts.append(c)
            # flush red block if we were building one
            if red_block_freqs:
                ax.plot(red_block_freqs, red_block_counts, color='red')
                ax.scatter(red_block_freqs, red_block_counts, color='red', s=red_block_sizes)
                red_block_freqs, red_block_counts, red_block_sizes = [], [], []
        else:
            # determine dot size based on RSSI thresholds
            if rssi is None:
                size = 40  # fallback size
            elif rssi > -70:
                size = 120   # very strong signal -> big dot
            elif rssi > -80:
                size = 70    # medium signal
            else:
                size = 30    # weak signal -> small dot

            red_block_freqs.append(f)
            red_block_counts.append(c)
            red_block_sizes.append(size)

    # flush any remaining red block
    if red_block_freqs:
        ax.plot(red_block_freqs, red_block_counts, color='red')
        ax.scatter(red_block_freqs, red_block_counts, color='red', s=red_block_sizes)

    # draw green dots
    if green_freqs:
        ax.scatter(green_freqs, green_counts, color='green', label='0 packets')

    # add legend entries manually
    ax.scatter([], [], color='red', s=120, label='> -70 dBm')
    ax.scatter([], [], color='red', s=70, label='-80 to -70 dBm')
    ax.scatter([], [], color='red', s=30, label='< -80 dBm')
    ax.scatter([], [], color='green', s=40, label='0 packets')

    ax.legend()
    fig.canvas.flush_events()
    plt.pause(0.02)

 

def main():
    global freq_map, ch_num
    def signal_handler(sig, frame):
        print("\n[*] Exiting...")
        stats.running = False
        rx1_thread.join(timeout=2)
        rx2_thread.join(timeout=2)
        plt.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    print(f"[*] Setting {RX1} and {RX2} to monitor mode...")
    set_monitor_mode(RX1)
    set_monitor_mode(RX2)

    print(f"[*] Extracting supported channels (from {RX1})...")
    channels = get_supported_channels_and_freqs(RX1)
    freq_map  = {info['channel']: info['freq'] for info in channels}
    if not channels:
        print("No channels found. Exiting.")
        sys.exit(1)
    print(f"[*] Found {len(channels)} channels.")

    stats = RssiStats()

    # start sniffers on both adapters
    rx1_thread = threading.Thread(target=rx_sniffer, args=(stats, RX1), daemon=True)
    rx2_thread = threading.Thread(target=rx_sniffer, args=(stats, RX2), daemon=True)
    stats.running = True
    rx1_thread.start()
    rx2_thread.start()

    print("[*] Starting passive RSSI + packet count scan. Ctrl+C to exit.")

    while True:
        counts = []
        freqs = []
        avg_rssis = []

        for ch in channels:
            ch_num = ch['channel']
            freq = ch['freq']
            try:
                set_channel(RX1, ch_num)                
            except subprocess.CalledProcessError:
                print(f"Can't set {ch_num} ({freq} MHz) to {RX1}   ")

            try:
                set_channel(RX2, ch_num)                
            except subprocess.CalledProcessError:
                print(f"Can't set {ch_num} ({freq} MHz) to {RX2} ")                

            time.sleep(0.1)  # dwell time

            stats_dict = stats.get_stats_and_reset()
            packet_count = stats_dict['packet_count']
            avg_rssi = stats_dict['avg_rssi']

            counts.append(packet_count)
            freqs.append(freq)
            avg_rssis.append(avg_rssi)

            print(f"Ch {ch_num} ({freq} MHz): {packet_count} pkts, avg RSSI={avg_rssi}")

        draw_chart(freqs, counts, avg_rssis, ax)
        time.sleep(0.1)

if __name__ == '__main__':
    main()
