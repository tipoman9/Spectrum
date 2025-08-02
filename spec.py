import subprocess
import re
import time
from scapy.all import RadioTap, sniff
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

# Get adapters
adapters = enumerate_long_wifi_adapters()
if len(adapters) < 2:
    print("ERROR: Less than two wifi adapters found with >=10 character names. Exiting.")
    sys.exit(1)

RX1 = adapters[0]
RX2 = adapters[1]
print(f"Using RX1: {RX1}, RX2: {RX2}")

# === Packet counter ===
class PacketCounter:
    def __init__(self):
        self.count = 0
        self.lock = threading.Lock()
        self.running = True

    def increment(self):
        with self.lock:
            self.count += 1

    def get_and_reset(self):
        with self.lock:
            val = self.count
            self.count = 0
            return val

def set_monitor_mode(wifi_id):
    subprocess.run(['sudo', 'ip', 'link', 'set', wifi_id, 'down'], check=True)
    subprocess.run(['sudo', 'iw', 'dev', wifi_id, 'set', 'monitor', 'otherbss'], check=True)
    subprocess.run(['sudo', 'ip', 'link', 'set', wifi_id, 'up'], check=True)

def get_supported_channels_and_freqs(wifi_id):
    """Parses only the first real 5 GHz band channels from iw list."""
    iw_list = subprocess.check_output(['sudo', 'iw', 'list'], text=True)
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

            # ✅ Start collecting at first 5 GHz freq
            if 4900 <= freq <= 6000 and not inside_5ghz_band:
                inside_5ghz_band = True

            if inside_5ghz_band and 4900 <= freq <= 6000:
                if channel not in seen:
                    seen.add(channel)
                    channel_info.append({'channel': channel, 'freq': freq})

    return channel_info

def set_channel(wifi_id, channel):
    subprocess.run(['sudo', 'iw', 'dev', wifi_id, 'set', 'channel', str(channel), 'HT20'], check=True)

def rx_sniffer(counter: PacketCounter, iface: str):
    """Continuously sniff packets and increment counter."""
    def handle(pkt):
        if pkt.haslayer(RadioTap):
            counter.increment()
    while counter.running:
        sniff(iface=iface, prn=handle, store=0, timeout=1)

def draw_chart(freqs, counts, ax):
    """
    Draw green dots for 0 packets, red dots for >0 packets.
    Red lines connect only consecutive red points (stop if there is a green in between).
    """
    ax.clear()
    ax.set_xlabel('Frequency (MHz)')
    ax.set_ylabel('Packets per scan')
    ax.set_title('Packet counts (green=0 packets, red=>0 packets)')
    ax.grid(True, linestyle='--', alpha=0.6)

    # Separate green points
    green_freqs = [f for f, c in zip(freqs, counts) if c == 0]
    green_counts = [c for c in counts if c == 0]

    # Draw green points (no connecting line)
    if green_freqs:
        ax.scatter(green_freqs, green_counts, color='green', label='0 packets')

    # Now handle red points in consecutive blocks
    red_block_freqs = []
    red_block_counts = []

    for f, c in zip(freqs, counts):
        if c > 0:
            # accumulate red block
            red_block_freqs.append(f)
            red_block_counts.append(c)
        else:
            # flush the current block if it ends
            if red_block_freqs:
                ax.plot(red_block_freqs, red_block_counts, marker='o', color='red')
                red_block_freqs = []
                red_block_counts = []

    # flush last block if it ended on a red streak
    if red_block_freqs:
        ax.plot(red_block_freqs, red_block_counts, marker='o', color='red')

    # Only show legend once
    ax.scatter([], [], color='red', label='>0 packets')
    ax.scatter([], [], color='green', label='0 packets')
    ax.legend()
    
    fig.canvas.flush_events()   # ✅ Make sure GUI is updated immediately
    plt.pause(0.02)

def main():
    def signal_handler(sig, frame):
        print("\n[*] Exiting...")
        counter.running = False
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
    if not channels:
        print("No channels found. Exiting.")
        sys.exit(1)
    print(f"[*] Found {len(channels)} channels.")

    counter = PacketCounter()

    # start sniffers
    rx1_thread = threading.Thread(target=rx_sniffer, args=(counter, RX1), daemon=True)
    rx2_thread = threading.Thread(target=rx_sniffer, args=(counter, RX2), daemon=True)
    counter.running = True
    rx1_thread.start()
    rx2_thread.start()

    print("[*] Starting passive packet count scan. Ctrl+C to exit.")

    while True:
        counts = []
        freqs = []
        for ch in channels:
            ch_num = ch['channel']
            freq = ch['freq']
            try:
                set_channel(RX1, ch_num)
                set_channel(RX2, ch_num)
            except subprocess.CalledProcessError:
                print(f"Can't set {ch_num} ({freq} MHz) to {RX1} {RX2} ")

            time.sleep(0.1)  # dwell time per channel

            packet_count = counter.get_and_reset()
            counts.append(packet_count)
            freqs.append(freq)

            print(f"Ch {ch_num} ({freq} MHz): {packet_count} packets")

        draw_chart(freqs, counts, ax)
        time.sleep(0.1)

if __name__ == '__main__':
    main()
