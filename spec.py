import subprocess
import re
import time
from scapy.all import RadioTap, sniff
import threading
import signal
import sys

from rich.console import Console
from rich.live import Live
from rich.table import Table

console = Console()

def enumerate_long_wifi_adapters():
    result = subprocess.check_output(
        "iwconfig 2>&1 | grep '^[a-zA-Z0-9]' | awk 'length($1) >= 10 {print $1}' | sort",
        shell=True,
        text=True
    )
    adapters = [line.strip() for line in result.strip().splitlines() if line.strip()]
    return adapters

# Current channel that is listened on / scanned
ch_num = 0
current_channel = 0
current_freq = 0

freq_map = {}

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
            # reset after copying
            self.total_rssi = 0
            self.packet_count = 0
            return stats

def set_monitor_mode(wifi_id):
    # Assuming script is run with sudo; still fine to call sudo here.
    subprocess.run(
        ['sudo', 'ip', 'link', 'set', wifi_id, 'down'],
        check=True
    )
    subprocess.run(
        ['sudo', 'iw', 'dev', wifi_id, 'set', 'monitor', 'otherbss'],
        check=True
    )
    subprocess.run(
        ['sudo', 'ip', 'link', 'set', wifi_id, 'up'],
        check=True
    )

def get_supported_channels_and_freqs(wifi_id):
    """Parses only the first real 5 GHz band channels from iw list."""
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
    # Suppress all iw/kernel messages completely
    subprocess.run(
        ['sudo', 'iw', 'dev', wifi_id, 'set', 'channel', str(channel), 'HT20'],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True
    )

def rx_sniffer(stats: RssiStats, iface: str):
    global freq_map, ch_num
    """Sniff packets and log RSSI from RadioTap headers."""
    def handle_packet(pkt):
        # Filter by current sweep frequency if available
        pkt_freq = getattr(pkt, "ChannelFrequency", None)
        if freq_map and pkt_freq is not None:
            if pkt_freq != freq_map.get(ch_num):
                return

        if pkt.haslayer(RadioTap) and hasattr(pkt[RadioTap], 'dBm_AntSignal'):
            rssi = pkt[RadioTap].dBm_AntSignal
            if rssi is not None:
                stats.update(rssi)

    while stats.running:
        sniff(iface=iface, prn=handle_packet, store=0, timeout=1)

def make_table(channels, counts, avg_rssis, current_channel):
    table = Table(title="Passive 5 GHz Wi-Fi Scan (console view)", expand=True)

    # Fixed widths for 1st, 2nd, and 4th columns
    table.add_column("Channel", justify="right", width=8, no_wrap=True)
    table.add_column("Freq (MHz)", justify="right", width=8, no_wrap=True)
    table.add_column("Pkts", justify="right")  # auto width
    table.add_column("Avg RSSI", justify="right", width=8, no_wrap=True)
    table.add_column("Activity", justify="left")

    for info, count, rssi in zip(channels, counts, avg_rssis):
        ch = info['channel']
        freq = info['freq']

        # Default strings
        chan_str = str(ch)
        freq_str = str(freq)

        # Highlight the row of the currently scanned channel (first two columns)
        if ch == current_channel:
            chan_str = f"[red]{chan_str}[/red]"
            freq_str = f"[red]{freq_str}[/red]"

        # Bar + RSSI color logic
        if count == 0:
            bar = "[dim]·[/dim]"
            rssi_str = "-"
        else:
            # RSSI text
            if rssi is None:
                rssi_str = "-"
            else:
                rssi_str = f"{rssi:.1f}"

            # Color based on RSSI:
            # > -60  red
            # < -60 and > -75  yellow
            # <= -75  green
            if rssi is None:
                color = "white"
            elif rssi > -60:
                color = "red"
            elif rssi > -75:
                color = "yellow"
            else:
                color = "green"

            # Fill based on packet count:
            # < 10 packets       -> light fill
            # 10–50 packets      -> medium fill
            # > 50 packets       -> full fill
            if count < 10:
                fill_char = "░"
                bar_len = 6
            elif count <= 50:
                fill_char = "▒"
                bar_len = 12
            else:
                fill_char = "█"
                bar_len = 20

            bar_chars = fill_char * bar_len
            bar = f"[{color}]{bar_chars}[/{color}]"

        table.add_row(chan_str, freq_str, str(count), rssi_str, bar)

    return table

def main():
    global freq_map, ch_num, current_channel, current_freq

    adapters = enumerate_long_wifi_adapters()
    if len(adapters) < 2:
        print("ERROR: Less than two Wi-Fi adapters found with >=10 character names. Exiting.")
        sys.exit(1)

    RX1 = adapters[0]
    RX2 = adapters[1]
    print(f"Using RX1: {RX1}, RX2: {RX2}")

    stats = RssiStats()

    def signal_handler(sig, frame):
        print("\n[*] Exiting...")
        stats.running = False
        try:
            rx1_thread.join(timeout=2)
            rx2_thread.join(timeout=2)
        except NameError:
            pass
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    print(f"[*] Setting {RX1} and {RX2} to monitor mode...")
    set_monitor_mode(RX1)
    set_monitor_mode(RX2)

    print(f"[*] Extracting supported channels (from {RX1})...")
    channels = get_supported_channels_and_freqs(RX1)
    freq_map = {info['channel']: info['freq'] for info in channels}
    if not channels:
        print("No channels found. Exiting.")
        sys.exit(1)
    print(f"[*] Found {len(channels)} channels.")

    # start sniffers on both adapters
    rx1_thread = threading.Thread(target=rx_sniffer, args=(stats, RX1), daemon=True)
    rx2_thread = threading.Thread(target=rx_sniffer, args=(stats, RX2), daemon=True)
    stats.running = True
    rx1_thread.start()
    rx2_thread.start()

    print("[*] Starting passive RSSI + packet count scan. Ctrl+C to exit.")

    # Persistent per-channel stats, updated in-place
    counts = [0] * len(channels)
    avg_rssis = [None] * len(channels)

    # Live console UI
    with Live(console=console, screen=True, auto_refresh=False) as live:
        while True:
            # Index-based loop so we can safely delete channels on the fly
            idx = 0
            while idx < len(channels):
                ch = channels[idx]
                ch_num = ch['channel']
                current_channel = ch_num
                current_freq = ch['freq']

                # Try setting channel on both adapters
                fail1 = False
                fail2 = False

                try:
                    set_channel(RX1, ch_num)
                except subprocess.CalledProcessError:
                    fail1 = True

                try:
                    set_channel(RX2, ch_num)
                except subprocess.CalledProcessError:
                    fail2 = True

                # If both adapters failed, drop this channel from scanning
                if fail1 and fail2:
                    del channels[idx]
                    del counts[idx]
                    del avg_rssis[idx]

                    # Update table to reflect that this channel disappeared
                    table = make_table(channels, counts, avg_rssis, current_channel=0)
                    live.update(table, refresh=True)

                    # Do NOT increment idx; list has shifted
                    continue

                # Otherwise, we successfully set it on at least one adapter
                time.sleep(0.1)  # dwell time

                stats_dict = stats.get_stats_and_reset()
                packet_count = stats_dict['packet_count']
                avg_rssi = stats_dict['avg_rssi']

                counts[idx] = packet_count
                avg_rssis[idx] = avg_rssi

                # Update display on every frequency change
                table = make_table(channels, counts, avg_rssis, current_channel)
                live.update(table, refresh=True)

                idx += 1  # move to next channel

            # small pause between sweeps
            time.sleep(0.05)

if __name__ == '__main__':
    main()
