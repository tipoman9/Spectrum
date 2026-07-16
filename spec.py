# Passive 5 GHz Wi-Fi spectrum analyzer.
#
# Puts up to two Wi-Fi adapters (USB adapters with wlx... names) into monitor mode,
# then sweeps 5 GHz channels measuring per-channel RSSI and packet counts in a live table.
#
# Requirements:
#   sudo pip install scapy rich
#   sudo apt install iw wireless-tools   (iwconfig, iw must be in PATH)
#
# Usage:
#   sudo python3 spec.py [start_channel [end_channel [bw]]]
#
#   start_channel  Optional. First channel to scan (nearest smaller real channel used if not exact).
#   end_channel    Optional. Last channel to scan  (nearest larger  real channel used if not exact).
#   bw             Optional. Channel bandwidth in MHz: 20 or 40 (default: 40).
#
# Examples:
#   sudo python3 spec.py                  # full 5 GHz range, 40 MHz BW
#   sudo python3 spec.py 100              # channels 100 through max, 40 MHz BW
#   sudo python3 spec.py 100 136          # channels 100-136, 40 MHz BW
#   sudo python3 spec.py 100 136 20       # channels 100-136, 20 MHz BW
#
# Runtime keys:
#   SPACE        Toggle channel bandwidth between HT20 (20 MHz) and HT40+ (40 MHz)
#   Ctrl+Enter   Write the first channel with >10 WFB-NG packets to /etc/wifibroadcast5G.cfg
#   Ctrl+C       Exit
#
# Display columns:
#   Channel   Channel number (highlighted = currently tuned; green = no traffic ever seen)
#   Freq      Center frequency in MHz
#   Pkts      Packet count for the latest dwell window on this channel
#   Avg RSSI  Average signal level in dBm  (red > -60, yellow > -75, white <= -75)
#   WFB       wfb-ng tx.c packet count (cyan). Detected by 57:42 MAC prefix (ASCII "WB").
#   Activity  Bar chart scaled to packet rate
#
import math
import struct
import subprocess
import re
import time
from scapy.all import RadioTap, Dot11, sniff
import threading
import signal
import sys
import argparse  # for command line arguments
import termios  # for raw key reading
import tty      # for raw key reading

from rich.console import Console
from rich.live import Live
from rich.table import Table

console = Console()

ListenIntervalPerChannel = 0.1

def enumerate_long_wifi_adapters():
    result = subprocess.check_output(
        "iwconfig 2>&1 | grep '^wlx' | awk '{print $1}' | sort",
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

# Current bandwidth (global), defaults
CHANNEL_HT_MODE = "HT40+"   # will be changed according to CLI or toggling
CURRENT_BW_MHZ = 40         # 20 or 40, used for header

# References used in signal handler and keyboard actions
stats = None
rx1_thread = None
rx2_thread = None
scan_channels = []   # ordered list of channel dicts, set by main()
current_regdomain = '??'

# === Global per-channel stats (rolling window, reset per-channel before scan) ===
class GlobalStats:
    """
    Holds per-channel stats and a shared running flag.
    Every sniffed packet is attributed to the appropriate channel.
    The main thread calls reset_channel(ch) right before scanning that channel.
    It uses get_all_stats() (no reset) to refresh the table.
    """
    def __init__(self, channel_numbers):
        self.running = True
        self.lock = threading.Lock()
        # channel -> (total_rssi, packet_count)
        self.totals = {ch: 0 for ch in channel_numbers}
        self.counts = {ch: 0 for ch in channel_numbers}
        self.wfb_counts = {ch: 0 for ch in channel_numbers}
        self.wfb_max_mcs = {ch: None for ch in channel_numbers}

    def update(self, channel, rssi):
        with self.lock:
            if channel in self.totals:
                self.totals[channel] += rssi
                self.counts[channel] += 1

    def update_wfb(self, channel, mcs):
        with self.lock:
            if channel in self.wfb_counts:
                self.wfb_counts[channel] += 1
            if mcs is not None and channel in self.wfb_max_mcs:
                cur = self.wfb_max_mcs[channel]
                if cur is None or mcs > cur:
                    self.wfb_max_mcs[channel] = mcs

    def get_all_stats(self):
        """
        Return a snapshot of stats for all channels without resetting them.
        Dict: channel -> {avg_rssi, packet_count, wfb_count, wfb_max_mcs}
        """
        with self.lock:
            result = {}
            for ch in self.totals:
                total = self.totals[ch]
                count = self.counts[ch]
                avg = total / count if count > 0 else None
                result[ch] = {
                    "avg_rssi": avg,
                    "packet_count": count,
                    "wfb_count": self.wfb_counts.get(ch, 0),
                    "wfb_max_mcs": self.wfb_max_mcs.get(ch, None),
                }
            return result

    def reset_channel(self, channel):
        """Clear the window for a single channel."""
        with self.lock:
            if channel in self.totals:
                self.totals[channel] = 0
            if channel in self.counts:
                self.counts[channel] = 0
            if channel in self.wfb_counts:
                self.wfb_counts[channel] = 0
            if channel in self.wfb_max_mcs:
                self.wfb_max_mcs[channel] = None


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
    # Use global CHANNEL_HT_MODE: "HT20" or "HT40+"
    subprocess.run(
        ['sudo', 'iw', 'dev', wifi_id, 'set', 'channel', str(channel), CHANNEL_HT_MODE],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True
    )


def get_regdomain():
    try:
        output = subprocess.check_output(['iw', 'reg', 'get'], text=True, stderr=subprocess.DEVNULL)
        in_global = False
        for line in output.splitlines():
            if line.strip() == 'global':
                in_global = True
            elif in_global:
                m = re.match(r'country\s+(\w+):', line)
                if m:
                    return m.group(1)
    except Exception:
        pass
    return '??'


# Radiotap field table used by the raw MCS parser: bit -> (alignment, size_in_bytes)
# Source: https://www.radiotap.org/fields/list  — fields 0-19 only.
_RT_FIELDS = {
    0:  (8, 8),   # TSFT
    1:  (1, 1),   # Flags
    2:  (1, 1),   # Rate
    3:  (2, 4),   # Channel (freq u16 + flags u16)
    4:  (2, 2),   # FHSS
    5:  (1, 1),   # dBm_AntSignal
    6:  (1, 1),   # dBm_AntNoise
    7:  (2, 2),   # Lock_Quality
    8:  (2, 2),   # TX_Attenuation
    9:  (2, 2),   # dB_TX_Attenuation
    10: (1, 1),   # dBm_TX_Power
    11: (1, 1),   # Antenna
    12: (1, 1),   # dB_AntSignal
    13: (1, 1),   # dB_AntNoise
    14: (2, 2),   # RX_Flags
    15: (2, 2),   # TX_Flags
    16: (1, 1),   # RTS_Retries
    17: (1, 1),   # Data_Retries
    18: (4, 8),   # XChannel (deprecated)
    19: (1, 3),   # MCS: known(1) + flags(1) + index(1)
}


def _parse_mcs_from_radiotap(raw: bytes):
    """
    Walk raw radiotap bytes and return the MCS index (0-7), or None.
    Alignment of each field is relative to the start of the radiotap frame,
    per the radiotap specification.
    """
    if len(raw) < 8:
        return None
    rt_len = struct.unpack_from('<H', raw, 2)[0]
    if rt_len > len(raw):
        return None

    # Walk chained present-flag words (bit 31 of each word means another follows)
    n_words = 1
    pos = 4
    while pos + 4 <= rt_len:
        if struct.unpack_from('<I', raw, pos)[0] & (1 << 31):
            n_words += 1
            pos += 4
        else:
            break

    present = struct.unpack_from('<I', raw, 4)[0]
    if not (present & (1 << 19)):   # MCS bit not set
        return None

    pos = 4 + n_words * 4           # first payload byte
    for bit in range(20):
        if not (present & (1 << bit)):
            continue
        align, size = _RT_FIELDS.get(bit, (1, 1))
        if align > 1 and pos % align:
            pos += align - (pos % align)
        if bit == 19:               # MCS field reached
            if pos + 2 >= rt_len:
                return None
            mcs = raw[pos + 2]
            return mcs if 0 <= mcs <= 7 else None
        pos += size
    return None


def is_wfb_packet(pkt) -> bool:
    """
    Return True if the packet was injected by wfb-ng tx.c.
    WFB-NG encodes ASCII 'W' (0x57) and 'B' (0x42) as the first two bytes of
    both addr2 (transmitter) and addr3 (BSSID), making this a hard fingerprint.
    """
    if not pkt.haslayer(Dot11):
        return False
    d = pkt[Dot11]
    if d.type != 2 or d.addr2 is None:
        return False
    return d.addr2.startswith("57:42:")


def rx_sniffer(stats_obj: GlobalStats, iface: str, channel_by_freq: dict):
    """
    Sniff packets and attribute RSSI to the correct channel
    based on the RadioTap ChannelFrequency field.
    """

    def handle_packet(pkt):
        # Only care about packets with a RadioTap RSSI
        if not pkt.haslayer(RadioTap) or not hasattr(pkt[RadioTap], 'dBm_AntSignal'):
            return

        rssi = pkt[RadioTap].dBm_AntSignal
        if rssi is None:
            return

        # Map packet frequency to a known channel
        pkt_freq = getattr(pkt, "ChannelFrequency", None)
        if pkt_freq is None:
            return

        ch = channel_by_freq.get(pkt_freq)
        if ch is None:
            # frequency not in our 5 GHz scan set
            return

        # Update that channel's stats (even if we're currently tuned elsewhere)
        stats_obj.update(ch, rssi)
        if is_wfb_packet(pkt):
            raw_frame = getattr(pkt, 'original', None) or bytes(pkt)
            mcs = _parse_mcs_from_radiotap(raw_frame)
            stats_obj.update_wfb(ch, mcs)

    while stats_obj.running:
        sniff(iface=iface, prn=handle_packet, store=0, timeout=1)


def make_table(channels, counts, avg_rssis, wfb_counts, wfb_max_mcs, current_channel):
    title = f"Passive 5 GHz Wi-Fi Scan ({CURRENT_BW_MHZ} MHz, Space to switch) | Reg: {current_regdomain}"
    if any(w > 10 for w in wfb_counts):
        title += "  |  [bold yellow]Ctrl+Enter to set WFB Channel[/bold yellow]"
    table = Table(title=title, expand=False)

    table.add_column("Channel", justify="right", min_width=5, no_wrap=True)
    table.add_column("Freq (MHz)", justify="right", min_width=8, no_wrap=True)
    table.add_column("Pkts", justify="right", width=8,  no_wrap=True)
    table.add_column("Avg RSSI", justify="right", width=10, no_wrap=True)
    table.add_column("Activity", justify="left", width=51, no_wrap=True)

    MAX_BAR_LEN = 45
    FULL_BAR_PACKETS = 1000  # 1000 packets -> 50 chars

    for info, count, rssi, wfb, mcs in zip(channels, counts, avg_rssis, wfb_counts, wfb_max_mcs):
        ch = info['channel']
        freq = info['freq']

        # Default strings
        chan_str = str(ch)
        freq_str = str(freq)

        # If there is NO RSSI and NO packets for this channel, paint chan/freq green
        if count == 0 and rssi is None:
            chan_str = f"[green]{chan_str}[/green]"
            freq_str = f"[green]{freq_str}[/green]"

        # Yellow background + yellow block marker when WFB-NG packets seen on this channel
        if wfb > 0:
            chan_str = f"[yellow]█[/yellow][black on yellow]{ch}[/]"
            freq_str = f"[yellow]█[/yellow][black on yellow]{freq}[/]"

        # Highlight the currently scanned channel (first two columns) in black on white
        if ch == current_channel:
            # Override any previous color (e.g. green or yellow)
            chan_str = f"[black on white]{ch}[/]"
            freq_str = f"[black on white]{freq}[/]"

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

            # Color + symbol based on RSSI (your mapping)
            # > -60  -> strong signal
            # -75 < rssi <= -60 -> medium
            # <= -75 -> weak
            if rssi is None:
                color = "white"
                fill_char = "▁"
            elif rssi > -60:
                fill_char = "█"
                color = "red"
            elif rssi > -75:
                fill_char = "▆"
                color = "yellow"
            else:
                fill_char = "▁"
                color = "white"

            # --- BAR LENGTH (currently linear to packet count, clamped) ---
            if count <= 0:
                bar_len = 0
            else:
                # scale in [0,1]
                scale = count / (FULL_BAR_PACKETS * ListenIntervalPerChannel)
                # clamp 0..1
                if scale < 0:
                    scale = 0
                elif scale > 1:
                    scale = 1
                bar_len = int(round(scale * MAX_BAR_LEN))
                if bar_len == 0:
                    bar_len = 1  # show at least 1 char for non-zero count

            bar_chars = fill_char * bar_len
            bar = f"[{color}]{bar_chars}[/{color}]"

        if wfb > 0:
            mcs_label = str(mcs) if mcs is not None else "-"
            bar = f"[bold cyan]WFB packets={wfb} mcs:{mcs_label}[/bold cyan]"

        # Show the real packet count (not scaled)
        table.add_row(chan_str, freq_str, str(count), rssi_str, bar)

    return table


def signal_handler(sig, frame):
    global stats, rx1_thread, rx2_thread
    print("\n[*] Exiting...")
    if stats is not None:
        stats.running = False
    try:
        if rx1_thread is not None:
            rx1_thread.join(timeout=2)
        if rx2_thread is not None:
            rx2_thread.join(timeout=2)
    except Exception:
        pass
    sys.exit(0)


# === Keyboard listener to toggle bandwidth with SPACE ===
def find_wfb_channel():
    """Return the first channel number (scan order) with > 10 WFB packets, or None."""
    if stats is None or not scan_channels:
        return None
    all_s = stats.get_all_stats()
    for info in scan_channels:
        if all_s.get(info['channel'], {}).get('wfb_count', 0) > 10:
            return info['channel']
    return None


def apply_wfb_channel(channel_num):
    """Write channel_num into /etc/wifibroadcast5G.cfg via sed."""
    sed_expr = f's/^wifi_channel\\s*=.*/wifi_channel={channel_num}/'
    result = subprocess.run(
        ['sudo', 'sed', '-i', sed_expr, '/etc/wifibroadcast5G.cfg'],
        capture_output=True, text=True
    )
    return result.returncode == 0


def toggle_bandwidth():
    """Toggle global CHANNEL_HT_MODE / CURRENT_BW_MHZ between 20 and 40 MHz."""
    global CHANNEL_HT_MODE, CURRENT_BW_MHZ
    if CHANNEL_HT_MODE == "HT20":
        CHANNEL_HT_MODE = "HT40+"
        CURRENT_BW_MHZ = 40
    else:
        CHANNEL_HT_MODE = "HT20"
        CURRENT_BW_MHZ = 20
    console.print(f"[cyan]Toggled bandwidth to {CURRENT_BW_MHZ} MHz ({CHANNEL_HT_MODE})[/cyan]")


def keyboard_listener():
    """
    Listen for key presses in raw mode.
    SPACE        — toggle bandwidth between HT20 and HT40+.
    Ctrl+Enter   — write the first channel with >10 WFB packets to
                   /etc/wifibroadcast5G.cfg (sends \\n in most terminals).
    """
    # If stdin is not a TTY (e.g. some IDE debug consoles), just do nothing.
    if not sys.stdin.isatty():
        return

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        while True:
            ch = sys.stdin.read(1)
            if ch == " ":
                toggle_bandwidth()
            elif ch == "\n":  # Ctrl+Enter (most terminals send \n, plain Enter sends \r)
                target = find_wfb_channel()
                if target is None:
                    console.print("[yellow]Ctrl+Enter: no channel with >10 WFB packets found[/yellow]")
                elif apply_wfb_channel(target):
                    console.print(f"[bold green]Ctrl+Enter: WFB channel set to {target}[/bold green]")
                else:
                    console.print(f"[bold red]Ctrl+Enter: failed to write channel {target} to config[/bold red]")
    except Exception:
        pass
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def main():
    global freq_map, ch_num, current_channel, current_freq
    global stats, rx1_thread, rx2_thread
    global CHANNEL_HT_MODE, CURRENT_BW_MHZ
    global ListenIntervalPerChannel
    global scan_channels
    global current_regdomain

    # --- Command line argument parsing (positional start/end channels + bandwidth) ---
    parser = argparse.ArgumentParser(
        description="Passive 5 GHz Wi-Fi scanner with per-channel RSSI and packet counts."
    )
    # start_channel and end_channel are optional positional arguments:
    #   python3 scanner.py           -> full range, default 40 MHz (as coded here)
    #   python3 scanner.py 100       -> start=100, end=max
    #   python3 scanner.py 100 136   -> start=100, end=136
    #   python3 scanner.py 100 136 20 -> start=100, end=136, 20 MHz (HT20)
    parser.add_argument(
        "start_channel",
        type=int,
        nargs="?",
        help="Start channel (if not exact, uses nearest smaller real channel)."
    )
    parser.add_argument(
        "end_channel",
        type=int,
        nargs="?",
        help="End channel (if not exact, uses nearest bigger real channel)."
    )
    parser.add_argument(
        "bw",
        type=int,
        nargs="?",
        choices=[20, 40],
        help="Channel bandwidth in MHz (20 or 40). Default: 40."
    )
    args = parser.parse_args()

    # Determine bandwidth / HT mode (initial value, can be toggled later with SPACE)
    if args.bw == 20:
        CHANNEL_HT_MODE = "HT20"
        CURRENT_BW_MHZ = 20
    else:
        CHANNEL_HT_MODE = "HT40+"
        CURRENT_BW_MHZ = 40

    adapters = enumerate_long_wifi_adapters()
    if len(adapters) < 1:
        print("ERROR: No Wi-Fi adapters found with >=10 character names. Exiting.")
        sys.exit(1)

    RX1 = adapters[0]
    RX2 = adapters[1] if len(adapters) > 1 else None

    if RX2:
        print(f"Using RX1: {RX1}, RX2: {RX2}")
    else:
        print(f"Using single adapter RX1: {RX1}")

    print(f"[*] Using channel bandwidth: {CURRENT_BW_MHZ} MHz ({CHANNEL_HT_MODE})")
    print("[*] Press SPACE to toggle between 20 MHz (HT20) and 40 MHz (HT40+)")
    print("[*] Press Ctrl+Enter to write the first WFB channel (>10 pkts) to /etc/wifibroadcast5G.cfg")

    signal.signal(signal.SIGINT, signal_handler)

    current_regdomain = get_regdomain()
    if current_regdomain != 'BG':
        print(f"[*] Regulatory domain is '{current_regdomain}', setting to BG...")
        subprocess.run(['sudo', 'iw', 'reg', 'set', 'BG'], check=True)
        current_regdomain = 'BG'
    else:
        print(f"[*] Regulatory domain already BG.")

    print(f"[*] Setting {RX1} to monitor mode...")
    set_monitor_mode(RX1)
    if RX2:
        print(f"[*] Setting {RX2} to monitor mode...")
        set_monitor_mode(RX2)

    print(f"[*] Extracting supported channels (from {RX1})...")
    channels = get_supported_channels_and_freqs(RX1)
    if not channels:
        print("No channels found. Exiting.")
        sys.exit(1)

    # Sort channels by channel number so "smaller/bigger" logic is well-defined
    channels.sort(key=lambda info: info['channel'])

    # Apply start / end channel constraints from CLI, if provided
    all_channel_numbers = [info['channel'] for info in channels]

    effective_start = all_channel_numbers[0]
    effective_end = all_channel_numbers[-1]

    # Handle positional start_channel
    if args.start_channel is not None:
        desired = args.start_channel
        if desired in all_channel_numbers:
            effective_start = desired
        else:
            smaller = [ch for ch in all_channel_numbers if ch < desired]
            if smaller:
                effective_start = smaller[-1]  # nearest smaller real channel
            else:
                # no smaller channel; fall back to smallest
                effective_start = all_channel_numbers[0]

    # Handle positional end_channel (if provided)
    if args.end_channel is not None:
        desired = args.end_channel
        if desired in all_channel_numbers:
            effective_end = desired
        else:
            larger = [ch for ch in all_channel_numbers if ch > desired]
            if larger:
                effective_end = larger[0]  # nearest bigger real channel
            else:
                # no bigger channel; fall back to largest
                effective_end = all_channel_numbers[-1]

    # Validate resulting range
    if effective_start > effective_end:
        print(f"ERROR: Effective start channel {effective_start} "
              f"is greater than effective end channel {effective_end}. Exiting.")
        sys.exit(1)

    # Keep only channels within [effective_start, effective_end]
    channels = [
        info for info in channels
        if effective_start <= info['channel'] <= effective_end
    ]

    print(f"[*] Using channels in range "
          f"{effective_start}-{effective_end}: {', '.join(str(c['channel']) for c in channels)}")

    freq_map = {info['channel']: info['freq'] for info in channels}
    if not channels:
        print("No channels left after applying range. Exiting.")
        sys.exit(1)
    print(f"[*] Found {len(channels)} channels.")

    # --- Choose dwell time per channel based on number of channels ---
    n_ch = len(channels)
    if n_ch < 10:
        ListenIntervalPerChannel = 0.4
    elif n_ch < 15:
        ListenIntervalPerChannel = 0.3
    elif n_ch < 20:
        ListenIntervalPerChannel = 0.2
    else:
        ListenIntervalPerChannel = 0.1
    print(f"[*] Dwell per channel: {ListenIntervalPerChannel:.3f} s")

    # Expose the final channel list to keyboard actions
    scan_channels = channels

    # Reverse map: freq -> channel
    channel_by_freq = {info['freq']: info['channel'] for info in channels}
    channel_numbers = [info['channel'] for info in channels]

    # Initialize global stats now that we know the channel numbers
    stats = GlobalStats(channel_numbers)

    # start sniffers on available adapters
    rx1_thread = threading.Thread(
        target=rx_sniffer, args=(stats, RX1, channel_by_freq), daemon=True
    )
    stats.running = True
    rx1_thread.start()

    if RX2:
        rx2_thread = threading.Thread(
            target=rx_sniffer, args=(stats, RX2, channel_by_freq), daemon=True
        )
        rx2_thread.start()

    # start keyboard listener thread (for SPACE toggle)
    kb_thread = threading.Thread(target=keyboard_listener, daemon=True)
    kb_thread.start()

    print("[*] Starting passive RSSI + packet count scan. Ctrl+C to exit.")

    # Per-channel values used for display (rolling window)
    counts = [0] * len(channels)
    avg_rssis = [None] * len(channels)
    wfb_counts = [0] * len(channels)
    wfb_max_mcs = [None] * len(channels)

    # Channels that failed to tune on any adapter and should be ignored
    ignored_channels = set()

    # Live console UI
    with Live(console=console, screen=True, auto_refresh=False) as live:
        while True:
            # If all channels are ignored, auto-switch bandwidth and reset ignore list
            if channels and len(ignored_channels) == len(channels):
                console.print("[magenta]All channels failed in current BW, switching bandwidth automatically...[/magenta]")
                toggle_bandwidth()
                ignored_channels.clear()
                # small pause to avoid thrashing
                time.sleep(0.2)

            current_regdomain = get_regdomain()

            # Scan all channels in order
            for idx, ch_info in enumerate(channels):
                ch_num = ch_info['channel']
                current_channel = ch_num
                current_freq = ch_info['freq']

                # Skip channels that previously failed
                if ch_num in ignored_channels:
                    continue

                # Reset stats for THIS channel before scanning it
                stats.reset_channel(ch_num)

                # Try setting channel on all available adapters
                any_success = False

                # RX1 is always present
                try:
                    set_channel(RX1, ch_num)
                    any_success = True
                except subprocess.CalledProcessError:
                    pass

                # RX2 is optional
                if RX2 is not None:
                    try:
                        set_channel(RX2, ch_num)
                        any_success = True
                    except subprocess.CalledProcessError:
                        pass

                # If all adapters failed for this channel, mark it as ignored
                if not any_success:
                    ignored_channels.add(ch_num)
                    # Clear local display stats for this channel
                    counts[idx] = 0
                    avg_rssis[idx] = None
                    continue  # move on to next channel

                # Otherwise, we successfully set it on at least one adapter
                time.sleep(ListenIntervalPerChannel)  # dwell time

                # Snapshot of stats for ALL channels (no reset here)
                all_stats = stats.get_all_stats()
                for i, info in enumerate(channels):
                    ch_i = info['channel']

                    if ch_i in ignored_channels:
                        counts[i] = 0
                        avg_rssis[i] = None
                        wfb_counts[i] = 0
                        wfb_max_mcs[i] = None
                        continue

                    ch_stats = all_stats.get(ch_i, None)
                    if ch_stats is None:
                        counts[i] = 0
                        avg_rssis[i] = None
                        wfb_counts[i] = 0
                        wfb_max_mcs[i] = None
                    else:
                        counts[i] = ch_stats["packet_count"]
                        avg_rssis[i] = ch_stats["avg_rssi"]
                        wfb_counts[i] = ch_stats["wfb_count"]
                        wfb_max_mcs[i] = ch_stats["wfb_max_mcs"]

                # Build filtered lists without ignored channels for display
                visible_channels = []
                visible_counts = []
                visible_avg_rssis = []
                visible_wfb_counts = []
                visible_wfb_max_mcs = []

                for info, cnt, rssi, wfb, mcs in zip(channels, counts, avg_rssis, wfb_counts, wfb_max_mcs):
                    if info['channel'] in ignored_channels:
                        continue
                    visible_channels.append(info)
                    visible_counts.append(cnt)
                    visible_avg_rssis.append(rssi)
                    visible_wfb_counts.append(wfb)
                    visible_wfb_max_mcs.append(mcs)

                # Update display on every frequency change
                table = make_table(visible_channels, visible_counts, visible_avg_rssis, visible_wfb_counts, visible_wfb_max_mcs, current_channel)
                live.update(table, refresh=True)

            # small pause between sweeps
            time.sleep(0.05)


if __name__ == '__main__':
    main()
