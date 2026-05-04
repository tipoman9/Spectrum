#!/usr/bin/env python3
import os
import sys
import time
import signal
import argparse
import subprocess
import threading
import re

from rich.console import Console
from rich.live import Live
from rich.table import Table

console = Console()

RUNNING = True


def signal_handler(sig, frame):
    global RUNNING
    RUNNING = False
    console.print("\n[*] Exiting...")
    sys.exit(0)


def enumerate_8812eu2_interfaces():
    """
    Enumerate interfaces that have rtl88x2eu chan_info under /proc/net/rtl88x2eu.
    i.e. /proc/net/rtl88x2eu/<iface>/chan_info must exist.
    """
    base = "/proc/net/rtl88x2eu"
    if not os.path.isdir(base):
        return []

    interfaces = []
    for name in os.listdir(base):
        chan_info_path = os.path.join(base, name, "chan_info")
        if os.path.isfile(chan_info_path):
            interfaces.append(name)
    interfaces.sort()
    return interfaces


def run_passive_scan(iface: str, scan_freqs=None):
    """
    Run a passive scan on the interface. This can take a few seconds.
    If scan_freqs is provided (list of MHz ints), scan only those frequencies:
        sudo iw <iface> scan freq f1 f2 ... passive
    Otherwise:
        sudo iw <iface> scan passive
    """
    if scan_freqs:
        freq_strs = [str(f) for f in scan_freqs]
        cmd = ["sudo", "-n", "iw", iface, "scan", "freq", *freq_strs, "passive"]
    else:
        cmd = ["sudo", "-n", "iw", iface, "scan", "passive"]

    try:
        subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            check=True,
        )
    except subprocess.CalledProcessError:
        return False
    return True


def parse_chan_info(iface: str):
    """
    Parse /proc/net/rtl88x2eu/<iface>/chan_info and return:
    - bw: bandwidth string (e.g. '20MHz')
    - rows: list of dicts for each channel
    """
    path = os.path.join("/proc/net/rtl88x2eu", iface, "chan_info")

    if not os.path.isfile(path):
        return None, []

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        lines = [line.rstrip("\n") for line in f]

    if not lines:
        return None, []

    # First line is "BW  20MHz" (example)
    bw = None
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip()
        if line.startswith("BW"):
            parts = line.split()
            if len(parts) >= 2:
                bw = parts[1]  # e.g. 20MHz
            idx += 1
            break
        idx += 1

    # Skip until we hit the header line starting with "Index"
    while idx < len(lines) and not lines[idx].lstrip().startswith("Index"):
        idx += 1

    # Skip the header line itself
    idx += 1

    rows = []
    for line in lines[idx:]:
        stripped = line.strip()
        if not stripped:
            continue

        parts = stripped.split()
        # Expecting: Index  CH  Quality(%)  Availability(%)  Utilization(%)  WIFI Util(%)  Interference Util(%)
        if len(parts) < 7:
            continue

        try:
            index = int(parts[0])
            ch = int(parts[1])
            quality = int(parts[2])
            availability = int(parts[3])
            util = int(parts[4])
            wifi_util = int(parts[5])
            interference = int(parts[6])
        except ValueError:
            # Not a data line
            continue

        rows.append(
            {
                "index": index,
                "ch": ch,
                "quality": quality,
                "availability": availability,
                "util": util,
                "wifi_util": wifi_util,
                "interference": interference,
            }
        )

    return bw, rows


# Cache for channel->frequency maps, built once per interface
_channel_freq_cache: dict = {}


def channel_to_freq_mhz(channel: int):
    """
    Best-effort conversion from channel number to center frequency in MHz.
    Used as a fallback when iw-derived mapping is unavailable.
    """
    if channel == 14:
        return 2484
    if 1 <= channel <= 13:
        return 2407 + (5 * channel)

    # 5 GHz common channel numbering
    if 32 <= channel <= 177:
        return 5000 + (5 * channel)

    return None


def get_channel_freq_map(iface: str):
    """
    Use 'iw dev <iface> info' and 'iw phy <phy> info' to build a mapping:
        channel_number -> frequency (MHz)
    Result is cached after the first call for each interface.
    """
    if iface in _channel_freq_cache:
        return _channel_freq_cache[iface]

    try:
        phy = subprocess.check_output(
            f"iw dev {iface} info | awk '/wiphy/ {{print \"phy\"$2}}'",
            shell=True,
            text=True,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ).strip()
    except subprocess.CalledProcessError:
        return {}

    try:
        iw_list = subprocess.check_output(
            ["sudo", "-n", "iw", "phy", phy, "info"],
            text=True,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except subprocess.CalledProcessError:
        return {}

    channel_freqs = {}
    # Example line: " * 5745 MHz [149] ..."
    freq_match_re = re.compile(r"\s*\*\s*(\d+)\s+MHz\s+\[([0-9]+)\]")

    for line in iw_list.splitlines():
        m = freq_match_re.match(line)
        if not m:
            continue
        freq = int(m.group(1))
        ch = int(m.group(2))
        if ch not in channel_freqs:
            channel_freqs[ch] = freq

    _channel_freq_cache[iface] = channel_freqs
    return channel_freqs


def make_table(iface: str, bw: str, rows, channel_freqs):
    """
    Build a Rich table similar in style to your original scanner table,
    but showing the rtl88x2eu utilization stats, with a frequency column
    immediately after the channel number.
    """
    title_bw = bw if bw is not None else "unknown BW"
    table = Table(
        title=f"RTL88x2EU Channel Utilization ({iface}, {title_bw})",
        expand=False,
    )

    table.add_column("CH", justify="right", width=3, no_wrap=True)
    table.add_column("Freq (MHz)", justify="right", width=5, no_wrap=True)
    table.add_column("Quality (%)", justify="right", width=6, no_wrap=True)
    table.add_column("Avail (%)", justify="right", width=6, no_wrap=True)
    table.add_column("Util (%)", justify="right", width=6, no_wrap=True)
    table.add_column("WiFi (%)", justify="right", width=6, no_wrap=True)
    table.add_column("Interf (%)", justify="right", width=6, no_wrap=True)
    table.add_column("Activity", justify="left", width=20, no_wrap=True)

    MAX_BAR_LEN = 20

    for r in rows:
        ch_num = r["ch"]
        ch_str = str(ch_num)

        freq = channel_freqs.get(ch_num)
        if freq is None:
            freq = channel_to_freq_mhz(ch_num)
        freq_str = str(freq) if freq is not None else "-"

        quality = r["quality"]
        availability = r["availability"]
        util = r["util"]
        wifi_util = r["wifi_util"]
        interference = r["interference"]

        q_str = str(quality)
        a_str = str(availability)
        u_str = str(util)
        wu_str = str(wifi_util)
        i_str = str(interference)

        # Color code quality / availability a bit
        if quality >= 90:
            q_str = f"[green]{q_str}[/green]"
        elif quality >= 70:
            q_str = f"[yellow]{q_str}[/yellow]"
        else:
            q_str = f"[red]{q_str}[/red]"

        if availability >= 90:
            a_str = f"[green]{a_str}[/green]"
        elif availability >= 70:
            a_str = f"[yellow]{a_str}[/yellow]"
        else:
            a_str = f"[red]{a_str}[/red]"

        # Activity bar based primarily on Utilization(%)
        if util <= 0:
            bar = "[dim]·[/dim]"
        else:
            # Length proportional to util% (0–100 mapped to 0–MAX_BAR_LEN)
            bar_len = int(round(util / 100.0 * MAX_BAR_LEN))
            if bar_len <= 0:
                bar_len = 1

            # Color based on utilization
            if util < 20:
                color = "green"
            elif util < 60:
                color = "yellow"
            else:
                color = "red"

            bar_chars = "█" * bar_len
            bar = f"[{color}]{bar_chars}[/{color}]"

        table.add_row(
            ch_str,
            freq_str,
            q_str,
            a_str,
            u_str,
            wu_str,
            i_str,
            bar,
        )

    return table


def _scan_worker(iface, stagger_delay, args, live, lock):
    """
    Worker run inside a thread for one interface.
    Sleeps stagger_delay seconds, performs the passive scan, parses the
    result and immediately refreshes the shared Live table.
    """
    try:
        min_ch = args.min_ch
        max_ch = args.max_ch

        time.sleep(stagger_delay)
        if not RUNNING:
            return

        # Build channel -> frequency map for this interface
        channel_freqs = get_channel_freq_map(iface)

        # Pre-parse existing chan_info to build the targeted scan frequency list
        pre_bw, pre_rows = parse_chan_info(iface)

        scan_freqs = None
        if channel_freqs and pre_rows:
            filtered_channels = []
            for r in pre_rows:
                ch = r.get("ch")
                if ch is None:
                    continue
                if min_ch is not None and ch < min_ch:
                    continue
                if max_ch is not None and ch > max_ch:
                    continue
                freq = channel_freqs.get(ch)
                if freq is not None:
                    filtered_channels.append((ch, freq))

            if not filtered_channels:
                for ch, freq in channel_freqs.items():
                    if min_ch is not None and ch < min_ch:
                        continue
                    if max_ch is not None and ch > max_ch:
                        continue
                    filtered_channels.append((ch, freq))

            filtered_channels.sort(key=lambda x: x[0])
            scan_freqs = [freq for _, freq in filtered_channels]

        ok = run_passive_scan(iface, scan_freqs=scan_freqs)
        if not ok:
            return

        # Parse fresh chan_info immediately after the scan returns
        bw, rows = parse_chan_info(iface)
        if not rows:
            return

        # Apply channel range filter
        if min_ch is not None or max_ch is not None:
            rows = [
                r for r in rows
                if (min_ch is None or r["ch"] >= min_ch)
                and (max_ch is None or r["ch"] <= max_ch)
            ]

        if not rows:
            return

        table = make_table(iface, bw, rows, channel_freqs)
        with lock:
            live.update(table, refresh=True)
    except Exception:
        pass  # Never let thread exceptions reach stderr and corrupt the display


def main():
    parser = argparse.ArgumentParser(
        description="Show rtl88x2eu chan_info in a Rich table."
    )
    parser.add_argument(
        "min_ch",
        nargs="?",
        type=int,
        help="Minimum channel number (inclusive) to scan/display.",
    )
    parser.add_argument(
        "max_ch",
        nargs="?",
        type=int,
        help="Maximum channel number (inclusive) to scan/display.",
    )
    parser.add_argument(
        "-i",
        "--interval",
        type=float,
        default=0.2,
        help="Seconds between scans (default: 5.0).",
    )
    args = parser.parse_args()

    signal.signal(signal.SIGINT, signal_handler)

    interfaces = enumerate_8812eu2_interfaces()
    if not interfaces:
        console.print(
            "[red]ERROR:[/red] No rtl88x2eu interfaces with chan_info found under /proc/net/rtl88x2eu."
        )
        sys.exit(1)

    console.print(
        f"[*] Auto-detected {len(interfaces)} rtl88x2eu interface(s): "
        + ", ".join(f"[cyan]{i}[/cyan]" for i in interfaces)
    )

    if args.min_ch is not None and args.max_ch is not None and args.min_ch > args.max_ch:
        console.print(
            f"[red]ERROR:[/red] min_ch ({args.min_ch}) is greater than max_ch ({args.max_ch})."
        )
        sys.exit(1)

    console.print("[*] Press Ctrl+C to exit.")

    # Warm up sudo credentials now (with a tty available) so that all
    # subsequent `sudo -n` calls inside the Live session succeed without
    # sudo needing to write a password prompt to /dev/tty.
    subprocess.run(["sudo", "-v"], check=False)

    lock = threading.Lock()

    with Live(console=console, screen=True, auto_refresh=False) as live:
        while RUNNING:
            threads = [
                threading.Thread(
                    target=_scan_worker,
                    args=(iface, idx * 1.0, args, live, lock),
                    daemon=True,
                )
                for idx, iface in enumerate(interfaces)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            # Brief pause between full scan rounds
            time.sleep(args.interval)


if __name__ == "__main__":
    main()
