#!/usr/bin/env python3
import os
import sys
import time
import signal
import argparse
import subprocess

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


def run_passive_scan(iface: str):
    """
    Run a passive scan on the interface. This can take a few seconds.
    Output is discarded; we just wait for it to finish.
    """
    console.log(f"Running passive scan on {iface}...")
    try:
        subprocess.run(
            ["sudo", "iw", iface, "scan", "passive"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )
    except subprocess.CalledProcessError as e:
        console.print(f"[red]ERROR:[/red] iw scan failed on {iface}: {e}")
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
        console.print(f"[red]ERROR:[/red] chan_info not found: {path}")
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

    # Skip the header and (optional) underline-like header line
    idx += 1  # move past header
    # The next line may still be header-like (depends on driver format);
    # we treat all subsequent lines that have numbers as data.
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


def make_table(iface: str, bw: str, rows):
    """
    Build a Rich table similar in style to your original scanner table,
    but showing the rtl88x2eu utilization stats.
    """
    title_bw = bw if bw is not None else "unknown BW"
    table = Table(
        title=f"RTL88x2EU Channel Utilization ({iface}, {title_bw})",
        expand=False,
    )

    table.add_column("Idx", justify="right", width=4, no_wrap=True)
    table.add_column("CH", justify="right", width=4, no_wrap=True)
    table.add_column("Quality (%)", justify="right", width=12, no_wrap=True)
    table.add_column("Avail (%)", justify="right", width=10, no_wrap=True)
    table.add_column("Util (%)", justify="right", width=9, no_wrap=True)
    table.add_column("WiFi Util (%)", justify="right", width=13, no_wrap=True)
    table.add_column("Interf (%)", justify="right", width=10, no_wrap=True)
    table.add_column("Activity", justify="left", width=40, no_wrap=True)

    MAX_BAR_LEN = 40

    for r in rows:
        idx = str(r["index"])
        ch = str(r["ch"])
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
            idx,
            ch,
            q_str,
            a_str,
            u_str,
            wu_str,
            i_str,
            bar,
        )

    return table


def main():
    parser = argparse.ArgumentParser(
        description="Show rtl88x2eu chan_info in a Rich table."
    )
    parser.add_argument(
        "iface",
        nargs="?",
        help="Interface name (e.g. wlx84fc14118093). If omitted, auto-detect.",
    )
    parser.add_argument(
        "-i",
        "--interval",
        type=float,
        default=5.0,
        help="Seconds between scans (default: 5.0).",
    )
    args = parser.parse_args()

    signal.signal(signal.SIGINT, signal_handler)

    if args.iface:
        iface = args.iface
    else:
        interfaces = enumerate_8812eu2_interfaces()
        if not interfaces:
            console.print(
                "[red]ERROR:[/red] No rtl88x2eu interfaces with chan_info found under /proc/net/rtl88x2eu."
            )
            sys.exit(1)
        iface = interfaces[0]
        console.print(
            f"[*] Auto-detected rtl88x2eu interface: [cyan]{iface}[/cyan]"
        )

    chan_info_path = os.path.join("/proc/net/rtl88x2eu", iface, "chan_info")
    if not os.path.isfile(chan_info_path):
        console.print(
            f"[red]ERROR:[/red] {chan_info_path} does not exist. Is the driver loaded and interface correct?"
        )
        sys.exit(1)

    console.print(
        f"[*] Using interface [cyan]{iface}[/cyan]. Press Ctrl+C to exit."
    )

    with Live(console=console, screen=True, auto_refresh=False) as live:
        while RUNNING:
            ok = run_passive_scan(iface)
            if not ok:
                time.sleep(args.interval)
                continue

            bw, rows = parse_chan_info(iface)
            if not rows:
                console.print(
                    "[yellow]Warning:[/yellow] No data rows parsed from chan_info."
                )
                time.sleep(args.interval)
                continue

            table = make_table(iface, bw, rows)
            live.update(table, refresh=True)

            time.sleep(args.interval)


if __name__ == "__main__":
    main()
