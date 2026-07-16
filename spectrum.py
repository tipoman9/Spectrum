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


def enumerate_long_wifi_adapters():
    result = subprocess.check_output(
        "iwconfig 2>&1 | grep '^wlx' | awk '{print $1}' | sort",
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


PACKET_COUNT = 10
PACKET_LEN = 1400
PACKET_PAYLOAD = b'z' * PACKET_LEN
ZZZ_PREFIX = b'z' * 16
SETTLE_DELAY = 0.010           # seconds between channel switch and first TX
DELAY_BETWEEN_CHANNELS = 0.02  # seconds after TX before reading stats
REFRESH_INTERVAL = 0.02        # seconds between full chart redraws


class RssiStats:
    """Per-channel RSSI accumulators. Packets self-route via their radiotap ChannelFrequency."""
    def __init__(self, channels):
        self.running = True
        self.lock = threading.Lock()
        self.known   = {ch: {'count': 0, 'total': 0, 'min': None, 'max': None} for ch in channels}
        self.unknown = {ch: {'count': 0, 'max': None} for ch in channels}

    def update(self, channel, rssi, known):
        with self.lock:
            if known:
                b = self.known.get(channel)
                if b is None:
                    return
                b['count'] += 1
                b['total'] += rssi
                if b['min'] is None or rssi < b['min']:
                    b['min'] = rssi
                if b['max'] is None or rssi > b['max']:
                    b['max'] = rssi
            else:
                b = self.unknown.get(channel)
                if b is None:
                    return
                b['count'] += 1
                if b['max'] is None or rssi > b['max']:
                    b['max'] = rssi

    def reset_channel(self, channel):
        with self.lock:
            self.known[channel]   = {'count': 0, 'total': 0, 'min': None, 'max': None}
            self.unknown[channel] = {'count': 0, 'max': None}

    def get_channel_stats(self, channel):
        with self.lock:
            k = self.known.get(channel, {'count': 0, 'total': 0, 'min': None, 'max': None})
            u = self.unknown.get(channel, {'count': 0, 'max': None})
            avg = k['total'] / k['count'] if k['count'] > 0 else None
            return {
                'matching_packets': k['count'],
                'min_rssi': k['min'],
                'max_rssi': k['max'],
                'avg_rssi': avg,
                'unknown_packets': u['count'],
                'unknown_max_rssi': u['max'],
            }


def set_monitor_mode(wifi_id):
    subprocess.run(['sudo', 'ip', 'link', 'set', wifi_id, 'down'], check=True)
    subprocess.run(['sudo', 'iw', 'dev', wifi_id, 'set', 'monitor', 'otherbss'], check=True)
    subprocess.run(['sudo', 'ip', 'link', 'set', wifi_id, 'up'], check=True)

def set_txpower(wifi_id, mbm):
    subprocess.run(['sudo', 'iw', 'dev', wifi_id, 'set', 'txpower', 'fixed', str(mbm)], check=True)

def disable_stbc(wifi_id):
    """Reload 8812eu driver with TX STBC disabled."""
    cmd = ['sudo', 'modprobe', '8812eu', 'rtw_stbc_cap=17']
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[!] Could not disable STBC on {wifi_id}: {result.stderr.strip()}")
        print(f"    cmd: {' '.join(cmd)}")
    else:
        print(f"[*] STBC TX disabled on {wifi_id}")

def get_supported_channels_and_freqs():
    iw_list = subprocess.check_output(['sudo', 'iw', 'list'], text=True)
    seen = set()
    channel_info = []
    for line in iw_list.splitlines():
        freq_match = re.match(r'\s*\*\s*(\d+) MHz \[([0-9]+)\]', line)
        if freq_match:
            freq = int(freq_match.group(1))
            channel = int(freq_match.group(2))
            if 4900 <= freq <= 6000 and channel not in seen:
                seen.add(channel)
                channel_info.append({'channel': channel, 'freq': freq})
    return channel_info

def set_channel(wifi_id, channel):
    cmd = ['sudo', 'iw', 'dev', wifi_id, 'set', 'channel', str(channel), 'HT20']
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, cmd, result.stdout, result.stderr)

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
    try:
        sendp(packet, iface=wifi_id, count=count, inter=0.00, verbose=0)
        return True
    except Exception as e:
        print(f"[!] TX error on {wifi_id}: {e}")
        return False

def rx_sniffer(stats: RssiStats, rx_iface: str, channel_by_freq: dict):
    """Attribute each sniffed packet to the channel reported in its radiotap header."""
    def handle_packet(pkt):
        if not pkt.haslayer(RadioTap):
            return
        rssi = getattr(pkt[RadioTap], 'dBm_AntSignal', None)
        if rssi is None:
            return
        # Route by hardware-reported frequency, not the current tuned channel
        pkt_freq = getattr(pkt, 'ChannelFrequency', None)
        if pkt_freq is None:
            return
        ch = channel_by_freq.get(pkt_freq)
        if ch is None:
            return
        known = False
        if pkt.haslayer(Dot11):
            raw = bytes(pkt[Dot11].payload)
            known = len(raw) >= 16 and raw[:16] == ZZZ_PREFIX
        stats.update(ch, rssi, known)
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


def main():
    stats = None
    rx_thread = None

    def signal_handler(*_):
        print("\n[*] Exiting...")
        if stats is not None:
            stats.running = False
        if rx_thread is not None:
            rx_thread.join(timeout=2)
        plt.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)

    print(f"[*] Setting {TX_WLAN} and {RX_WLAN} to monitor mode...")
    set_monitor_mode(TX_WLAN)
    disable_stbc(TX_WLAN)
    set_txpower(TX_WLAN, 1)
    set_monitor_mode(RX_WLAN)
    print(f"[*] Extracting supported channels (from {TX_WLAN})...")
    channels = get_supported_channels_and_freqs()
    print(f"[*] Found {len(channels)} supported channels.")

    # Discover valid channels before starting the sniffer so ambient packets
    # accumulated during discovery don't contaminate the first channel's stats.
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
        plt.pause(0.01)

    if not valid_channels:
        print("No valid channels found. Exiting.")
        plt.close()
        return

    # Reverse map: freq -> channel, passed to sniffer for hardware-frequency attribution
    channel_by_freq = {freq: ch for ch, freq in channel_freq_map.items()}

    stats = RssiStats(valid_channels)
    rx_thread = threading.Thread(target=rx_sniffer, args=(stats, RX_WLAN, channel_by_freq), daemon=True)
    rx_thread.start()

    print("[*] Starting channel scan loop. Press Ctrl+C to exit.")

    zero_sweep_count = 0        # consecutive sweeps with no matched packets on any channel
    TX_DEAD_THRESHOLD = 2       # reinitialize TX after this many dead sweeps
    REINIT_INTERVAL = 10        # full adapter reinit every N sweeps
    sweep_count = 0

    def reinit_adapters():
        nonlocal rx_thread
        print("[*] Periodic reinit: resetting both adapters...")
        stats.running = False
        rx_thread.join(timeout=3)
        set_monitor_mode(TX_WLAN)
        disable_stbc(TX_WLAN)
        set_txpower(TX_WLAN, 1)
        set_monitor_mode(RX_WLAN)
        stats.running = True
        rx_thread = threading.Thread(target=rx_sniffer, args=(stats, RX_WLAN, channel_by_freq), daemon=True)
        rx_thread.start()

    while True:
        sweep_count += 1
        if sweep_count % REINIT_INTERVAL == 0:
            reinit_adapters()

        avg_rssi_per_channel = []
        freqs = []
        unknown_max_per_channel = []
        loss_indices = []
        sweep_matched = 0

        for channel_num in valid_channels[:]:
            freq = channel_freq_map[channel_num]
            try:
                set_channel(RX_WLAN, channel_num)
                set_channel(TX_WLAN, channel_num)
            except subprocess.CalledProcessError as e:
                cmd_str = ' '.join(e.cmd)
                print(f"[!] Ch {channel_num} ({freq} MHz) disabled, dropping from scan.")
                print(f"    cmd : {cmd_str}")
                print(f"    err : {e.stderr.strip()}")
                valid_channels.remove(channel_num)
                continue

            # Clear this channel's window after the switch so late packets from the
            # previous sweep and any residue during retuning are excluded.
            stats.reset_channel(channel_num)
            # Let the driver finish retuning before transmitting
            time.sleep(SETTLE_DELAY)

            inject_packets_mcs0(TX_WLAN, PACKET_COUNT, PACKET_PAYLOAD)
            time.sleep(DELAY_BETWEEN_CHANNELS)

            stats_dict = stats.get_channel_stats(channel_num)
            avg = stats_dict['avg_rssi']
            avg_rssi_per_channel.append(avg if avg is not None else float('nan'))
            freqs.append(freq)
            unknown_max_per_channel.append(
                stats_dict['unknown_max_rssi'] if stats_dict['unknown_max_rssi'] is not None else float('nan')
            )

            if stats_dict['matching_packets'] < PACKET_COUNT:
                loss_indices.append(len(freqs) - 1)

            sweep_matched += stats_dict['matching_packets']

            avg_str = f"{avg:.2f}" if avg is not None else "None"
            print(f"[*] Ch {channel_num} ({freq} MHz): "
                  f"match={stats_dict['matching_packets']} "
                  f"min={stats_dict['min_rssi']} "
                  f"max={stats_dict['max_rssi']} "
                  f"avg={avg_str} "
                  f"| unknown={stats_dict['unknown_packets']} max={stats_dict['unknown_max_rssi']}")

        if sweep_matched == 0:
            zero_sweep_count += 1
            if zero_sweep_count >= TX_DEAD_THRESHOLD:
                print(f"[!] TX dead for {zero_sweep_count} sweeps, reinitializing {TX_WLAN}...")
                try:
                    set_monitor_mode(TX_WLAN)
                    disable_stbc(TX_WLAN)
                    set_txpower(TX_WLAN, 1)
                    zero_sweep_count = 0
                except subprocess.CalledProcessError as e:
                    print(f"[!] TX reinitialization failed: {e}")
        else:
            zero_sweep_count = 0

        draw_full_chart(freqs, avg_rssi_per_channel, unknown_max_per_channel, loss_indices, ax)
        plt.pause(0.1)
        time.sleep(REFRESH_INTERVAL)


if __name__ == '__main__':
    main()
