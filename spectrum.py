import subprocess
import re
import time
from scapy.all import RadioTap, Dot11, sendp

WIFI_ID = 'wlxc8fe0f47c002'
PACKET_COUNT = 10
PACKET_LEN = 1400
PACKET_PAYLOAD = b'z' * PACKET_LEN
DELAY_BETWEEN_CHANNELS = 0.05  # 50ms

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
    # Radiotap with MCS fields as "notdecoded" (bytes)
    # MCS field in Radiotap:
    # - 1 byte: MCS known (0x07 = bandwidth, MCS index, guard interval known)
    # - 1 byte: MCS flags (0 = 20MHz, long GI)
    # - 1 byte: MCS index (0 for MCS 0)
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

def main():
    print(f"[*] Setting interface {WIFI_ID} to monitor mode...")
    set_monitor_mode(WIFI_ID)
    print(f"[*] Extracting supported channels...")
    channels = get_supported_channels_and_freqs(WIFI_ID)
    print(f"[*] Found {len(channels)} supported channels.")
    for ch in channels:
        channel_num = ch['channel']
        freq = ch['freq']
        print(f"[*] Switching to channel {channel_num} ({freq} MHz)")

        try:
            set_channel(WIFI_ID, channel_num)
        except subprocess.CalledProcessError as e:
            print(f"[!] Skipping channel {channel_num} ({freq} MHz): {e}")
            continue  # skip to next channel


        inject_packets_mcs0(WIFI_ID, PACKET_COUNT, PACKET_PAYLOAD)
        print(f"[*] Injected {PACKET_COUNT} packets on channel {channel_num} ({freq} MHz)")
        time.sleep(DELAY_BETWEEN_CHANNELS)        

if __name__ == '__main__':
    main()
