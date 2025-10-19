#!/usr/bin/env python3
"""
LanSentry - prototype
Features:
 - ARP spoofing detection (monitor IP->MAC mapping conflicts)
 - DHCP spoofing detection (monitor DHCP Offer servers)
 - Rogue AP detection (monitor 802.11 beacon/probe responses)
 - Alerts: console + file log + optional Slack webhook / SMTP email
Requirements: scapy, requests (if using Slack)
Run as root.
"""

import logging
import argparse
import time
from collections import defaultdict
from datetime import datetime
from threading import Thread

from scapy.all import sniff, ARP, Ether, BOOTP, DHCP, UDP ,IP
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt

# Optional: Slack notifications
try:
    import requests
except Exception:
    requests = None

# --------------- Configuration ----------------
LOG_FILE = "lansentry.log"
SLACK_WEBHOOK = None   # set to "https://hooks.slack.com/..." to enable
EMAIL_CONFIG = None    # set dictionary with SMTP config if wanted (not implemented here)

# Trusted known-good items (can be extended or loaded from config file)
TRUSTED_GATEWAYS = {
    # '192.168.1.1': '00:11:22:33:44:55',
}
TRUSTED_DHCP_SERVERS = set()   # can add IPs/MACs known to be valid DHCP servers
TRUSTED_APS = {               # BSSID -> SSID considered authorized
    # 'aa:bb:cc:dd:ee:ff': 'CorpWiFi'
}

# Thresholds
ARP_CHANGE_ALERT = True
DHCP_OFFER_MULTIPLE_SERVERS_THRESHOLD = 1  # if >1 different DHCP server offers observed, alert

# --------------- Logging / Alerts ----------------
logger = logging.getLogger("LanSentry")
logger.setLevel(logging.INFO)
fh = logging.FileHandler(LOG_FILE)
fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s: %(message)s"))
logger.addHandler(fh)
ch = logging.StreamHandler()
ch.setFormatter(logging.Formatter("%(asctime)s %(levelname)s: %(message)s"))
logger.addHandler(ch)


def send_slack(text):
    if not SLACK_WEBHOOK or not requests:
        return
    try:
        requests.post(SLACK_WEBHOOK, json={"text": text}, timeout=5)
    except Exception as e:
        logger.warning(f"Slack notify failed: {e}")


def alert(level, msg):
    tsmsg = f"[LanSentry] {msg}"
    if level == "warning":
        logger.warning(tsmsg)
    else:
        logger.info(tsmsg)
    # Slack notification (non-blocking)
    if SLACK_WEBHOOK:
        Thread(target=send_slack, args=(tsmsg,)).start()
    # TODO: add email notify if EMAIL_CONFIG configured


# --------------- State managers ----------------
class StateStore:
    """Keep tracked state for ARP, DHCP, and APs."""
    def __init__(self):
        self.ip2mac = {}            # ip -> mac
        self.mac2ips = defaultdict(set)  # mac -> set(ips)
        self.dhcp_offers = defaultdict(set)  # client_chaddr -> set((server_ip, server_mac))
        self.ap_seen = {}           # bssid -> {ssid, first_seen, last_seen, rssi_samples}
    
    # ARP functions
    def update_arp(self, ip, mac):
        """Return (changed, old_mac) if conflict detected."""
        old = self.ip2mac.get(ip)
        if old is None:
            # new mapping
            self.ip2mac[ip] = mac
            self.mac2ips[mac].add(ip)
            return (False, None)
        if old.lower() != mac.lower():
            # conflict
            self.ip2mac[ip] = mac  # update to latest (still alert)
            self.mac2ips[old].discard(ip)
            self.mac2ips[mac].add(ip)
            return (True, old)
        return (False, None)

    # DHCP functions
    def add_dhcp_offer(self, client_chaddr, server_ip, server_mac):
        key = client_chaddr.lower()
        self.dhcp_offers[key].add((server_ip, server_mac))
        return len(self.dhcp_offers[key])

    # AP functions
    def update_ap(self, bssid, ssid, rssi=None):
        now = datetime.utcnow()
        entry = self.ap_seen.get(bssid)
        if entry:
            entry['last_seen'] = now
            if rssi is not None:
                entry['rssi_samples'].append(rssi)
        else:
            self.ap_seen[bssid] = {
                'ssid': ssid,
                'first_seen': now,
                'last_seen': now,
                'rssi_samples': [rssi] if rssi is not None else []
            }


state = StateStore()

# --------------- Detector callbacks ----------------
def arp_packet_cb(pkt):
    """Handle ARP packets."""
    if not pkt.haslayer(ARP):
        return
    arp = pkt[ARP]
    ip = arp.psrc if arp.op in (1,2) else None
    mac = arp.hwsrc
    if not ip or not mac:
        return
    changed, old = state.update_arp(ip, mac)
    if changed:
        # If this IP is a trusted gateway and maps to different mac -> urgent
        if ip in TRUSTED_GATEWAYS and TRUSTED_GATEWAYS[ip].lower() != mac.lower():
            alert("warning", f"ARP SPOOFING SUSPECTED: Trusted IP {ip} changed MAC {old} -> {mac}")
        else:
            alert("warning", f"ARP conflict: IP {ip} used to be {old}, now {mac}")
    # else it's a new or identical mapping, no alert


def dhcp_packet_cb(pkt):
    """Handle DHCP packets (BOOTP/DHCP). Focus on Offer (msg-type 2) and ACK (5)."""
    # Debug: log summary so we see what arrives
    try:
        print("DBG_PKT:", pkt.summary())
    except Exception:
        pass

    if not (pkt.haslayer(BOOTP) and pkt.haslayer(DHCP)):
        return

    dhcp = pkt[DHCP]
    bootp = pkt[BOOTP]

    # Build options dict robustly (some entries can be 'end' string)
    options = {}
    for opt in dhcp.options:
        if isinstance(opt, tuple) and len(opt) >= 2:
            options[opt[0]] = opt[1]

    # message type may be bytes/int
    msg_type = options.get('message-type')
    # Normalize msg_type to int
    try:
        if isinstance(msg_type, bytes) and len(msg_type) == 1:
            msg_type = ord(msg_type)
        elif isinstance(msg_type, (list, tuple)):
            msg_type = int(msg_type[0])
    except Exception:
        pass

    # Client chaddr: BOOTP.chaddr is binary padded; take first 6 bytes
    client_chaddr = None
    try:
        ch = bootp.chaddr
        if isinstance(ch, (bytes, bytearray)):
            client_chaddr = ch[:6].hex()
        else:
            client_chaddr = bytes(ch[:6]).hex()
    except Exception:
        client_chaddr = None

    # Server identification: prefer DHCP option 54 (server identifier), then BOOTP.siaddr, then IP.src
    server_ip = None
    server_mac = None
    try:
        server_id_opt = options.get('server_id') or options.get('server-identifier') or options.get(54)
        # options keys vary by scapy version; try common names
        if server_id_opt:
            # server_id_opt might be bytes or str like '192.168.1.1'
            if isinstance(server_id_opt, bytes):
                try:
                    server_ip = '.'.join(str(b) for b in server_id_opt)
                except Exception:
                    server_ip = server_id_opt.decode(errors='ignore')
            else:
                server_ip = str(server_id_opt)
    except Exception:
        server_ip = None

    if not server_ip:
        # BOOTP.siaddr can contain server IP when set
        try:
            si = getattr(bootp, 'siaddr', None)
            if si:
                server_ip = si
        except Exception:
            pass

    # Fall back to IP.src when available
    if not server_ip and pkt.haslayer(IP):
        try:
            server_ip = pkt[IP].src
        except Exception:
            pass

    # MAC of the device that sent the DHCP UDP packet (Ether.src)
    if pkt.haslayer(Ether):
        server_mac = pkt[Ether].src

    # We're interested in OFFER (2) and ACK (5) typically
    if msg_type in (2, 5):
        # Count distinct servers seen replying to this client
        count = state.add_dhcp_offer(client_chaddr, server_ip, server_mac)
        # Log detailed info for debugging
        logger.info(f"DHCP msg-type={msg_type} client={client_chaddr} server_ip={server_ip} server_mac={server_mac} options={list(options.keys())}")
        # Alert if more than threshold distinct servers observed
        if count > DHCP_OFFER_MULTIPLE_SERVERS_THRESHOLD:
            servers = state.dhcp_offers[client_chaddr]
            alert("warning", f"DHCP spoofing suspected: multiple DHCP servers responded for client {client_chaddr}: {servers}")



def wifi_packet_cb(pkt):
    """Handle 802.11 beacon/probe frames to detect Rogue APs."""
    if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11Elt):
        if not pkt.haslayer(Dot11):
            return
        dot11 = pkt[Dot11]
        bssid = dot11.addr3
        # get SSID
        ssid = None
        elt = pkt.getlayer(Dot11Elt)
        while elt:
            if elt.ID == 0:
                ssid = elt.info.decode(errors='ignore') if isinstance(elt.info, bytes) else str(elt.info)
                break
            elt = elt.payload.getlayer(Dot11Elt)
        # RSSI: not standardized — Scapy may expose via Radiotap dBm_AntSignal in some drivers
        rssi = None
        # update state
        state.update_ap(bssid, ssid, rssi)
        # Check if bssid not in trusted list (or SSID mismatch)
        trusted_ssid = TRUSTED_APS.get(bssid.lower()) if TRUSTED_APS else None
        if TRUSTED_APS:
            if bssid.lower() not in (k.lower() for k in TRUSTED_APS.keys()):
                alert("warning", f"Rogue AP suspicious: BSSID {bssid} SSID '{ssid}' not in trusted list")
            else:
                if trusted_ssid and trusted_ssid != ssid:
                    alert("warning", f"AP SSID mismatch for {bssid}: expected '{trusted_ssid}', seen '{ssid}'")


# --------------- Sniffer threads ----------------
def start_arp_sniffer(iface):
    # BPF filter to reduce traffic to ARP only
    sniff(iface=iface, filter="arp", prn=arp_packet_cb, store=False)


def start_dhcp_sniffer(iface):
    # Listen for UDP ports 67/68; might need no filter for full DHCP decode
    sniff(iface=iface, filter="udp and (port 67 or port 68)", prn=dhcp_packet_cb, store=False)


def start_wifi_sniffer(iface):
    # Must be in monitor mode
    sniff(iface=iface, prn=wifi_packet_cb, store=False)


# --------------- CLI / Main ----------------
def parse_args():
    p = argparse.ArgumentParser(description="LanSentry - lightweight network LAN detection")
    p.add_argument("--iface", "-i", required=True, help="Interface for Ethernet sniffing (ARP/DHCP)")
    p.add_argument("--wifi-iface", "-w", required=False, help="Wireless interface in monitor mode (for Rogue AP detection)")
    return p.parse_args()


def main():
    args = parse_args()
    alert("info", "LanSentry starting...")
    # Start ARP sniffer thread
    t1 = Thread(target=start_arp_sniffer, args=(args.iface,), daemon=True)
    t1.start()
    # Start DHCP sniffer thread
    t2 = Thread(target=start_dhcp_sniffer, args=(args.iface,), daemon=True)
    t2.start()
    # Optional wifi sniffer
    if args.wifi_iface:
        t3 = Thread(target=start_wifi_sniffer, args=(args.wifi_iface,), daemon=True)
        t3.start()
    # Main loop: print status summary periodically
    try:
        while True:
            time.sleep(60)
            # periodic summary
            alert("info", f"Status summary: tracked IPs {len(state.ip2mac)}, APs {len(state.ap_seen)}")
    except KeyboardInterrupt:
        alert("info", "LanSentry stopping...")

if __name__ == "__main__":
    main()
