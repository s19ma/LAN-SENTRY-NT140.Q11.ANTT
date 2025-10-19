#!/usr/bin/env python3
"""
arp_spoof_sim.py
- Tạo các gói ARP mâu thuẫn (spoof) để test detector offline.
- Ghi ra file pcap: arp_spoof_test.pcap
- Tuỳ chọn: nếu có file lansentry.py trong cùng thư mục, script sẽ thử import và gọi lansentry.arp_packet_cb(pkt)
LƯU Ý: KHÔNG gửi gói ra mạng.
"""

from scapy.all import Ether, ARP, wrpcap, rdpcap
import time

OUT_PCAP = "arp_spoof_test.pcap"

def make_gratuitous_arp(ip="192.168.1.10", mac="00:11:22:33:44:55"):
    """
    Gratuitous ARP: ARP reply telling everyone that IP->MAC mapping is mac.
    Ethernet dst is broadcast, arp op=2 (is-at).
    """
    ether = Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
    arp = ARP(op=2, hwsrc=mac, psrc=ip, hwdst="00:00:00:00:00:00", pdst=ip)
    pkt = ether / arp
    return pkt

def make_arp_reply(src_mac="00:11:22:33:44:55", src_ip="192.168.1.1",
                   dst_mac="aa:bb:cc:dd:ee:ff", dst_ip="192.168.1.10"):
    """
    ARP reply from src_ip/src_mac claiming that dst_ip maps to src_mac.
    Useful to simulate an attacker claiming gateway IP for a victim.
    """
    ether = Ether(src=src_mac, dst=dst_mac)
    arp = ARP(op=2, hwsrc=src_mac, psrc=src_ip, hwdst=dst_mac, pdst=dst_ip)
    return ether / arp

def make_arp_request(src_mac="aa:bb:cc:dd:ee:ff", src_ip="192.168.1.10", 
                     target_ip="192.168.1.1"):
    """
    ARP request (who-has). Useful to create initial mapping in pcap or
    simulate normal traffic preceding spoof.
    """
    ether = Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
    arp = ARP(op=1, hwsrc=src_mac, psrc=src_ip, hwdst="00:00:00:00:00:00", pdst=target_ip)
    return ether / arp

def make_test_pcap():
    """
    Compose a sequence:
    1) Normal ARP request + reply establishing mapping 192.168.1.1 -> 11:22...
    2) Later, attacker sends gratuitous ARP (or spoofed reply) claiming 192.168.1.1 -> aa:aa:aa...
    3) Another gratuitous ARP for a client IP change: 192.168.1.100 changes MAC
    """
    pkts = []

    # Step A: Legit gateway reply
    req = make_arp_request(src_mac="00:aa:bb:cc:dd:01", src_ip="192.168.1.100", target_ip="192.168.1.1")
    legit_reply = make_arp_reply(src_mac="11:22:33:44:55:66", src_ip="192.168.1.1",
                                 dst_mac="00:aa:bb:cc:dd:01", dst_ip="192.168.1.100")
    pkts.append(req); pkts.append(legit_reply)

    # Wait a bit (pcap timestamps reflect order)
    # Step B: Attacker sends gratuitous ARP claiming gateway IP
    attacker_gid = "aa:aa:aa:aa:aa:aa"
    g_arp = make_gratuitous_arp(ip="192.168.1.1", mac=attacker_gid)
    pkts.append(g_arp)

    # Step C: Attacker claims client IP mapping changed: 192.168.1.100 now maps to attacker MAC
    spoof_reply = make_arp_reply(src_mac=attacker_gid, src_ip="192.168.1.100",
                                 dst_mac="ff:ff:ff:ff:ff:ff", dst_ip="192.168.1.100")
    pkts.append(spoof_reply)

    # Step D: Another "legit" device appears mapping same IP to different MAC (simulate flapping)
    later_legit = make_arp_reply(src_mac="22:33:44:55:66:77", src_ip="192.168.1.100",
                                 dst_mac="ff:ff:ff:ff:ff:ff", dst_ip="192.168.1.100")
    pkts.append(later_legit)

    # write pcap
    wrpcap(OUT_PCAP, pkts)
    print(f"Wrote {len(pkts)} packets to {OUT_PCAP}")

def try_call_detector():
    """
    Nếu có lansentry.py và export arp_packet_cb, thử import và gọi callback cho mỗi packet.
    (tùy chọn — để test offline)
    """
    try:
        import lansentry  # đổi tên nếu Lansentry file khác
        print("Found lansentry module; calling lansentry.arp_packet_cb() for each packet")
        pkts = rdpcap(OUT_PCAP)
        for p in pkts:
            try:
                lansentry.arp_packet_cb(p)
            except Exception as e:
                print("Detector callback raised:", e)
    except Exception as e:
        print("No lansentry module callable (optional).")

if __name__ == "__main__":
    make_test_pcap()
