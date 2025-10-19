#!/usr/bin/env python3
"""
dhcp_spoof_sim.py
- Tạo 2 (hoặc nhiều) DHCP OFFER/ACK giả cho cùng 1 client chaddr
- GHI ra file pcap (dhcp_spoof_test.pcap)
- Tuỳ chọn: nếu có module Lansentry (tên file lansentry.py hoặc tương tự) trong cùng thư mục,
  script sẽ thử import và gọi trực tiếp hàm `dhcp_packet_cb(pkt)` để kiểm thử offline.
LƯU Ý: script này KHÔNG gửi gói ra mạng.
"""
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, wrpcap, RadioTap
import binascii
import os

OUT_PCAP = "dhcp_spoof_test.pcap"

def make_dhcp_offer(pkt_id=1, client_mac="aa:bb:cc:dd:ee:01",
                    server_ip="192.168.1.1", server_mac="00:11:22:33:44:55",
                    offered_ip="192.168.1.100", msg_type=2):
    """
    Build a DHCP OFFER (msg_type=2) or DHCP ACK (5) packet with common fields.
    Returns a Scapy packet (Ether/IP/UDP/BOOTP/DHCP)
    """
    # client chaddr: 16 bytes in BOOTP.chaddr, set first 6 bytes to client mac
    ch = binascii.unhexlify(client_mac.replace(":", "")) + b'\x00' * 10

    ether = Ether(src=server_mac, dst=client_mac)
    ip = IP(src=server_ip, dst="255.255.255.255")
    udp = UDP(sport=67, dport=68)
    bootp = BOOTP(op=2, yiaddr=offered_ip, siaddr=server_ip, chaddr=ch)
    dhcp_options = [
        ('message-type', msg_type),
        ('server_id', server_ip),
        ('lease_time', 86400),
        ('subnet_mask', '255.255.255.0'),
        ('router', server_ip),
        'end'
    ]
    dhcp = DHCP(options=dhcp_options)

    pkt = ether / ip / udp / bootp / dhcp
    return pkt

def make_test_pcap():
    client_mac = "aa:bb:cc:dd:ee:ff"
    # Two different spoofing servers offering to same client (should trigger multi-server detection)
    p1 = make_dhcp_offer(client_mac=client_mac,
                         server_ip="192.168.1.1", server_mac="00:11:22:33:44:55",
                         offered_ip="192.168.1.100", msg_type=2)
    p2 = make_dhcp_offer(client_mac=client_mac,
                         server_ip="10.0.0.5", server_mac="66:77:88:99:aa:bb",
                         offered_ip="192.168.1.100", msg_type=2)
    # Optionally add an ACK from one server
    p3 = make_dhcp_offer(client_mac=client_mac,
                         server_ip="192.168.1.1", server_mac="00:11:22:33:44:55",
                         offered_ip="192.168.1.100", msg_type=5)

    pkts = [p1, p2, p3]
    wrpcap(OUT_PCAP, pkts)
    print(f"Wrote {len(pkts)} DHCP packets to {OUT_PCAP}")

def try_call_detector():
    """
    Nếu bạn có file Lansentry trong cùng folder và hàm dhcp_packet_cb export được,
    script sẽ thử import và gọi callback cho từng packet (offline test).
    Tên module/func có thể cần chỉnh nếu bạn đổi tên file.
    """
    try:
        import lansentry  # rename your detector file thành lansentry.py hoặc chỉnh tên ở đây
        from scapy.all import rdpcap
        print("Found lansentry module — calling lansentry.dhcp_packet_cb() for each packet in pcap")
        pkts = rdpcap(OUT_PCAP)
        for p in pkts:
            try:
                lansentry.dhcp_packet_cb(p)
            except Exception as e:
                print("Detector callback raised:", e)
    except Exception as e:
        print("Could not import lansentry module or call detector. (This is optional.)")
        # print(e)

if __name__ == "__main__":
    make_test_pcap()
    # try_call_detector()
