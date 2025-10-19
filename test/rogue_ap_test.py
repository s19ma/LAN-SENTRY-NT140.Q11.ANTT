#!/usr/bin/env python3
# rogue_ap_sim_testcall.py
from scapy.all import RadioTap, Dot11, Dot11Beacon, Dot11Elt, wrpcap, rdpcap
OUT_PCAP = "rogue_ap_test.pcap"

def make_beacon(bssid="aa:bb:cc:dd:ee:ff", ssid="FreeCoffee", src_mac=None, channel=6):
    dst = "ff:ff:ff:ff:ff:ff"
    src = src_mac if src_mac else bssid
    dot11 = Dot11(type=0, subtype=8, addr1=dst, addr2=src, addr3=bssid)
    beacon = Dot11Beacon()
    essid = Dot11Elt(ID=0, info=ssid.encode() if isinstance(ssid, str) else ssid)
    dsset = Dot11Elt(ID=3, info=bytes([channel]))
    pkt = RadioTap() / dot11 / beacon / essid / dsset
    return pkt

def make_test_pcap():
    p1 = make_beacon(bssid="aa:bb:cc:dd:ee:ff", ssid="CorpWiFi")
    p2 = make_beacon(bssid="11:22:33:44:55:66", ssid="CorpWiFi")
    p3 = make_beacon(bssid="77:88:99:aa:bb:cc", ssid="FreeWifi_Guest")
    pkts = [p1, p2, p3]
    wrpcap(OUT_PCAP, pkts)
    print(f"Wrote {len(pkts)} beacon packets to {OUT_PCAP}")

def try_call_detector():
    try:
        import lansentry
        pkts = rdpcap(OUT_PCAP)
        for p in pkts:
            try:
                lansentry.wifi_packet_cb(p)
            except Exception as e:
                print("Detector callback error:", e)
    except Exception as e:
        print("No lansentry module available for direct callback test (optional).", e)

if __name__ == "__main__":
    make_test_pcap()
    # try_call_detector()
