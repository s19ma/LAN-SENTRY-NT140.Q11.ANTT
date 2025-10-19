from scapy.all import rdpcap
import lansentry

for pkt in rdpcap("./packets/arp_spoof_test.pcap"):
    lansentry.arp_packet_cb(pkt)

for pkt in rdpcap("./packets/dhcp_spoof_test.pcap"):
    lansentry.dhcp_packet_cb(pkt)

for pkt in rdpcap("./packets/rogue_ap_test.pcap"):
    lansentry.wifi_packet_cb(pkt)
