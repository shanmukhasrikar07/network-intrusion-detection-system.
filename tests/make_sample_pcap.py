"""Writes samples/demo.pcap (a small port scan) without sending anything."""
import os
from scapy.all import IP, TCP, Ether, wrpcap

packets = []
for i, port in enumerate(range(20, 60)):
    p = Ether() / IP(src="10.0.0.150", dst="10.0.0.5") / TCP(sport=40000, dport=port, flags="S")
    p.time = 1000 + i * .05
    packets.append(p)
os.makedirs("samples", exist_ok=True)
wrpcap("samples/demo.pcap", packets)
