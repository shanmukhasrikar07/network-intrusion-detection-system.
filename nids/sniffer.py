"""Turns Scapy packets into the dictionaries the engine reads."""


def from_scapy(pkt):
    from scapy.all import ARP, IP, TCP, ICMP, Raw
    t = float(pkt.time)
    if pkt.haslayer(ARP):
        a = pkt[ARP]
        return {"t": t, "arp": {"op": a.op, "psrc": a.psrc, "hw": a.hwsrc}}
    if pkt.haslayer(IP):
        i = pkt[IP]
        if pkt.haslayer(TCP):
            tc = pkt[TCP]
            pl = bytes(pkt[Raw].load).decode("latin-1") if pkt.haslayer(Raw) else ""
            return {"t": t, "proto": "tcp", "flags": str(tc.flags), "src": i.src, "dst": i.dst,
                    "sport": tc.sport, "dport": tc.dport, "payload": pl}
        if pkt.haslayer(ICMP):
            return {"t": t, "proto": "icmp", "icmp": pkt[ICMP].type, "src": i.src, "dst": i.dst}
