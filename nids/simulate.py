import random

rnd = random.randint
ip = lambda: f"203.0.113.{rnd(2, 250)}"
mine = lambda: f"10.0.0.{rnd(100, 200)}"
syn = lambda s, d, port: {"proto": "tcp", "flags": "S", "src": s, "dst": d, "dport": port}

def stamp(pkts, t0, gap):
    for i, p in enumerate(pkts):
        p["t"] = t0 + i * gap
    return pkts

def g_portscan(t):
    s = mine(); ports = random.sample(range(1, 1024), 40)
    return stamp([syn(s, "10.0.0.5", p) for p in ports], t, .05)

def g_synflood(t):
    return stamp([syn(ip(), "10.0.0.5", 80) for _ in range(180)], t, .01)

def g_icmp(t):
    s = mine()
    return stamp([{"proto": "icmp", "icmp": 8, "src": s, "dst": "10.0.0.5"} for _ in range(90)], t, .02)

def g_arp(t):
    return stamp([{"arp": {"op": 2, "psrc": "10.0.0.1", "hw": "aa:bb:cc:00:00:01"}},
                  {"arp": {"op": 2, "psrc": "10.0.0.1", "hw": f"de:ad:be:ef:00:{rnd(10, 99)}"}}], t, 1)

def g_brute(t):
    s = mine()
    return stamp([syn(s, "10.0.0.5", 22) for _ in range(20)], t, .5)

def g_web(t):
    return stamp([{"proto": "tcp", "flags": "PA", "src": mine(), "dst": "10.0.0.5", "dport": 80,
                   "payload": "GET /products.php?id=1' OR '1'='1 HTTP/1.1\r\nHost: shop.local\r\n\r\n"}], t, 0)

GEN = {"Port Scan": g_portscan, "SYN Flood": g_synflood, "ICMP Flood": g_icmp,
       "ARP Spoofing": g_arp, "Brute Force": g_brute, "Web Attack": g_web}

def normal(t):
    a = []
    for h in range(6):
        s = f"10.0.0.{10 + h}"
        for p in (80, 443, 53, 8080, 443, 80, 25, 110):
            a.append(syn(s, "10.0.0.20", p))
        for _ in range(rnd(3, 12)):
            a.append({"proto": "icmp", "icmp": 8, "src": s, "dst": "10.0.0.20"})
        a.append({"proto": "tcp", "flags": "PA", "src": s, "dst": "10.0.0.20", "dport": 80,
                  "payload": "GET /index.html HTTP/1.1\r\nHost: shop.local\r\n\r\n"})
        for _ in range(rnd(1, 3)):
            a.append(syn(s, "10.0.0.20", 22))
    a.append({"arp": {"op": 2, "psrc": "10.0.0.1", "hw": "aa:bb:cc:00:00:01"}})
    random.shuffle(a)
    return stamp(a, t, .15)

