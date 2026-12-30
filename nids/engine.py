import re
from collections import Counter, OrderedDict, defaultdict, deque
from urllib.parse import unquote_plus

from nids.notify import notify

CFG = {"port scan ports": 15, "port scan window s": 10, "syn flood count": 100,
       "syn flood window s": 5, "icmp count": 50, "icmp window s": 5,
       "login attempts": 10, "login window s": 30, "cooldown s": 10}
SEV = {"Port Scan": "medium", "SYN Flood": "high", "ICMP Flood": "medium",
       "ARP Spoofing": "high", "Brute Force": "high", "Web Attack": "high"}
SIGS = [("SQL injection", re.compile(r"(union\s+select|or\s+1\s*=\s*1|'\s*or\s*'1'\s*=\s*'1|drop\s+table)", re.I)),
        ("Cross-site scripting", re.compile(r"<script[^>]*>", re.I)),
        ("Path traversal", re.compile(r"\.\./\.\./")),
        ("Command injection", re.compile(r"(;|\|\|)\s*(cat|ls|wget|curl)\s", re.I))]


class Window:
    """Events in a sliding time window, with a running count of each value."""
    def __init__(self):
        self.q, self.seen = deque(), Counter()

    def add(self, t, value, width):
        self.q.append((t, value))
        self.seen[value] += 1
        while t - self.q[0][0] > width:
            old = self.q.popleft()[1]
            self.seen[old] -= 1
            if not self.seen[old]:
                del self.seen[old]


class HalfOpen:
    """SYNs to one host:port that have not completed the handshake."""
    def __init__(self):
        self.q, self.src = OrderedDict(), Counter()

    def drop(self, key):
        if self.q.pop(key, None) is not None:
            self.src[key[0]] -= 1
            if not self.src[key[0]]:
                del self.src[key[0]]

    def add(self, t, key, width):
        self.drop(key)
        self.q[key] = t
        self.src[key[0]] += 1
        while t - next(iter(self.q.values())) > width:
            self.drop(next(iter(self.q)))


class Engine:
    def __init__(self, store):
        self.store = store
        self.reset()

    def reset(self):
        self.ps, self.ic, self.bf = (defaultdict(Window) for _ in range(3))
        self.sf = defaultdict(HalfOpen)
        self.arp, self.last, self.packets = {}, {}, 0

    def process(self, p):
        self.packets += 1
        t, f = p["t"], []
        arp = p.get("arp")
        # both requests (1) and replies (2) can poison a cache
        if arp and arp["op"] in (1, 2) and arp["psrc"] != "0.0.0.0":
            known = self.arp.setdefault(arp["psrc"], arp["hw"])
            if known != arp["hw"]:
                f.append(("ARP Spoofing", arp["hw"], arp["psrc"],
                          f'{arp["psrc"]} changed MAC {known} -> {arp["hw"]}'))
        if p.get("proto") == "tcp":
            self.tcp(p, t, f)
        if p.get("proto") == "icmp" and p.get("icmp") == 8:
            w = self.ic[p["src"]]
            w.add(t, 0, CFG["icmp window s"])
            if len(w.q) >= CFG["icmp count"]:
                f.append(("ICMP Flood", p["src"], p["dst"], f'{len(w.q)} echo requests in {CFG["icmp window s"]}s'))
        for typ, src, dst, detail in f:
            k = f"{typ}|{src}"
            if t - self.last.get(k, -1e9) < CFG["cooldown s"]:
                continue
            self.last[k] = t
            self.store.add(t, typ, SEV[typ], src, dst, detail)
            notify(SEV[typ], f"NIDS alert: {typ} from {src} to {dst}. {detail}")

    def tcp(self, p, t, f):
        flags = p["flags"].replace("E", "").replace("C", "")  # ignore ECN bits
        src, dst, port = p["src"], p["dst"], p["dport"]
        target = f"{dst}:{port}"
        if flags in ("S", "F", "", "FPU"):  # SYN, FIN, NULL and Xmas probes
            w = self.ps[src]
            w.add(t, port, CFG["port scan window s"])
            if len(w.seen) >= CFG["port scan ports"]:
                f.append(("Port Scan", src, dst, f'{len(w.seen)} distinct ports in {CFG["port scan window s"]}s'))
        if flags == "S":
            h = self.sf[target]
            h.add(t, (src, p.get("sport", self.packets)), CFG["syn flood window s"])
            if len(h.q) >= CFG["syn flood count"]:
                f.append(("SYN Flood", src if len(h.src) == 1 else "multiple sources", dst,
                          f'{len(h.q)} half-open SYNs to port {port} from {len(h.src)} source(s)'))
            if port in (21, 22, 23, 3389):
                w = self.bf[f"{src}>{target}"]
                w.add(t, 0, CFG["login window s"])
                if len(w.q) >= CFG["login attempts"]:
                    f.append(("Brute Force", src, dst, f'{len(w.q)} connection attempts to port {port} in {CFG["login window s"]}s'))
        elif "A" in flags and "S" not in flags and target in self.sf:
            self.sf[target].drop((src, p.get("sport")))  # handshake completed
        if p.get("payload"):
            text = unquote_plus(p["payload"])
            for name, rx in SIGS:
                if rx.search(text):
                    f.append(("Web Attack", src, dst, f"{name} pattern in payload (port {port})"))
                    break
