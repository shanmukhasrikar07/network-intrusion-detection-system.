import os, sys, time, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from nids.engine import Engine
from nids.simulate import GEN, normal
from nids.storage import Storage


def tcp(src, port, t, flags="S", sport=None, payload=""):
    p = {"t": t, "proto": "tcp", "flags": flags, "src": src, "dst": "10.0.0.5", "dport": port, "payload": payload}
    if sport:
        p["sport"] = sport
    return p


def detect(packets):
    store = Storage(":memory:")
    engine = Engine(store)
    for p in packets:
        engine.process(p)
    return [r[1] for r in store.all()]


class TestEngine(unittest.TestCase):
    def test_each_attack_50_times(self):
        for name, gen in GEN.items():
            for _ in range(50):
                self.assertEqual(detect(gen(1000)), [name])

    def test_normal_traffic(self):
        for _ in range(50):
            self.assertEqual(detect(normal(1000)), [])

    def test_stealth_scans(self):
        for flags in ("F", "", "FPU", "SEC"):
            self.assertEqual(detect([tcp("a", p, p * .01, flags) for p in range(1, 40)]), ["Port Scan"])

    def test_encoded_sql_injection(self):
        p = tcp("a", 80, 1, "PA", payload="GET /?q=1%27%20OR%20%271%27=%271 HTTP/1.1")
        self.assertEqual(detect([p]), ["Web Attack"])

    def test_arp_request_spoof(self):
        a = [{"t": i, "arp": {"op": 1, "psrc": "g", "hw": h}} for i, h in enumerate(("m1", "m2"))]
        self.assertEqual(detect(a), ["ARP Spoofing"])

    def test_completed_handshakes_are_not_a_flood(self):
        packets = []
        for i in range(150):
            packets += [tcp(f"h{i}", 443, i * .01, sport=5000), tcp(f"h{i}", 443, i * .01 + .001, "A", 5000)]
        self.assertEqual(detect(packets), [])

    def test_flood_speed(self):
        packets = [tcp("a", 80, i * .00001) for i in range(30000)]
        start = time.time()
        self.assertEqual(detect(packets), ["SYN Flood"])
        rate = 30000 / (time.time() - start)
        print(f"\nflood: {rate:,.0f} packets/s")
        self.assertGreater(rate, 10000)


if __name__ == "__main__":
    unittest.main()
