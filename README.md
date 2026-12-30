# Network Intrusion Detection System

Detects port scans, SYN floods, ICMP floods, ARP spoofing, brute-force logins and web attacks.

## Run
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000

## Block, notify, export
- Block IP: run the terminal as Administrator (Windows only). Unblock before closing the program.
- Telegram: set TELEGRAM_TOKEN and TELEGRAM_CHAT_ID before starting.
- CSV: use "Download alerts" on the dashboard.

## Test
    python -m unittest tests.test_engine -v
    python tests/make_sample_pcap.py
    python app.py --pcap samples/demo.pcap

## Testing
The six attack types are tested with simulated packets. Port scan detection was also verified on live traffic using Nmap from a phone on the same network.

## Limits
Slow scans, slow brute force and HTTPS payloads are not detected. Payloads split across
packets are not reassembled. A host contacting many ports looks like a scan.

Use live capture only on networks you own or have permission to test.

## Author
Shanmukha Srikar (BCSE308P, VIT Vellore)
