"""Network Intrusion Detection System
python app.py                 dashboard at http://127.0.0.1:5000
python app.py --pcap x.pcap   replay a capture
python app.py --live          sniff (Administrator + Npcap on Windows)
"""
import argparse, csv, io, threading, time
from collections import defaultdict
from flask import Flask, jsonify, Response, request

from nids import firewall
from nids.engine import CFG, SEV, Engine
from nids.simulate import GEN, normal
from nids.sniffer import from_scapy
from nids.storage import Storage

LOCK = threading.Lock()
STORE = Storage()
ENGINE = Engine(STORE)

CLOCK = time.time()

def run(name):
    global CLOCK
    with LOCK:
        CLOCK = max(CLOCK, time.time())
        pk = normal(CLOCK) if name == "normal" else GEN[name](CLOCK)
        for p in pk:
            ENGINE.process(p)
        CLOCK = pk[-1]["t"] + 11

def feed(pkt):
    p = from_scapy(pkt)
    if p:
        with LOCK:
            ENGINE.process(p)

# ------------------------------------------------------------------ web app
app = Flask(__name__)

@app.route("/")
def index():
    return Response(PAGE, mimetype="text/html")

@app.route("/api/attacks")
def attacks():
    return jsonify([{"name": n, "sev": SEV[n]} for n in GEN])

@app.route("/api/run/<name>", methods=["POST"])
def api_run(name):
    if name == "normal" or name in GEN:
        run(name)
    return jsonify(ok=True)

@app.route("/api/clear", methods=["POST"])
def api_clear():
    with LOCK:
        STORE.clear(); ENGINE.reset()
    return jsonify(ok=True)

@app.route("/api/export")
def export():
    with LOCK:
        rows = STORE.all()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "type", "severity", "source", "target", "detail"])
    for r in rows:
        w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0])), *r[1:]])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=nids_alerts.csv"})

@app.route("/api/<any(block, unblock):action>/<ip>", methods=["POST"])
def firewall_action(action, ip):
    if request.headers.get("X-NIDS") != "1":  # stops other websites from calling this
        return jsonify(error="Not allowed"), 403
    try:
        getattr(firewall, action)(ip)
    except (ValueError, RuntimeError) as e:
        return jsonify(error=str(e)), 400
    return jsonify(ok=True)

@app.route("/api/state")
def state():
    with LOCK:
        rows = STORE.all()
        packets = ENGINE.packets
    by, src = defaultdict(int), defaultdict(int)
    for r in rows:
        by[r[1]] += 1; src[r[3]] += 1
    top = sorted(src.items(), key=lambda x: -x[1])[:5]
    now = time.time(); start = int(now // 10) * 10
    buckets = [start - i * 10 for i in range(11, -1, -1)]
    counts = [sum(1 for r in rows if b <= r[0] < b + 10) for b in buckets]
    counts[-1] += sum(1 for r in rows if r[0] >= buckets[-1] + 10)
    return jsonify(
        packets=packets, alerts=len(rows), high=sum(1 for r in rows if r[2] == "high"),
        top_source=top[0][0] if top else "-", top=top, by_type=by,
        labels=[time.strftime("%M:%S", time.localtime(b)) for b in buckets], timeline=counts,
        rows=[{"time": time.strftime("%H:%M:%S", time.localtime(r[0])), "type": r[1], "sev": r[2],
               "src": r[3], "dst": r[4], "detail": r[5]} for r in rows[:40]],
        cfg=CFG, blocked=sorted(firewall.BLOCKED))

# ------------------------------------------------------------------ page
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Intrusion Detection System | Computer Networks Project</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
:root{--bg:#eef1f5;--panel:#fff;--ink:#14202e;--muted:#5d6b7c;--line:#d9dfe7;--brand:#0f4c5c;--soft:#dcebee;--medium:#d98a1c;--high:#c8372d;--ok:#2f8f5b;--sans:system-ui,"Segoe UI",Arial,sans-serif;--mono:ui-monospace,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#0e1620;--panel:#16212d;--ink:#e5ebf2;--muted:#93a2b3;--line:#263444;--brand:#6cc4d6;--soft:#1b3440}}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 var(--sans)}
h1{font-size:20px;margin:0;font-weight:650}h2{font-size:15px;margin:0 0 10px;font-weight:600}
.sub,.note{color:var(--muted);font-size:13px}
nav.top{position:sticky;top:0;z-index:20;background:var(--panel);border-bottom:1px solid var(--line);display:flex;gap:4px;align-items:center;padding:8px 20px;overflow-x:auto}
nav.top b{margin-right:14px}nav.top a{color:var(--muted);text-decoration:none;padding:6px 10px;border-radius:8px;white-space:nowrap;font-size:14px}
nav.top a:hover{background:var(--soft);color:var(--ink)}
.wrap{max-width:1100px;margin:0 auto;padding:0 22px}
section.sec{padding:46px 0 6px}section.sec>.wrap>h2{font-size:26px;margin:0 0 6px}
.lead{color:var(--muted);max-width:68ch;margin:0 0 20px}
.hero{padding:56px 0 34px;background:var(--panel);border-bottom:1px solid var(--line)}
.hero h1{font-size:clamp(30px,5vw,48px);line-height:1.1;max-width:18ch;margin:0 0 14px}
.hero p{max-width:60ch;color:var(--muted);font-size:17px;margin:0 0 22px}
.cta{display:inline-flex;background:var(--brand);color:#fff;text-decoration:none;padding:11px 18px;border-radius:9px;font-weight:600;margin-right:8px}
.cta.alt{background:var(--soft);color:var(--ink)}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-top:30px}
.kpis div{background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:14px 16px}.kpis b{display:block;font-size:28px}.kpis span{color:var(--muted);font-size:13px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:15px 17px;min-width:0}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}.grid2c{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.card h3{margin:0 0 6px;font-size:17px}.card p{margin:0;color:var(--muted);font-size:14.5px}
.flow{display:flex;gap:10px;flex-wrap:wrap}.flow .card{flex:1 1 140px}.flow .card b{display:block;margin-bottom:4px}.flow .card span{color:var(--muted);font-size:13.5px}.arr{align-self:center;color:var(--muted)}
.tag{display:inline-block;background:var(--soft);padding:3px 10px;border-radius:99px;font-size:13px;margin:3px 4px 3px 0}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:13.5px}
th{text-align:left;font-weight:500;color:var(--muted);padding:6px 10px;border-bottom:1px solid var(--line)}
td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}td.m{font-family:var(--mono);font-size:12.5px}
.chip{display:inline-block;padding:1px 9px;border-radius:99px;font-size:12px;font-weight:500;color:#fff}.chip.medium{background:var(--medium)}.chip.high{background:var(--high)}
/* console */
.shell{display:grid;grid-template-columns:260px 1fr;border:1px solid var(--line);border-radius:14px;overflow:hidden}
aside{background:var(--panel);border-right:1px solid var(--line);padding:22px 18px;display:flex;flex-direction:column;gap:18px}
.live{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:13px}
.dot{width:9px;height:9px;border-radius:50%;background:var(--ok);animation:p 2s infinite}@keyframes p{50%{opacity:.35}}
.btns{display:grid;gap:8px}
button{font:inherit;color:var(--ink);cursor:pointer;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:9px 12px;display:flex;justify-content:space-between;align-items:center;text-align:left}
button:hover{border-color:var(--brand)}button small{color:var(--muted)}button.safe{background:var(--soft);border-color:transparent}button.quiet{justify-content:center;color:var(--muted)}
main{padding:22px 26px;display:grid;gap:16px;align-content:start;min-width:0}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}.v{font-size:30px;font-weight:650}.l{color:var(--muted);font-size:13px}
.g2{display:grid;grid-template-columns:1.6fr 1fr;gap:14px}.cb{position:relative;height:220px}
.empty{color:var(--muted);padding:20px 4px}ol{margin:0;padding-left:20px}li span{color:var(--muted)}
.rules{display:grid;grid-template-columns:1fr 1fr;gap:4px 16px;font-size:13px}.rules div{display:flex;justify-content:space-between;gap:8px}.rules b{font-family:var(--mono);font-weight:500}
.bar{display:grid;grid-template-columns:130px 1fr 60px;gap:10px;align-items:center;margin:8px 0;font-size:14px}.bar i{display:block;height:14px;border-radius:7px;background:var(--brand)}.bar em{font-style:normal;color:var(--muted);text-align:right;font-family:var(--mono);font-size:13px}.bad i{background:var(--high)}
pre{background:#14202e;color:#e5ebf2;border-radius:12px;padding:16px;overflow-x:auto;font:13px/1.6 var(--mono);margin:0}
.refs li{margin:6px 0;font-size:14.5px}.refs{padding-left:22px}
footer{margin-top:50px;padding:26px 0 40px;border-top:1px solid var(--line);color:var(--muted);font-size:14px}
@media (max-width:980px){.shell{grid-template-columns:1fr}aside{border-right:0;border-bottom:1px solid var(--line)}.stats,.kpis{grid-template-columns:1fr 1fr}.g2,.grid3,.grid2c{grid-template-columns:1fr}}
</style></head><body>
<nav class="top"><b>NIDS</b><a href="#about">About</a><a href="#how">How it works</a><a href="#attacks">Attacks</a><a href="#demo">Live demo</a><a href="#results">Results</a><a href="#limits">Limitations</a><a href="#stack">Tech stack</a><a href="#run">Run it</a><a href="#refs">References</a></nav>
<header class="hero"><div class="wrap">
<h1>Network Intrusion Detection System</h1>
<p>A Python system that watches network packets, recognises six kinds of attack, and shows every alert on a live dashboard. Built for the Computer Networks course.</p>
<a class="cta" href="#demo">Try the live demo</a><a class="cta alt" href="#how">How it works</a>
<div class="kpis"><div><b>6</b><span>attacks detected</span></div><div><b>300 / 300</b><span>simulated attacks caught</span></div><div><b>0 of 50</b><span>normal traces flagged</span></div><div><b>100k+</b><span>packets per second in a flood test (rules only)</span></div></div>
</div></header>

<section class="sec" id="about"><div class="wrap"><h2>What is a NIDS?</h2>
<p class="lead">A Network Intrusion Detection System inspects a copy of network traffic and raises an alert when behaviour looks malicious. It observes and reports; it does not block traffic automatically (that is an IPS). An operator can block a source address manually.</p>
<div class="grid3"><div class="card"><h3>The problem</h3><p>Attackers probe for open services, overload them, then guess logins or exploit web apps. A firewall allows or blocks, but cannot notice abuse of what it allows.</p></div>
<div class="card"><h3>The purpose</h3><p>Give visibility into network activity, detect attacks early, and keep a searchable record of evidence for investigation.</p></div>
<div class="card"><h3>The approach</h3><p>A hybrid engine: five behaviour (anomaly) rules based on counts in sliding time windows, plus one signature rule for web payloads.</p></div></div>
<h3 style="margin:22px 0 8px">Objectives</h3>
<span class="tag">Capture live, pcap or simulated packets</span><span class="tag">Detect six attacks</span><span class="tag">One alert per attack</span><span class="tag">Store evidence in a database</span><span class="tag">Live web dashboard</span><span class="tag">Measure and report failures honestly</span>
</div></section>

<section class="sec" id="how"><div class="wrap"><h2>How it works</h2>
<p class="lead">Each packet passes through the same pipeline whether it comes from a live interface, a saved capture or the simulator.</p>
<div class="flow"><div class="card"><b>1. Capture</b><span>Scapy sniffs packets (BPF filter: ip or arp)</span></div><div class="arr">&rarr;</div>
<div class="card"><b>2. Classify</b><span>ARP, TCP, ICMP and payload are routed to the right rules</span></div><div class="arr">&rarr;</div>
<div class="card"><b>3. Detect</b><span>Sliding windows count events per source or target</span></div><div class="arr">&rarr;</div>
<div class="card"><b>4. Alert</b><span>Cooldown and severity applied, then saved to SQLite</span></div><div class="arr">&rarr;</div>
<div class="card"><b>5. Display</b><span>Flask API feeds the dashboard every 2 seconds</span></div></div>
</div></section>

<section class="sec" id="attacks"><div class="wrap"><h2>Attacks detected and thresholds</h2>
<p class="lead">All thresholds live in one configuration dictionary, so every alert can be explained.</p>
<div class="card scroll"><table><thead><tr><th>Attack</th><th>What the attacker does</th><th>Signal the rule uses</th><th>Default</th><th>Severity</th></tr></thead><tbody>
<tr><td>Port Scan</td><td>Probes ports to find services</td><td>Distinct SYN ports from one source</td><td class="m">15 in 10 s</td><td><span class="chip medium">medium</span></td></tr>
<tr><td>SYN Flood</td><td>Exhausts server connection state</td><td>Half-open SYNs to one host and port</td><td class="m">100 in 5 s</td><td><span class="chip high">high</span></td></tr>
<tr><td>ICMP Flood</td><td>Saturates bandwidth with pings</td><td>Echo requests from one source</td><td class="m">50 in 5 s</td><td><span class="chip medium">medium</span></td></tr>
<tr><td>ARP Spoofing</td><td>Poisons ARP caches (man in the middle)</td><td>IP announced with a changed MAC</td><td class="m">any change</td><td><span class="chip high">high</span></td></tr>
<tr><td>Brute Force</td><td>Guesses SSH, FTP, Telnet, RDP logins</td><td>New connections to a login port</td><td class="m">10 in 30 s</td><td><span class="chip high">high</span></td></tr>
<tr><td>Web Attack</td><td>Sends SQL, script or shell fragments</td><td>Regex signatures in payload</td><td class="m">any match</td><td><span class="chip high">high</span></td></tr></tbody></table></div>
</div></section>

<section class="sec" id="demo"><div class="wrap"><h2>Live demo</h2>
<p class="lead">This dashboard talks to the Python detection engine through the Flask API. Click an attack, or run all six. Crafted packets are fed to the engine; nothing is sent over any network. Try "Send normal traffic" to see that harmless activity raises no alert.</p>
<div class="shell">
<aside>
  <div><h1>NIDS Console</h1><div class="sub">Network intrusion detection, hybrid rules</div></div>
  <div class="live"><span class="dot"></span>Monitoring</div>
  <div><h2>Run a test attack</h2><div class="btns" id="btns"></div></div>
  <div class="btns">
    <button class="safe" id="b-all">Run all six attacks</button>
    <button class="safe" id="b-ben">Send normal traffic <small>no alerts</small></button>
    <button class="quiet" id="b-clr">Clear all alerts</button>
  </div>
  <p class="note">Test attacks are crafted packets fed to the Python detection engine. Nothing is sent over any network.</p>
</aside>
<main>
  <section class="stats">
    <div class="card"><div class="v" id="s-pk">0</div><div class="l">Packets inspected</div></div>
    <div class="card"><div class="v" id="s-al">0</div><div class="l">Alerts raised</div></div>
    <div class="card"><div class="v" id="s-hi">0</div><div class="l">High severity</div></div>
    <div class="card"><div class="v" id="s-top" style="font-size:20px;line-height:1.7">-</div><div class="l">Most active source</div></div>
  </section>
  <section class="g2">
    <div class="card"><h2>Alerts over time (per 10 seconds)</h2><div class="cb"><canvas id="tl"></canvas></div></div>
    <div class="card"><h2>Attack types</h2><div class="cb"><canvas id="ty"></canvas></div></div>
  </section>
  <section class="g2">
    <div class="card scroll"><h2>Latest alerts</h2>
      <table><thead><tr><th>Time</th><th>Attack</th><th>Severity</th><th>Source</th><th>Target</th><th>Evidence</th><th>Action</th></tr></thead><tbody id="rows"></tbody></table>
      <div class="empty" id="empty">No alerts yet. Run a test attack from the left panel.</div></div>
    <div style="display:grid;gap:14px;align-content:start">
      <div class="card"><h2>Blocked IPs</h2><div id="blocked"></div><p class="note"><a href="/api/export">Download alerts (CSV)</a></p></div>
      <div class="card"><h2>Top sources</h2><ol id="top"></ol></div>
      <div class="card"><h2>Active thresholds</h2><div class="rules" id="rules"></div></div>
    </div>
  </section>
</main></div></div></section>

<section class="sec" id="results"><div class="wrap"><h2>Results</h2>
<p class="lead">Fifty randomised runs per attack plus 50 benign traces (5,679 packets), all synthetic traffic generated by the project's own code. These results show the rules behave as designed; they are not a claim about accuracy on a production network.</p>
<div class="grid2c"><div class="card"><h3>Packets seen before the alert fires</h3><p>Every attack was detected in 50 of 50 runs.</p><div style="margin-top:10px">
<div class="bar"><span>Web Attack</span><i style="width:1%"></i><em>1</em></div><div class="bar"><span>ARP Spoofing</span><i style="width:2%"></i><em>2</em></div><div class="bar"><span>Brute Force</span><i style="width:10%"></i><em>10</em></div><div class="bar"><span>Port Scan</span><i style="width:15%"></i><em>15</em></div><div class="bar"><span>ICMP Flood</span><i style="width:50%"></i><em>50</em></div><div class="bar"><span>SYN Flood</span><i style="width:100%"></i><em>100</em></div></div></div>
<div class="card"><h3>Stress tests: where it breaks</h3><p>Runs (of 50) that raised an alert.</p><div style="margin-top:10px">
<div class="bar bad"><span>Slow port scan</span><i style="width:0%"></i><em>0 / 50</em></div><div class="bar bad"><span>Slow brute force</span><i style="width:0%"></i><em>0 / 50</em></div><div class="bar bad"><span>Attack inside TLS</span><i style="width:0%"></i><em>0 / 50</em></div><div class="bar bad"><span>Harmless many-port host</span><i style="width:100%"></i><em>50 / 50</em></div></div></div></div>
</div></section>

<section class="sec" id="limits"><div class="wrap"><h2>Limitations and future scope</h2>
<div class="grid2c"><div class="card"><h3>Limitations</h3><p>Slow scans and slow brute force stay under fixed thresholds. Payloads inside TLS are invisible. A harmless host that touches many ports looks like a scan. There is no stream reassembly and no automatic blocking. Results come from synthetic traffic.</p></div>
<div class="card"><h3>Future scope</h3><p>Machine learning on flow features with a corrected dataset, adaptive per-host baselines, Suricata or Zeek feeds into this dashboard, TLS metadata analysis, optional firewall response, and e-mail or chat notifications.</p></div></div>
<div class="card" style="margin-top:14px"><h3>A bug found in testing</h3><p>The SYN-flood demo once showed no alert right after a port scan, because the scan's many-port SYNs hid the flood. Counting SYNs per host and port fixed it. Lesson: test attacks together, not only one at a time.</p></div>
</div></section>

<section class="sec" id="stack"><div class="wrap"><h2>Technology stack</h2>
<span class="tag">Python 3.12</span><span class="tag">Scapy 2.8</span><span class="tag">Flask 3.1</span><span class="tag">SQLite</span><span class="tag">Chart.js 4.4</span><span class="tag">Npcap (Windows capture)</span>
</div></section>

<section class="sec" id="run"><div class="wrap"><h2>Run the full Python version</h2>
<p class="lead">The Python project adds real packet capture and a database. Test only on networks you own or have permission to test.</p>
<pre>pip install flask scapy
python app.py                       # dashboard at http://127.0.0.1:5000
python app.py --live                # sniff a real interface (Administrator + Npcap on Windows)
python app.py --pcap capture.pcap   # replay a Wireshark capture</pre>
</div></section>

<section class="sec" id="refs"><div class="wrap"><h2>References</h2><ol class="refs">
<li>Chinnasamy et al., "Deep learning-driven methods for network-based intrusion detection systems: A systematic review," ICT Express 11(1), 181-215, 2025.</li>
<li>Liu et al., "Error prevalence in NIDS datasets: A case study on CIC-IDS-2017 and CSE-CIC-IDS-2018," IEEE CNS, 2022.</li>
<li>Lanvin et al., "Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes," CRiSIS 2022, pp. 18-33.</li>
<li>OISF, "Suricata 8.0.7 released," Sep. 2026. forum.suricata.io</li>
<li>The Zeek Project, Zeek 8.0 (LTS), 2025. zeek.org</li>
<li>W. Eddy, Ed., "Transmission Control Protocol (TCP)," RFC 9293, IETF, 2022.</li></ol>
<footer>Computer Networks project &nbsp;|&nbsp; Shanmukha Srikar (24BYB0144) &nbsp;|&nbsp; VIT Vellore, SCORE</footer>
</div></section>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const COL={"Port Scan":"#3b7ea1","SYN Flood":"#c8372d","ICMP Flood":"#d98a1c","ARP Spoofing":"#7a4fa3","Brute Force":"#0f4c5c","Web Attack":"#8a3b52"};
let names=[];
const post=u=>fetch(u,{method:"POST"}).then(refresh);
fetch("/api/attacks").then(r=>r.json()).then(a=>{names=a.map(x=>x.name);
  $("btns").innerHTML=a.map(x=>`<button data-a="${x.name}">${x.name}<small>${x.sev}</small></button>`).join("")});
$("btns").onclick=e=>{const b=e.target.closest("button");if(b)post("/api/run/"+encodeURIComponent(b.dataset.a))};
$("b-ben").onclick=()=>post("/api/run/normal");
$("b-clr").onclick=()=>post("/api/clear");
$("b-all").onclick=()=>{let i=0;(function next(){if(i<names.length){post("/api/run/"+encodeURIComponent(names[i++]));setTimeout(next,450)}})()};
const tl=new Chart($("tl"),{type:"bar",data:{labels:[],datasets:[{data:[],backgroundColor:"#3b7ea1",borderRadius:4}]},options:{maintainAspectRatio:false,animation:false,plugins:{legend:{display:false}},scales:{y:{beginAtZero:true,ticks:{precision:0},grid:{color:"rgba(93,107,124,.22)"}},x:{grid:{display:false}}}}});
const ty=new Chart($("ty"),{type:"doughnut",data:{labels:[],datasets:[{data:[],backgroundColor:[],borderWidth:0}]},options:{maintainAspectRatio:false,animation:false,cutout:"62%",plugins:{legend:{position:"right",labels:{boxWidth:12,color:"#8a97a6"}}}}});
function refresh(){fetch("/api/state").then(r=>r.json()).then(s=>{
  $("s-pk").textContent=s.packets.toLocaleString();$("s-al").textContent=s.alerts;$("s-hi").textContent=s.high;$("s-top").textContent=s.top_source;
  $("top").innerHTML=s.top.map(([a,c])=>`<li>${esc(a)} <span>${c} ${c===1?"alert":"alerts"}</span></li>`).join("")||"<li><span>None yet</span></li>";
  $("rules").innerHTML=Object.entries(s.cfg).map(([k,v])=>`<div>${k}<b>${v}</b></div>`).join("");
  tl.data.labels=s.labels;tl.data.datasets[0].data=s.timeline;tl.update();
  const n=Object.keys(s.by_type);ty.data.labels=n;ty.data.datasets[0].data=n.map(k=>s.by_type[k]);ty.data.datasets[0].backgroundColor=n.map(k=>COL[k]);ty.update();
  $("blocked").innerHTML=s.blocked.map(ip=>`<button data-un="${ip}">${ip}<small>Unblock</small></button>`).join("")||"<p class=note>None</p>";
  $("empty").style.display=s.alerts?"none":"block";
  $("rows").innerHTML=s.rows.map(a=>`<tr><td class="m">${a.time}</td><td>${esc(a.type)}</td><td><span class="chip ${a.sev}">${a.sev}</span></td><td class="m">${esc(a.src)}</td><td class="m">${esc(a.dst)}</td><td>${esc(a.detail)}</td><td>${/^[0-9.]+$/.test(a.src)?`<button data-ip="${a.src}">Block IP</button>`:""}</td></tr>`).join("");
})}
const fw=(act,ip)=>fetch(`/api/${act}/${ip}`,{method:"POST",headers:{"X-NIDS":"1"}}).then(r=>r.json()).then(j=>{if(j.error)alert(j.error);refresh()});
$("rows").onclick=e=>{const b=e.target.closest("[data-ip]");if(b&&confirm("Block "+b.dataset.ip+"?"))fw("block",b.dataset.ip)};
$("blocked").onclick=e=>{const b=e.target.closest("[data-un]");if(b)fw("unblock",b.dataset.un)};
refresh();setInterval(refresh,2000);
</script></body></html>"""

# ------------------------------------------------------------------ main
if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="sniff a real interface")
    ap.add_argument("--iface", help="network adapter for --live")
    ap.add_argument("--pcap", help="replay a pcap file")
    args = ap.parse_args()
    if args.pcap:
        from scapy.all import rdpcap
        for pk in rdpcap(args.pcap):
            feed(pk)
    if args.live:
        from scapy.all import sniff
        threading.Thread(target=lambda: sniff(iface=args.iface, filter="ip or arp", prn=feed, store=False), daemon=True).start()
    app.run(host="127.0.0.1", port=5000, debug=False)