"""Manual IP blocking through Windows Firewall (needs an Administrator terminal)."""
import ipaddress, socket, subprocess

BLOCKED = set()


def protected():
    """Addresses that must never be blocked: this computer and its gateway."""
    ips = set()
    try:
        ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    try:
        from scapy.all import conf
        _, mine, gateway = conf.route.route("8.8.8.8")
        ips.update((mine, gateway))
    except Exception:
        pass
    return ips


def check(ip):
    a = ipaddress.IPv4Address(ip)  # raises ValueError for anything else
    if a.is_loopback or a.is_multicast or a.is_unspecified or str(a) == "255.255.255.255" or str(a) in protected():
        raise ValueError(f"{a} is protected and cannot be blocked")
    return str(a)


def netsh(*args):
    try:
        r = subprocess.run(["netsh", "advfirewall", "firewall", *args], capture_output=True, text=True)
    except FileNotFoundError:
        raise RuntimeError("Blocking works only on Windows")
    if r.returncode:
        raise RuntimeError("Firewall command failed. Run the terminal as Administrator.")


def block(ip):
    ip = check(ip)
    if ip not in BLOCKED:
        netsh("add", "rule", f"name=NIDS block {ip}", "dir=in", "action=block", f"remoteip={ip}")
        BLOCKED.add(ip)


def unblock(ip):
    ip = str(ipaddress.IPv4Address(ip))
    netsh("delete", "rule", f"name=NIDS block {ip}")
    BLOCKED.discard(ip)
