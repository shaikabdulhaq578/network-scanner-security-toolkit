# analyzer.py
import socket
import threading
import ipaddress
from datetime import datetime

# Quick TCP "ping" by trying to connect to a port (80/443)
def tcp_probe(ip, port=80, timeout=0.4):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        code = s.connect_ex((str(ip), port))
        s.close()
        return code == 0
    except Exception:
        return False

# Optional system ping fallback (works on many platforms)
def system_ping(ip, count=1):
    import platform, subprocess
    param = "-n" if platform.system().lower()=="windows" else "-c"
    cmd = ["ping", param, str(count), str(ip)]
    try:
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
        return res.returncode == 0
    except Exception:
        return False

def _worker_probe(ip, results, lock, use_ping_fallback=False):
    # Try common ports first
    alive = tcp_probe(ip, 80, timeout=0.35) or tcp_probe(ip, 443, timeout=0.35)
    if not alive and use_ping_fallback:
        alive = system_ping(ip)
    if alive:
        with lock:
            results.append(str(ip))

def scan_subnet(cidr, threads=200, use_ping_fallback=False):
    """
    cidr: e.g. "192.168.1.0/24"
    returns: list of alive IP strings
    """
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = list(net.hosts())
    print(f"\n🔎 Scanning subnet {cidr} ({len(hosts)} hosts) ...")
    results = []
    lock = threading.Lock()
    workers = []

    for ip in hosts:
        t = threading.Thread(target=_worker_probe, args=(ip, results, lock, use_ping_fallback))
        workers.append(t)
        t.start()
        while threading.active_count() > threads:
            pass

    for t in workers:
        t.join()

    results_sorted = sorted(results, key=lambda s: tuple(int(x) for x in s.split('.')))
    print(f"\n✅ Subnet scan complete. {len(results_sorted)} live hosts found.\n")
    return {
        "subnet": cidr,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "live_hosts": results_sorted
    }

# CLI usage
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Subnet analyzer - find live hosts")
    parser.add_argument("-n", "--network", required=True, help="CIDR subnet (e.g. 192.168.1.0/24)")
    parser.add_argument("--threads", type=int, default=200, help="Max concurrent threads")
    parser.add_argument("--ping-fallback", action="store_true", help="Use system ping as fallback when TCP probe fails")
    args = parser.parse_args()

    res = scan_subnet(args.network, threads=args.threads, use_ping_fallback=args.ping_fallback)
    print("Live hosts:")
    for h in res["live_hosts"]:
        print(" -", h)
