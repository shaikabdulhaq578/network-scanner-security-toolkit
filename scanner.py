# scanner.py
import socket
import threading
from datetime import datetime

# Small helper to try getting a banner from a service
def grab_banner(ip, port, timeout=0.5):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, port))
        try:
            # Try sending nothing, just receive
            banner = s.recv(1024)
            s.close()
            return banner.decode(errors="ignore").strip()
        except Exception:
            s.close()
            return ""
    except Exception:
        return ""

def _scan_port_worker(ip, port, results, lock, banner_grab=False):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        code = s.connect_ex((ip, port))
        s.close()
        if code == 0:
            entry = {"port": port, "status": "open", "banner": ""}
            if banner_grab:
                entry["banner"] = grab_banner(ip, port, timeout=0.5)
            with lock:
                results.append(entry)
            print(f"[OPEN] {ip}:{port}  {entry['banner']}")
    except Exception:
        # ignore noisy errors for robustness
        pass

def port_scan(ip, start_port=1, end_port=1024, threads=200, banner_grab=False):
    """
    Scans ports on a single IP, returns a list of dicts:
    [{"port": 22, "status":"open", "banner": "OpenSSH..."}, ...]
    """
    print(f"\n🔍 Scanning {ip} ports {start_port}-{end_port} ...")
    results = []
    lock = threading.Lock()
    workers = []
    port_range = range(start_port, end_port + 1)

    # Create and start threads (bounded by threads param)
    for port in port_range:
        t = threading.Thread(target=_scan_port_worker, args=(ip, port, results, lock, banner_grab))
        workers.append(t)
        t.start()

        # throttle if too many live threads
        while threading.active_count() > threads:
            pass

    # wait for all to finish
    for t in workers:
        t.join()

    results_sorted = sorted(results, key=lambda x: x["port"])
    print(f"\n✅ Scan complete. {len(results_sorted)} open ports found on {ip}.\n")
    return {
        "target": ip,
        "start_port": start_port,
        "end_port": end_port,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "open_ports": results_sorted
    }
