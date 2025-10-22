# aggregator.py
import csv, os, glob, re, json
from datetime import datetime

# Port -> likely service (extend as needed)
COMMON_SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    110: "POP3", 123: "NTP", 143: "IMAP", 161: "SNMP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    587: "SMTP-Submit", 631: "IPP", 873: "rsync", 990: "FTPS",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    2049: "NFS", 2375: "Docker", 27017: "MongoDB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC",
    6379: "Redis", 8000: "HTTP-alt", 8080: "HTTP-alt", 9200: "Elasticsearch"
}

# Banner keyword -> service hint (very lightweight heuristics)
BANNER_HINTS = [
    (r"openssh|ssh-\d", "SSH"),
    (r"apache|nginx|http/\d|server:", "HTTP"),
    (r"ssl|tls|https", "HTTPS"),
    (r"samba|smb", "SMB"),
    (r"mysql", "MySQL"),
    (r"postgresql|psql", "PostgreSQL"),
    (r"mongodb", "MongoDB"),
    (r"redis", "Redis"),
    (r"rdp|mstsc", "RDP"),
    (r"vnc", "VNC"),
    (r"ftp", "FTP"),
    (r"imap", "IMAP"),
    (r"pop3", "POP3"),
    (r"smtp", "SMTP"),
    (r"docker", "Docker"),
    (r"elasticsearch", "Elasticsearch"),
]

def parse_csv_file(filepath):
    entries = []
    with open(filepath, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                row['port'] = int(row.get('port', 0))
            except Exception:
                row['port'] = None
            entries.append(row)
    return entries

def extract_top_banners(entries, top_n=3):
    banners = []
    for e in entries:
        b = (e.get('banner') or "").strip()
        if b:
            s = re.sub(r'\s+', ' ', b)
            if len(s) > 120:
                s = s[:117] + "..."
            if s not in banners:
                banners.append(s)
            if len(banners) >= top_n:
                break
    return banners

def infer_services_from_ports(ports):
    services = []
    for p in sorted(ports):
        if p in COMMON_SERVICES:
            services.append(f"{p}:{COMMON_SERVICES[p]}")
    return services

def infer_services_from_banners(banners):
    hints = set()
    for b in banners:
        lo = b.lower()
        for pat, svc in BANNER_HINTS:
            if re.search(pat, lo):
                hints.add(svc)
    return sorted(list(hints))

def aggregate_reports(batch_reports_dir, out_dir="reports", out_prefix="summary"):
    """
    Collect all per-host CSVs from batch_reports_dir and write:
      - aggregated CSV
      - aggregated JSON
    Returns (csv_path, json_path, rows_list)
    """
    csv_files = glob.glob(os.path.join(batch_reports_dir, "*.csv"))
    if not csv_files:
        print("No CSV files found in", batch_reports_dir)
        return None, None, []

    rows = []
    for f in csv_files:
        try:
            entries = parse_csv_file(f)
        except Exception as e:
            print(f"Warning: failed reading {f}: {e}")
            continue
        if not entries:
            continue

        target = entries[0].get('target') or "unknown"
        open_ports = [e['port'] for e in entries if e.get('status') == 'open' and e.get('port')]
        num_open = len(open_ports)
        open_ports_str = ",".join(str(p) for p in open_ports)

        port_services = infer_services_from_ports(open_ports)
        banners = extract_top_banners(entries, top_n=3)
        banner_hints = infer_services_from_banners(banners)

        likely = sorted(set(port_services + banner_hints))
        likely_services_str = ",".join(likely)

        rows.append({
            "host": target,
            "num_open_ports": num_open,
            "open_ports": open_ports_str,
            "likely_services": likely_services_str,
            "top_banners": " | ".join(banners),
            "source_csv": os.path.abspath(f)
        })

    # sort by most open ports then host
    rows_sorted = sorted(rows, key=lambda x: (x["num_open_ports"], x["host"]), reverse=True)

    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    suffix = os.path.basename(os.path.normpath(batch_reports_dir))
    out_csv = os.path.join(out_dir, f"{out_prefix}_{suffix}_{ts}.csv")
    out_json = os.path.join(out_dir, f"{out_prefix}_{suffix}_{ts}.json")

    # write CSV
    with open(out_csv, "w", newline='', encoding='utf-8') as fout:
        fieldnames = ["host", "num_open_ports", "open_ports", "likely_services", "top_banners", "source_csv"]
        writer = csv.DictWriter(fout, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows_sorted:
            writer.writerow(r)

    # write JSON
    payload = {
        "generated_utc": datetime.utcnow().isoformat() + "Z",
        "batch_source": batch_reports_dir,
        "hosts": rows_sorted
    }
    with open(out_json, "w", encoding="utf-8") as jf:
        json.dump(payload, jf, indent=2)

    print(f"Aggregated summary CSV:  {out_csv}")
    print(f"Aggregated summary JSON: {out_json}")
    return out_csv, out_json, rows_sorted

# CLI
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Aggregate per-host CSVs to a single CSV/JSON summary")
    parser.add_argument("-i", "--input", required=True, help="Batch folder (e.g., reports/batch_192.168.1.0_24)")
    parser.add_argument("-o", "--out", default="reports", help="Output dir")
    args = parser.parse_args()
    aggregate_reports(args.input, out_dir=args.out)
