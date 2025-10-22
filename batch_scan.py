# batch_scan.py
import os
from analyzer import scan_subnet
from scanner import port_scan
from report import save_csv_report, save_text_summary
from aggregator import aggregate_reports
import argparse

def print_top_hosts(rows, top_n=5):
    if not rows:
        print("No hosts to summarize.")
        return
    print("\n=== Top Hosts by Open Ports ===")
    for i, r in enumerate(rows[:top_n], 1):
        print(f"{i}. {r['host']}  | open_ports={r['num_open_ports']}  | likely={r['likely_services']}")

def batch_scan_subnet(cidr, start_port=1, end_port=1024, banner=False, threads=200, probe_threads=200, ping_fallback=False):
    # 1) Discover live hosts
    discovery = scan_subnet(cidr, threads=probe_threads, use_ping_fallback=ping_fallback)
    live_hosts = discovery["live_hosts"]
    out_dir = os.path.join("reports", "batch_" + cidr.replace("/", "_"))
    os.makedirs(out_dir, exist_ok=True)

    if not live_hosts:
        print("No live hosts discovered. Nothing to scan.")
        return None

    # 2) Scan each host and save per-host reports
    for ip in live_hosts:
        print(f"\n--- Scanning host {ip} ---")
        result = port_scan(ip, start_port=start_port, end_port=end_port, threads=threads, banner_grab=banner)
        save_csv_report(result, out_dir=out_dir)
        save_text_summary(result, out_dir=out_dir)

    # 3) Aggregate results (CSV + JSON) and print summary
    csv_path, json_path, rows = aggregate_reports(out_dir, out_dir="reports", out_prefix="summary")
    print_top_hosts(rows, top_n=5)
    print(f"\nBatch scan folder: {out_dir}")
    if csv_path: print(f"Summary CSV:  {csv_path}")
    if json_path: print(f"Summary JSON: {json_path}")
    return {"batch_dir": out_dir, "summary_csv": csv_path, "summary_json": json_path, "rows": rows}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Discover hosts in subnet; scan each; aggregate results.")
    parser.add_argument("-n", "--network", required=True, help="CIDR subnet (e.g. 192.168.1.0/24)")
    parser.add_argument("-s", "--start", type=int, default=1, help="Start port")
    parser.add_argument("-e", "--end", type=int, default=1024, help="End port")
    parser.add_argument("--banner", action="store_true", help="Attempt banner grab (slower)")
    parser.add_argument("--threads", type=int, default=200, help="Threads per host during scanning")
    parser.add_argument("--probe-threads", type=int, default=200, help="Threads during discovery")
    parser.add_argument("--ping-fallback", action="store_true", help="Use system ping as discovery fallback")
    args = parser.parse_args()

    batch_scan_subnet(
        args.network,
        start_port=args.start,
        end_port=args.end,
        banner=args.banner,
        threads=args.threads,
        probe_threads=args.probe_threads,
        ping_fallback=args.ping_fallback
    )
