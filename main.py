# main.py
from scanner import port_scan
from report import save_csv_report, save_text_summary
import argparse
import ipaddress

def parse_args():
    parser = argparse.ArgumentParser(description="Network Security Toolkit - Port Scanner with Reporting")
    parser.add_argument("-t", "--target", required=True, help="Target IP address (e.g. 192.168.1.10)")
    parser.add_argument("-s", "--start", type=int, default=1, help="Start port (default 1)")
    parser.add_argument("-e", "--end", type=int, default=1024, help="End port (default 1024)")
    parser.add_argument("--banner", action="store_true", help="Attempt simple banner grab (may slow scan)")
    parser.add_argument("--threads", type=int, default=200, help="Max concurrent threads (default 200)")
    return parser.parse_args()

def valid_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False

def main():
    args = parse_args()
    target = args.target
    if not valid_ip(target):
        print("ERROR: target must be a valid IP address (e.g. 192.168.1.10)")
        return

    # Run the scan
    scan_result = port_scan(target, start_port=args.start, end_port=args.end, threads=args.threads, banner_grab=args.banner)

    # Save reports
    csv_path = save_csv_report(scan_result)
    txt_path = save_text_summary(scan_result)

    print(f"Saved CSV report: {csv_path}")
    print(f"Saved text summary: {txt_path}")

if __name__ == "__main__":
    main()
