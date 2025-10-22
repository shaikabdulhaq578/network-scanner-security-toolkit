# report.py
import csv
from datetime import datetime
import os

def save_csv_report(scan_result, out_dir="reports"):
    """
    scan_result: dict returned by port_scan
    Saves CSV file containing: timestamp, target, port, status, banner
    Returns filename.
    """
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{scan_result['target'].replace('.', '_')}_{ts}.csv"
    filepath = os.path.join(out_dir, filename)

    with open(filepath, "w", newline='', encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp_utc", "target", "port", "status", "banner"])
        for entry in scan_result["open_ports"]:
            writer.writerow([scan_result["timestamp"], scan_result["target"], entry["port"], entry["status"], entry["banner"]])
    return filepath

def save_text_summary(scan_result, out_dir="reports"):
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{scan_result['target'].replace('.', '_')}_{ts}.txt"
    filepath = os.path.join(out_dir, filename)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(f"Scan Report\n")
        f.write(f"Timestamp (UTC): {scan_result['timestamp']}\n")
        f.write(f"Target: {scan_result['target']}\n")
        f.write(f"Port range: {scan_result['start_port']} - {scan_result['end_port']}\n")
        f.write(f"Open ports found: {len(scan_result['open_ports'])}\n\n")
        for entry in scan_result["open_ports"]:
            f.write(f"- Port {entry['port']}: {entry['status']}\n")
            if entry["banner"]:
                f.write(f"  Banner: {entry['banner']}\n")
    return filepath
