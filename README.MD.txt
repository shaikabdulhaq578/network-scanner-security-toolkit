Network Security Toolkit

A lightweight **Network Security Toolkit** built in **Python**, designed for ethical network analysis and port scanning.  
It provides fast, multithreaded scanning, live host discovery, banner grabbing, and automatic CSV/JSON reporting with service detection — all in one package.



Features

- Multithreaded Port Scanner — Quickly scan single or multiple hosts using TCP connect.
- Subnet Analyzer — Automatically discover live hosts in any CIDR subnet.
- Automatic Reporting — Generates per-host `.csv` and `.txt` reports with timestamps.
- Service Detection — Infers likely services from port numbers and banner keywords.
- Aggregated Summary Reports — Produces combined `.csv` and `.json` summaries across entire subnets.
- Top Hosts Overview — Automatically lists hosts with the most open ports.
- Banner Grabbing — Captures service banners for deeper inspection.
- Safe & Legal Design — Uses standard TCP sockets; does **not** use raw packets or privileged operations.




Project Structure

network-security-toolkit/
│
├── main.py # Single-host scanner CLI
├── scanner.py # Port scanning + banner grabbing
├── report.py # CSV and text report generation
├── analyzer.py # Subnet host discovery
├── batch_scan.py # Subnet discovery + scanning + automatic aggregation
├── aggregator.py # Merges per-host reports into master CSV/JSON with service inference
└── reports/ # Auto-created output folder



Run the Toolkit
Single Host Scan
python main.py -t 127.0.0.1 -s 1 -e 1024



Scans localhost (your PC) between ports 1–1024 and saves reports in reports/.

Subnet Discovery

python analyzer.py -n 192.168.1.0/24 --ping-fallback

Finds live hosts on your LAN.

Batch Scan (Full Automation)

python batch_scan.py -n 192.168.1.0/24 -s 1 -e 1024 --banner

Discovers all live hosts, scans them, saves reports, and creates aggregated CSV + JSON summaries automatically.



How It Works
1. Analyzer (analyzer.py)

Scans a subnet (e.g. 192.168.1.0/24) to find live hosts using TCP probes or optional ICMP ping.

2. Scanner (scanner.py)

Runs a threaded TCP connect scan for each open port.

Optional --banner flag captures short service responses.

3. Reports (report.py)

Saves per-host scan results in .csv and .txt formats with timestamps.

4. Aggregator (aggregator.py)

Merges all results into a single summary file (.csv + .json).

Infers likely services using:

Port → common service map

Banner keyword detection (e.g., "OpenSSH", "Apache", "MySQL")



Ethical & Legal Notice

This toolkit is for educational and authorized security testing only.
Scanning networks or systems you don’t own or have explicit permission to test can be illegal under computer misuse laws.
Use responsibly and ethically.