# PCAP Sentinel

Lightweight Python packet-capture analyzer and mini-IDS built with Scapy. Streams `.pcap` / `.pcapng` files and produces CLI, JSON, and HTML reports with XSS-safe rendering.

## Features
- **Streaming ingestion** using Scapy `PcapReader` (avoids loading entire captures into RAM).
- **Sliding time-window analysis** (`--window`, default `60s`) for burst-based alerts.
- **Detections:**
  - `ARP Spoofing`: flags an IP mapped to multiple MAC addresses in ARP replies.
  - `SYN Port Scan`: flags hosts probing many unique destination ports within the time window.
  - `High SYN Rate (Potential Flood / Brute-Force)`: flags concentrated SYN bursts to sensitive ports (FTP, SSH, Telnet, MySQL, RDP, PostgreSQL).
  - `Suspicious DNS Query`: flags high Shannon entropy DNS labels while filtering common `.arpa` and `_` service records.
- **IPv4 & IPv6 support**, mutually exclusive base protocol counts, and privacy-safe report output (logs filename only, not full host path).

## Usage
```bash
pip install scapy
python generate_test_pcap.py
python pcap_sentinel.py sample_traffic.pcap --window 60 --scan-threshold 15 --syn-threshold 20
```

## Sample Report
![PCAP Sentinel HTML Report](docs/report_preview.png)

## Limitations
- Sliding-window logic assumes chronologically ordered capture files.
- High SYN rate indicates connection-attempt bursts and does not confirm failed authentication without session-layer inspection.
- Intended for offline analysis of authorized network captures and synthetic test traffic.