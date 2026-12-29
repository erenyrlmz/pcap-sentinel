#!/usr/bin/env python3
"""
PCAP Sentinel - Lightweight Network Traffic Analyzer & Mini-IDS
Streams .pcap/.pcapng files and detects SYN port scans, high SYN bursts,
ARP spoofing, and suspicious high-entropy DNS queries.
Sliding time-window checks assume chronologically ordered captures.
"""

import argparse
import html
import json
import math
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, PcapReader, TCP, UDP
from scapy.error import Scapy_Exception

SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
}


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits/char) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def get_ip_info(pkt) -> tuple[str, str, str] | None:
    """Return (src, dst, version) for IPv4 or IPv6 packets."""
    if pkt.haslayer(IP):
        return pkt[IP].src, pkt[IP].dst, "IPv4"
    if pkt.haslayer(IPv6):
        return pkt[IPv6].src, pkt[IPv6].dst, "IPv6"
    return None


def analyze_pcap(
    pcap_path: Path,
    window_seconds: int = 60,
    scan_threshold: int = 15,
    syn_threshold: int = 20,
) -> dict:
    total_packets = 0
    proto_counts = Counter()
    ip_versions = Counter()
    dns_queries = 0

    syn_port_windows = defaultdict(deque)      # (src, dst) -> deque[(ts, dport)]
    syn_port_counts = defaultdict(Counter)     # (src, dst) -> Counter(dport)
    syn_port_peaks = {}                        # (src, dst) -> {"count": int, "sample_ports": list}

    syn_rate_windows = defaultdict(deque)      # (src, dst, dport) -> deque[ts]
    syn_rate_peaks = defaultdict(int)          # (src, dst, dport) -> max count in window

    arp_bindings = defaultdict(set)            # ip -> set(mac)
    suspicious_dns = []
    seen_dns_alerts = set()

    with PcapReader(str(pcap_path)) as reader:
        for pkt in reader:
            total_packets += 1
            ts = float(pkt.time)

            # Mutually exclusive base classification (sums to total_packets)
            if pkt.haslayer(ARP):
                proto_counts["ARP"] += 1
            elif pkt.haslayer(TCP):
                proto_counts["TCP"] += 1
            elif pkt.haslayer(UDP):
                proto_counts["UDP"] += 1
            elif pkt.haslayer(ICMP):
                proto_counts["ICMP"] += 1
            elif pkt.haslayer(IPv6) and pkt[IPv6].nh == 58:
                proto_counts["ICMPv6"] += 1
            else:
                proto_counts["Other"] += 1

            ip_info = get_ip_info(pkt)
            if ip_info:
                ip_versions[ip_info[2]] += 1

            # 1. ARP Spoofing check (ARP Reply: op == 2)
            if pkt.haslayer(ARP) and pkt[ARP].op == 2:
                src_ip = pkt[ARP].psrc
                src_mac = pkt[ARP].hwsrc.lower()
                if src_ip and src_ip != "0.0.0.0":
                    arp_bindings[src_ip].add(src_mac)

            # 2. Sliding-window SYN Port Scan & High SYN Rate checks (IPv4 + IPv6)
            if ip_info and pkt.haslayer(TCP):
                flags = int(pkt[TCP].flags)
                is_syn_only = bool(flags & 0x02) and not bool(flags & 0x10)
                if is_syn_only:
                    src, dst, _ = ip_info
                    dport = int(pkt[TCP].dport)

                    pair_key = (src, dst)
                    port_dq = syn_port_windows[pair_key]
                    port_cnt = syn_port_counts[pair_key]
                    port_dq.append((ts, dport))
                    port_cnt[dport] += 1
                    while port_dq and ts - port_dq[0][0] > window_seconds:
                        _, old_port = port_dq.popleft()
                        port_cnt[old_port] -= 1
                        if port_cnt[old_port] <= 0:
                            del port_cnt[old_port]

                    unique_ports = len(port_cnt)
                    if unique_ports > syn_port_peaks.get(pair_key, {}).get("count", 0):
                        syn_port_peaks[pair_key] = {
                            "count": unique_ports,
                            "sample_ports": sorted(port_cnt.keys())[:10],
                        }

                    if dport in SENSITIVE_PORTS:
                        rate_key = (src, dst, dport)
                        rate_dq = syn_rate_windows[rate_key]
                        rate_dq.append(ts)
                        while rate_dq and ts - rate_dq[0] > window_seconds:
                            rate_dq.popleft()
                        if len(rate_dq) > syn_rate_peaks[rate_key]:
                            syn_rate_peaks[rate_key] = len(rate_dq)

            # 3. Suspicious DNS / Potential Tunneling check (reduces common false positives)
            if ip_info and pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
                dns_queries += 1
                raw_qname = pkt[DNSQR].qname
                qname = (
                    raw_qname.decode("utf-8", errors="ignore").rstrip(".").lower()
                    if isinstance(raw_qname, bytes)
                    else str(raw_qname).rstrip(".").lower()
                )
                if qname and not qname.endswith((".in-addr.arpa", ".ip6.arpa")):
                    first_label = qname.split(".")[0]
                    if not first_label.startswith("_"):
                        label_entropy = shannon_entropy(first_label)
                        full_entropy = shannon_entropy(qname)
                        if (len(first_label) >= 20 and label_entropy >= 3.8) or (
                            len(qname) > 100 and full_entropy >= 4.0
                        ):
                            alert_key = (ip_info[0], qname)
                            if alert_key not in seen_dns_alerts:
                                seen_dns_alerts.add(alert_key)
                                suspicious_dns.append(
                                    {
                                        "src": ip_info[0],
                                        "qname": qname,
                                        "length": len(qname),
                                        "label_entropy": round(label_entropy, 2),
                                    }
                                )

    alerts = []

    for ip_addr, macs in arp_bindings.items():
        if len(macs) > 1:
            alerts.append(
                {
                    "severity": "CRITICAL",
                    "type": "ARP Spoofing",
                    "source": ", ".join(sorted(macs)),
                    "target": ip_addr,
                    "details": f"IP {ip_addr} mapped to {len(macs)} different MAC addresses.",
                }
            )

    for (src, dst), info in syn_port_peaks.items():
        if info["count"] >= scan_threshold:
            alerts.append(
                {
                    "severity": "HIGH",
                    "type": "SYN Port Scan",
                    "source": src,
                    "target": dst,
                    "details": (
                        f"{info['count']} unique destination ports probed within "
                        f"{window_seconds}s (sample: {info['sample_ports']})."
                    ),
                }
            )

    for (src, dst, dport), peak_count in syn_rate_peaks.items():
        if peak_count >= syn_threshold:
            service = SENSITIVE_PORTS.get(dport, str(dport))
            alerts.append(
                {
                    "severity": "HIGH",
                    "type": f"High SYN Rate - {service} (Potential Flood / Brute-Force)",
                    "source": src,
                    "target": f"{dst}:{dport}",
                    "details": (
                        f"{peak_count} SYN attempts to {service} (port {dport}) "
                        f"within {window_seconds}s."
                    ),
                }
            )

    for item in suspicious_dns:
        alerts.append(
            {
                "severity": "MEDIUM",
                "type": "Suspicious DNS Query",
                "source": item["src"],
                "target": item["qname"],
                "details": (
                    f"Query length={item['length']}, "
                    f"first-label entropy={item['label_entropy']}."
                ),
            }
        )

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    alerts.sort(key=lambda a: severity_order.get(a["severity"], 99))

    return {
        "file": pcap_path.name,
        "analyzed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "window_seconds": window_seconds,
        "total_packets": total_packets,
        "protocols": dict(proto_counts),
        "ip_versions": dict(ip_versions),
        "dns_queries": dns_queries,
        "alert_count": len(alerts),
        "alerts": alerts,
    }


def save_html_report(report: dict, output_path: Path) -> None:
    badge_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#3b82f6",
    }

    rows = []
    for a in report["alerts"]:
        sev = html.escape(a["severity"])
        color = badge_colors.get(a["severity"], "#64748b")
        rows.append(
            f"<tr>"
            f"<td><span class='badge' style='background:{color}'>{sev}</span></td>"
            f"<td>{html.escape(a['type'])}</td>"
            f"<td><code>{html.escape(a['source'])}</code></td>"
            f"<td><code>{html.escape(a['target'])}</code></td>"
            f"<td>{html.escape(a['details'])}</td>"
            f"</tr>"
        )

    alert_table = (
        "\n".join(rows)
        if rows
        else "<tr><td colspan='5'>No anomalies detected.</td></tr>"
    )
    proto_items = " | ".join(
        f"<strong>{html.escape(k)}:</strong> {v}" for k, v in report["protocols"].items()
    )
    ip_items = " | ".join(
        f"<strong>{html.escape(k)}:</strong> {v}" for k, v in report["ip_versions"].items()
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>PCAP Sentinel Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
  .card {{ background: #1e293b; border-radius: 10px; padding: 1.5rem; margin-bottom: 1.5rem; border: 1px solid #334155; }}
  h1, h2 {{ margin-top: 0; color: #38bdf8; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
  th, td {{ text-align: left; padding: 0.75rem; border-bottom: 1px solid #334155; font-size: 0.92rem; }}
  th {{ color: #94a3b8; text-transform: uppercase; font-size: 0.8rem; }}
  .badge {{ padding: 0.2rem 0.55rem; border-radius: 5px; font-weight: 700; color: #0f172a; font-size: 0.75rem; }}
  code {{ background: #0f172a; padding: 0.15rem 0.4rem; border-radius: 4px; color: #7dd3fc; }}
</style>
</head>
<body>
  <div class="card">
    <h1>PCAP Sentinel — Traffic Analysis Report</h1>
    <p><strong>Target File:</strong> <code>{html.escape(report['file'])}</code> &nbsp;|&nbsp;
       <strong>Analyzed:</strong> {html.escape(report['analyzed_at_utc'])} &nbsp;|&nbsp;
       <strong>Window:</strong> {report['window_seconds']}s &nbsp;|&nbsp;
       <strong>Total Packets:</strong> {report['total_packets']} &nbsp;|&nbsp;
       <strong>Alerts:</strong> {report['alert_count']}</p>
    <p><strong>Base Protocols:</strong> {proto_items or 'None'}</p>
    <p><strong>IP Layers:</strong> {ip_items or 'None'} &nbsp;|&nbsp;
       <strong>DNS Queries:</strong> {report['dns_queries']}</p>
  </div>
  <div class="card">
    <h2>Detected Anomalies</h2>
    <table>
      <thead>
        <tr><th>Severity</th><th>Alert Type</th><th>Source</th><th>Target</th><th>Details</th></tr>
      </thead>
      <tbody>{alert_table}</tbody>
    </table>
  </div>
</body>
</html>"""
    output_path.write_text(html_doc, encoding="utf-8")


def print_cli_summary(report: dict) -> None:
    print("=" * 72)
    print(f"PCAP SENTINEL REPORT | File: {report['file']} | Window: {report['window_seconds']}s")
    print(
        f"Packets: {report['total_packets']} | Protocols: {report['protocols']} | "
        f"IP: {report['ip_versions']} | DNS Queries: {report['dns_queries']}"
    )
    print("=" * 72)
    if not report["alerts"]:
        print("[OK] No suspicious traffic patterns detected.")
        return
    for idx, a in enumerate(report["alerts"], 1):
        print(f"[{idx}] [{a['severity']}] {a['type']}")
        print(f"    Source : {a['source']}")
        print(f"    Target : {a['target']}")
        print(f"    Details: {a['details']}")
    print("=" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="PCAP Sentinel - Mini-IDS & PCAP Analyzer")
    parser.add_argument("pcap_file", help="Path to the .pcap / .pcapng file")
    parser.add_argument("--json", dest="json_out", default="report.json", help="JSON report output path")
    parser.add_argument("--html", dest="html_out", default="report.html", help="HTML report output path")
    parser.add_argument("--window", type=int, default=60, help="Sliding time window in seconds")
    parser.add_argument("--scan-threshold", type=int, default=15, help="Unique ports threshold for SYN scan")
    parser.add_argument("--syn-threshold", type=int, default=20, help="SYN count threshold on sensitive ports")
    args = parser.parse_args()

    if args.window <= 0 or args.scan_threshold <= 0 or args.syn_threshold <= 0:
        print("[ERROR] Thresholds and window size must be positive integers.", file=sys.stderr)
        sys.exit(1)

    pcap_path = Path(args.pcap_file)
    if not pcap_path.is_file():
        print(f"[ERROR] File not found: {pcap_path}", file=sys.stderr)
        sys.exit(1)

    try:
        report = analyze_pcap(pcap_path, args.window, args.scan_threshold, args.syn_threshold)
        print_cli_summary(report)

        json_out = Path(args.json_out)
        html_out = Path(args.html_out)
        json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        save_html_report(report, html_out)
        print(f"\n[+] JSON report saved to: {json_out}")
        print(f"[+] HTML report saved to: {html_out}")
    except (OSError, Scapy_Exception) as exc:
        print(f"[ERROR] Failed to process capture: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()