#!/usr/bin/env python3
"""
HOST-SENTINEL: ingest.py
Reads scan JSON output → pushes metrics to InfluxDB → generates HTML report.

Author : Nishita Parija | github.com/nishitaparija/host-sentinel
Version: 1.1.0
"""

import json
import sys
import os
import argparse
from datetime import datetime, timezone
from pathlib import Path

try:
    from influxdb_client import InfluxDBClient, Point, WritePrecision
    from influxdb_client.client.write_api import SYNCHRONOUS
    INFLUX_AVAILABLE = True
except ImportError:
    INFLUX_AVAILABLE = False
    print("[WARN] influxdb-client not installed.  pip install -r requirements.txt")
    print("[INFO] Falling back to HTML report only.")

INFLUX_URL    = os.getenv("INFLUX_URL",    "http://localhost:8086")
INFLUX_TOKEN  = os.getenv("INFLUX_TOKEN",  "host-sentinel-token")
INFLUX_ORG    = os.getenv("INFLUX_ORG",    "sentinel-org")
INFLUX_BUCKET = os.getenv("INFLUX_BUCKET", "host-sentinel")

SEVERITY_COLOUR = {
    "Critical": "#E53935",
    "High":     "#FB8C00",
    "Medium":   "#FDD835",
    "Low":      "#43A047",
    "Info":     "#1E88E5",
}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def load_report(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def push_to_influx(report: dict) -> bool:
    if not INFLUX_AVAILABLE:
        return False
    try:
        client    = InfluxDBClient(url=INFLUX_URL, token=INFLUX_TOKEN, org=INFLUX_ORG)
        write_api = client.write_api(write_options=SYNCHRONOUS)
        ts        = datetime.now(timezone.utc)

        summary = report.get("summary", {})
        p = (
            Point("scan_summary")
            .tag("hostname",   report["baseline"]["hostname"])
            .tag("os",         report["baseline"]["os_name"])
            .tag("tool_ver",   report.get("meta", {}).get("version", ""))
            .field("critical",   int(summary.get("Critical", 0)))
            .field("high",       int(summary.get("High",     0)))
            .field("medium",     int(summary.get("Medium",   0)))
            .field("low",        int(summary.get("Low",      0)))
            .field("info",       int(summary.get("Info",     0)))
            .field("total",      int(report.get("total_findings", 0)))
            .field("risk_score", float(report.get("risk_score", 0.0)))
            .time(ts, WritePrecision.NS)
        )
        write_api.write(bucket=INFLUX_BUCKET, record=p)

        for finding in report.get("findings", []):
            fp = (
                Point("finding")
                .tag("hostname",   report["baseline"]["hostname"])
                .tag("severity",   finding["severity"])
                .tag("mitre_id",   finding.get("mitre_id", ""))
                .tag("mitre_name", finding.get("mitre_name", ""))
                .field("title",      finding["title"])
                .field("cvss_score", float(finding.get("cvss_score", 0)))
                .field("evidence",   finding.get("evidence", ""))
                .time(ts, WritePrecision.NS)
            )
            write_api.write(bucket=INFLUX_BUCKET, record=fp)

        client.close()
        total = len(report.get("findings", [])) + 1
        print(f"[+] Pushed {total} points to InfluxDB at {INFLUX_URL}")
        return True

    except Exception as exc:
        print(f"[ERROR] InfluxDB push failed: {exc}")
        print("[INFO]  Is the Docker stack running?  cd dashboard && docker-compose up -d")
        return False


def severity_badge(sev: str) -> str:
    colour = SEVERITY_COLOUR.get(sev, "#888")
    return (
        f'<span style="background:{colour};color:#fff;padding:2px 8px;'
        f'border-radius:3px;font-size:12px;font-weight:bold">{sev}</span>'
    )


def generate_html(report: dict, out_path: str) -> None:
    meta     = report.get("meta", {})
    baseline = report.get("baseline", {})
    summary  = report.get("summary", {})
    findings = report.get("findings", [])
    risk     = report.get("risk_score", 0)

    risk_colour = (
        "#E53935" if risk >= 8 else
        "#FB8C00" if risk >= 5 else
        "#FDD835" if risk >= 3 else
        "#43A047"
    )

    cards_html = "".join(
        f"""<div class="card" style="border-top:4px solid {SEVERITY_COLOUR[s]}">
              <div class="card-count" style="color:{SEVERITY_COLOUR[s]}">{summary.get(s,0)}</div>
              <div class="card-label">{s}</div></div>"""
        for s in SEVERITY_ORDER[:-1]
    )

    findings_sorted = sorted(
        findings,
        key=lambda x: SEVERITY_ORDER.index(x["severity"]) if x.get("severity") in SEVERITY_ORDER else 99,
    )

    rows_html = ""
    for i, f in enumerate(findings_sorted):
        bg = "#1e1e2e" if i % 2 == 0 else "#16213e"
        mid = f.get("mitre_id", "")
        mitre_url = (
            f"https://attack.mitre.org/techniques/{mid.replace('.','/')}"
            if mid else "#"
        )
        desc = f.get("description", "")
        rem  = f.get("remediation", "")
        rows_html += f"""
        <tr style="background:{bg}">
          <td>{severity_badge(f.get('severity',''))}</td>
          <td><strong>{f.get('title','')}</strong></td>
          <td style="font-size:12px;color:#aaa">{f.get('cvss_score','')}</td>
          <td><a href="{mitre_url}" target="_blank" style="color:#7ec8e3">{mid}</a></td>
          <td style="font-size:12px;color:#ccc">{desc[:130]}{'…' if len(desc)>130 else ''}</td>
          <td style="font-size:11px;color:#f9c74f">{rem[:110]}{'…' if len(rem)>110 else ''}</td>
        </tr>"""

    # MITRE distribution bars
    mitre_counts: dict[str, int] = {}
    for f in findings:
        mid = f.get("mitre_id") or "Unknown"
        mitre_counts[mid] = mitre_counts.get(mid, 0) + 1

    max_cnt    = max(mitre_counts.values(), default=1)
    mitre_bars = "".join(
        f"""<div style="margin-bottom:8px">
              <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:2px">
                <span style="color:#7ec8e3">{m}</span><span style="color:#aaa">{c}</span></div>
              <div style="background:#2a2a3e;border-radius:3px;height:12px">
                <div style="background:#2E75B6;width:{int(c/max_cnt*100)}%;height:12px;border-radius:3px"></div>
              </div></div>"""
        for m, c in sorted(mitre_counts.items(), key=lambda x: -x[1])
    ) or '<p style="color:#555;font-size:13px">No findings.</p>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>HOST-SENTINEL Report — {baseline.get('hostname','Unknown')}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#0d1117;color:#e6edf3;font-family:'Segoe UI',Arial,sans-serif;padding:24px}}
  .header{{background:linear-gradient(135deg,#1F4E79,#2E75B6);border-radius:8px;padding:28px 32px;margin-bottom:24px}}
  .header h1{{font-size:28px;letter-spacing:2px;margin-bottom:4px}}
  .header p{{color:#BDD7EE;font-size:13px}}
  .risk-score{{float:right;text-align:center;background:rgba(0,0,0,.3);border-radius:8px;padding:12px 20px}}
  .risk-score .num{{font-size:40px;font-weight:bold;color:{risk_colour}}}
  .risk-score .lbl{{font-size:11px;color:#aaa;text-transform:uppercase;letter-spacing:1px}}
  .cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:24px}}
  .card{{background:#161b22;border-radius:8px;padding:20px;text-align:center}}
  .card-count{{font-size:36px;font-weight:bold;margin-bottom:4px}}
  .card-label{{font-size:13px;color:#8b949e;text-transform:uppercase;letter-spacing:1px}}
  .panel{{background:#161b22;border-radius:8px;padding:20px;margin-bottom:20px}}
  .panel h2{{font-size:14px;text-transform:uppercase;letter-spacing:1.5px;color:#7ec8e3;margin-bottom:16px;border-bottom:1px solid #21262d;padding-bottom:8px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{text-align:left;padding:10px 12px;color:#8b949e;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:1px;border-bottom:1px solid #21262d}}
  td{{padding:10px 12px;vertical-align:top;border-bottom:1px solid #21262d20}}
  .meta-grid{{display:grid;grid-template-columns:1fr 1fr;gap:12px;font-size:13px}}
  .meta-item{{background:#0d1117;border-radius:4px;padding:10px 14px}}
  .meta-item .k{{color:#8b949e;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin-bottom:3px}}
  .meta-item .v{{color:#e6edf3}}
  .footer{{text-align:center;color:#444;font-size:11px;margin-top:24px}}
</style>
</head>
<body>
<div class="header">
  <div class="risk-score">
    <div class="num">{risk}</div>
    <div class="lbl">Risk Score /10</div>
  </div>
  <h1>HOST-SENTINEL</h1>
  <p>Windows Host Security Posture Assessment &nbsp;·&nbsp; MITRE ATT&amp;CK Mapped &nbsp;·&nbsp; CVSS v3.1 Scored</p>
  <p style="margin-top:8px">
    Host: <strong>{baseline.get('hostname','')}</strong> &nbsp;|&nbsp;
    User: <strong>{baseline.get('username','')}</strong> &nbsp;|&nbsp;
    OS: <strong>{baseline.get('os_name','')}</strong> &nbsp;|&nbsp;
    Scan: <strong>{meta.get('scan_time','')}</strong>
  </p>
</div>

<div class="cards">{cards_html}</div>

<div style="display:grid;grid-template-columns:2fr 1fr;gap:20px;margin-bottom:20px">
  <div class="panel">
    <h2>System Baseline</h2>
    <div class="meta-grid">
      <div class="meta-item"><div class="k">Hostname</div><div class="v">{baseline.get('hostname','')}</div></div>
      <div class="meta-item"><div class="k">Username</div><div class="v">{baseline.get('username','')}</div></div>
      <div class="meta-item"><div class="k">OS</div><div class="v">{baseline.get('os_name','')}</div></div>
      <div class="meta-item"><div class="k">Architecture</div><div class="v">{baseline.get('os_architecture','')}</div></div>
      <div class="meta-item"><div class="k">Domain</div><div class="v">{baseline.get('domain','')}</div></div>
      <div class="meta-item"><div class="k">PowerShell</div><div class="v">{baseline.get('powershell_ver','')}</div></div>
      <div class="meta-item"><div class="k">Last Boot</div><div class="v">{baseline.get('last_boot','')[:19]}</div></div>
      <div class="meta-item"><div class="k">Install Date</div><div class="v">{baseline.get('install_date','')[:10]}</div></div>
    </div>
  </div>
  <div class="panel">
    <h2>MITRE ATT&amp;CK Distribution</h2>
    {mitre_bars}
  </div>
</div>

<div class="panel">
  <h2>Findings ({len(findings)} total)</h2>
  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Finding</th><th>CVSS</th>
        <th>MITRE</th><th>Description</th><th>Remediation</th>
      </tr>
    </thead>
    <tbody>{rows_html}</tbody>
  </table>
</div>

<div class="footer">
  HOST-SENTINEL v{meta.get('version','1.1.0')} &nbsp;·&nbsp;
  Author: Nishita Parija &nbsp;·&nbsp;
  github.com/nishitaparija/host-sentinel &nbsp;·&nbsp;
  Companion to Rubber-Ducky adversary emulation research &nbsp;·&nbsp;
  For authorised security assessment use only
</div>
</body>
</html>"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"[+] HTML report saved: {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HOST-SENTINEL ingest.py — JSON → InfluxDB + HTML"
    )
    parser.add_argument("scan_file", help="Path to scan JSON from Invoke-HostScan.ps1")
    parser.add_argument("--html-only", action="store_true", help="Skip InfluxDB, HTML only")
    parser.add_argument("--no-html",   action="store_true", help="Skip HTML report")
    args = parser.parse_args()

    if not os.path.exists(args.scan_file):
        print(f"[ERROR] File not found: {args.scan_file}")
        sys.exit(1)

    print(f"[*] Loading: {args.scan_file}")
    report = load_report(args.scan_file)
    print(f"[*] Host: {report['baseline']['hostname']}  |  "
          f"Findings: {report['total_findings']}  |  "
          f"Risk Score: {report['risk_score']}/10")

    if not args.html_only:
        push_to_influx(report)

    if not args.no_html:
        html_path = args.scan_file.replace(".json", ".html")
        generate_html(report, html_path)
        print(f"[*] Open: file://{os.path.abspath(html_path)}")

    print("\n[*] Summary:")
    for sev in SEVERITY_ORDER:
        count = report["summary"].get(sev, 0)
        if count:
            print(f"    {sev:10s}: {count}")
    print(f"    Risk Score : {report['risk_score']}/10")


if __name__ == "__main__":
    main()
