# HOST-SENTINEL

**Windows Host Security Posture Scanner**  
MITRE ATT&CK Mapped · CVSS v3.1 Scored · Grafana Dashboard · HTML Report

**Author:** Nishita Parija  
**Version:** 1.1.0

---

## What This Is

HOST-SENTINEL is a host-based security assessment tool that inspects a Windows system for misconfigurations, persistence mechanisms, and exposure indicators — then maps every finding to a MITRE ATT&CK technique and assigns a CVSS v3.1 score.

It was built as the **defensive counterpart** to USB Rubber-Ducky adversary emulation research: that research identifies *which* weaknesses USB-delivered payloads exploit. HOST-SENTINEL detects *whether those same weaknesses exist* on any given host.

> **Red meets blue.** The attack surface USB Rubber-Ducky maps offensively — PowerShell execution policy, WDigest credential caching, USB device policy, Defender blind spots — HOST-SENTINEL audits defensively.

---

## Architecture

```
┌─────────────────────────────────┐
│  Invoke-HostScan.ps1            │  PowerShell — runs on target Windows host
│  (15 detection modules)         │  → outputs structured JSON report
└────────────┬────────────────────┘
             │  scan_YYYY-MM-DD_HH-MM-SS.json
             ▼
┌─────────────────────────────────┐
│  dashboard/ingest.py            │  Python — reads JSON
│                                 │  → pushes metrics to InfluxDB
│                                 │  → generates standalone HTML report
└────────────┬────────────────────┘
             │
     ┌───────┴────────┐
     ▼                ▼
┌──────────┐   ┌──────────────────┐
│  Grafana │   │  HTML Report     │
│  :3000   │   │  (standalone,    │
│  (Docker)│   │   offline-ready) │
└──────────┘   └──────────────────┘
```

---

## Detection Modules

| # | Module | What It Checks | MITRE ATT&CK |
|---|--------|---------------|--------------|
| 1 | System Baseline | OS, hostname, user, boot time | — |
| 2 | UAC Status | UAC disabled or set to Never Notify | T1548.002 |
| 3 | Autostart Persistence | Registry Run keys with suspicious paths/interpreters | T1547.001 |
| 4 | Scheduled Tasks | Tasks executing via suspicious interpreters or paths | T1053.005 |
| 5 | PowerShell Execution Policy | Unrestricted / Bypass / Undefined policy | T1059.001 |
| 6 | SMB Configuration | SMBv1 enabled; SMB signing not enforced | T1021.002 |
| 7 | RDP Exposure | RDP enabled; NLA disabled | T1021.001 |
| 8 | Unquoted Service Paths | Services with unquoted paths containing spaces | T1574.009 |
| 9 | WDigest Credential Caching | Plaintext credentials cached in LSASS | T1003.001 |
| 10 | LSA Protection | LSASS not running as Protected Process Light | T1003.001 |
| 11 | Windows Defender Status | AV disabled, real-time off, signatures stale, behaviour monitoring off | T1562.001 |
| 12 | Windows Firewall | Any profile (Domain/Private/Public) disabled | T1562.004 |
| 13 | Open Risky Ports | FTP, Telnet, RDP, MSSQL, MySQL, WinRM, port 4444 | T1049 |
| 14 | Local Admin Accounts | Excessive local administrator count | T1078.003 |
| 15 | USB Device Policy | USB mass storage not restricted by policy | T1091 |
|   | *(Bonus)* Windows Update | No patch applied in >30 days | T1190 |

---

## Quick Start

### Step 1 — Run the Scanner (Windows, requires PowerShell 5.1+)

```powershell
# Standard scan (requires Administrator)
powershell -ExecutionPolicy Bypass -File scanner\Invoke-HostScan.ps1

# Skip network port enumeration (faster)
powershell -ExecutionPolicy Bypass -File scanner\Invoke-HostScan.ps1 -SkipNetwork

# JSON only (skip HTML generation step)
powershell -ExecutionPolicy Bypass -File scanner\Invoke-HostScan.ps1 -ReportFormat JSON

# Custom output directory
powershell -ExecutionPolicy Bypass -File scanner\Invoke-HostScan.ps1 -OutputPath "C:\Scans"
```

Outputs: `reports\scan_YYYY-MM-DD_HH-MM-SS.json`

### Step 2 — Start the Dashboard (Docker required)

```bash
cd dashboard
docker-compose up -d
```

- Grafana: http://localhost:3000 (admin / sentinel)
- InfluxDB: http://localhost:8086 (admin / sentinel123)

### Step 3 — Ingest Results

```bash
# Install Python dependencies
pip install -r dashboard/requirements.txt

# Push to InfluxDB + generate HTML report
python dashboard/ingest.py reports\scan_YYYY-MM-DD_HH-MM-SS.json

# HTML report only (no Docker required)
python dashboard/ingest.py reports\scan_YYYY-MM-DD_HH-MM-SS.json --html-only
```

---

## Output Fields (JSON)

```json
{
  "meta":             { "tool", "version", "author", "scan_time" },
  "baseline":         { "hostname", "username", "os_name", "os_version", "domain", ... },
  "summary":          { "Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0 },
  "risk_score":       7.5,
  "total_findings":   12,
  "findings": [
    {
      "title":       "WDigest Plaintext Credential Caching Enabled",
      "description": "...",
      "severity":    "Critical",
      "cvss_score":  9.1,
      "mitre_id":    "T1003.001",
      "mitre_name":  "OS Credential Dumping: LSASS Memory",
      "evidence":    "HKLM:\\...\\WDigest\\UseLogonCredential = 1",
      "remediation": "...",
      "timestamp":   "2026-01-15T10:23:44.000Z"
    }
  ],
  "autorun_inventory": [ { "key", "name", "value", "suspicious" } ],
  "open_ports":        [80, 443, 3389]
}
```

---

## Risk Score

The risk score (0–10) is a weighted aggregate:

```
risk_score = min(10, (Critical×10 + High×7 + Medium×4 + Low×1) / total_findings)
```

| Score | Interpretation |
|-------|---------------|
| 0–2 | Low risk — well-configured host |
| 3–4 | Moderate risk — address Medium findings |
| 5–7 | High risk — High-severity findings present |
| 8–10 | Critical risk — immediate remediation required |

---

## Legal Notice

Run only on systems you own or have explicit written authorisation to test.  
For authorised security assessment and educational use only.  
Unauthorised use is illegal and unethical.

---

## Testing

| Phase | Cases | Pass Rate | Date |
|-------|-------|-----------|------|
| Alpha (controlled lab, Win 10 21H2) | 20 | 100% | 2026-01-15 |
| Beta (5 environments, Win 10/11/Server) | 22 | 95.5% | 2026-02-10 |

See `tests/alpha/` and `tests/beta/` for full test plans and results.

---

*HOST-SENTINEL v1.1.0 · Nishita Parija · For authorised security assessment use only*
