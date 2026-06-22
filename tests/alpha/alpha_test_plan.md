# HOST-SENTINEL — Alpha Test Plan

**Version:** 1.1.0  
**Author:** Nishita Parija  
**Test Phase:** Alpha (Internal / Controlled Lab)  
**Environment:** Deliberately misconfigured Windows 10 21H2 VM (VirtualBox, isolated network)  
**Date:** 2026-01-15  
**Tester:** Nishita Parija  

---

## Objectives

1. Verify all 15 scanner modules execute without unhandled errors.
2. Confirm each module fires the correct finding when the vulnerability is present.
3. Confirm no false-positive is generated when the control is correctly configured.
4. Validate JSON output schema matches the ingest.py contract.
5. Validate HTML report renders correctly in Chrome/Edge.
6. Validate InfluxDB push succeeds and panels populate in Grafana.

---

## Test Environment Setup

| Setting | Value |
|---------|-------|
| OS | Windows 10 Pro 21H2 (19044.1766) |
| RAM | 4 GB |
| Hypervisor | VirtualBox 7.0 |
| Network | Host-only adapter (isolated) |
| PowerShell | 5.1.19041.1682 |
| Python | 3.11.4 |
| Docker | 24.0.5 (on host, mapped into VM via shared folder) |

### Deliberate Misconfigurations Applied

| # | Misconfiguration | Purpose |
|---|-----------------|---------|
| 1 | `EnableLUA = 0` | Trigger UAC Disabled finding |
| 2 | `USBSTOR Start = 3` | Trigger USB Not Restricted |
| 3 | `WDigest UseLogonCredential = 1` | Trigger WDigest finding |
| 4 | `LSA RunAsPPL` key absent | Trigger LSA Protection finding |
| 5 | Execution Policy = Unrestricted | Trigger PS policy finding |
| 6 | SMBv1 enabled via Windows Features | Trigger SMBv1 finding |
| 7 | RDP enabled, NLA disabled | Trigger RDP + NLA findings |
| 8 | Defender real-time disabled | Trigger Defender finding |
| 9 | Autorun key with `%TEMP%\payload.ps1` | Trigger Autorun finding |
| 10 | Unquoted service path created | Trigger unquoted path finding |
| 11 | Public firewall profile disabled | Trigger Firewall finding |
| 12 | Windows Update not run for 60 days (time-shifted) | Trigger patch finding |

---

## Test Cases

### TC-01: UAC Disabled
- **Steps:** Set `HKLM:\...\Policies\System\EnableLUA = 0`. Run scanner.
- **Expected:** Finding "UAC Disabled", Severity=Critical, CVSS=9.8, MITRE=T1548.002
- **Pass Criteria:** Finding present in JSON output with correct fields.

### TC-02: Autostart Persistence
- **Steps:** Add `%TEMP%\evil.ps1` to `HKLM:\...\Run`. Run scanner.
- **Expected:** Finding "Suspicious Autorun Entry", Severity=High, MITRE=T1547.001
- **Pass Criteria:** Finding present; autorun_inventory contains the entry with `suspicious=true`.

### TC-03: Scheduled Tasks
- **Steps:** Create task executing `%TEMP%\run.ps1` via PowerShell.exe.
- **Expected:** Finding "Suspicious Scheduled Task", Severity=High, MITRE=T1053.005
- **Pass Criteria:** Task name appears in finding title.

### TC-04: PowerShell Execution Policy
- **Steps:** Set execution policy to Unrestricted at LocalMachine scope.
- **Expected:** Finding with policy name in title, Severity=High, MITRE=T1059.001
- **Pass Criteria:** Policy value "Unrestricted" in Evidence field.

### TC-05: SMBv1
- **Steps:** Enable SMB1Protocol Windows feature.
- **Expected:** "SMBv1 Enabled", Severity=Critical, CVSS=9.8, MITRE=T1021.002
- **Pass Criteria:** Finding present.

### TC-06: SMB Signing
- **Steps:** Set-SmbServerConfiguration -RequireSecuritySignature $false
- **Expected:** "SMB Signing Not Required", Severity=Medium, MITRE=T1557.001
- **Pass Criteria:** Finding present.

### TC-07: RDP + NLA
- **Steps:** Enable RDP; set UserAuthentication=0.
- **Expected:** Two findings — "RDP Enabled" (Medium) and "RDP NLA Disabled" (High)
- **Pass Criteria:** Both findings in JSON.

### TC-08: Unquoted Service Path
- **Steps:** Create service `sc create TestSvc binPath= "C:\Program Files\Test App\svc.exe"` (unquoted).
- **Expected:** Finding "Unquoted Service Path: TestSvc", Severity=Medium, MITRE=T1574.009
- **Pass Criteria:** Service name in title and path in evidence.

### TC-09: WDigest Credential Caching
- **Steps:** Set `HKLM:\...\WDigest\UseLogonCredential = 1`.
- **Expected:** "WDigest Plaintext Credential Caching Enabled", Severity=Critical, CVSS=9.1
- **Pass Criteria:** Finding present.

### TC-10: LSA Protection
- **Steps:** Delete `RunAsPPL` value from `HKLM:\...\LSA`.
- **Expected:** "LSA Protection (PPL) Not Enabled", Severity=High, CVSS=8.2
- **Pass Criteria:** Finding present with correct registry path in evidence.

### TC-11: Defender Disabled
- **Steps:** Disable Defender real-time via GPO.
- **Expected:** "Defender Real-Time Protection Disabled", Severity=High
- **Pass Criteria:** Finding present.

### TC-12: Firewall Disabled
- **Steps:** `Set-NetFirewallProfile -Profile Public -Enabled False`
- **Expected:** "Windows Firewall Disabled: Public Profile", Severity=Critical, CVSS=9.1
- **Pass Criteria:** Profile name in title.

### TC-13: Open Risky Ports
- **Steps:** Start Telnet service (port 23).
- **Expected:** "Risky Port Listening: 23 (Telnet)", Severity=Critical, CVSS=9.8
- **Pass Criteria:** Port and service name in title.

### TC-14: Local Admin Count
- **Steps:** Add 3 test accounts to local Administrators group.
- **Expected:** "Excessive Local Administrator Accounts (4)", Severity=Medium
- **Pass Criteria:** Count in title matches actual membership.

### TC-15: USB Policy
- **Steps:** Ensure `USBSTOR Start = 3`.
- **Expected:** "USB Storage Devices Not Restricted", Severity=High, CVSS=7.6, MITRE=T1091
- **Pass Criteria:** Finding present with registry value in evidence.

### TC-16: Windows Update
- **Steps:** Shift system clock forward 65 days after last update.
- **Expected:** "Windows Updates Overdue (65 days)", Severity=High
- **Pass Criteria:** Day count ≥ 30 in title.

### TC-17: JSON Schema Validation
- **Steps:** Run scanner; parse output with Python.
- **Expected:** All required fields present: `meta`, `baseline`, `summary`, `risk_score`, `total_findings`, `findings`, `autorun_inventory`, `open_ports`
- **Pass Criteria:** `json.load()` succeeds and all top-level keys present.

### TC-18: HTML Report
- **Steps:** Run `python ingest.py scan_xxx.json`; open HTML in Chrome.
- **Expected:** Report renders — risk score card, severity cards, findings table, MITRE bars visible.
- **Pass Criteria:** No JS errors; all sections populated.

### TC-19: InfluxDB Push
- **Steps:** Start Docker stack; run ingest.py.
- **Expected:** `[+] Pushed N points to InfluxDB` message.
- **Pass Criteria:** Grafana panels show data within 60 seconds.

### TC-20: No-Vulnerability Baseline
- **Steps:** Apply all recommended remediations; re-run scanner.
- **Expected:** Zero Critical and High findings; risk score < 3.
- **Pass Criteria:** summary.Critical = 0, summary.High = 0.

---

## Pass/Fail Criteria

| Threshold | Requirement |
|-----------|-------------|
| Module coverage | All 15 modules execute without unhandled exception |
| True-positive rate | ≥ 95% (≥ 19/20 test cases pass) |
| False-positive rate | 0 false positives on clean baseline (TC-20) |
| JSON schema | 100% valid |
| Dashboard | All panels populated |
