# HOST-SENTINEL — Beta Test Plan

**Version:** 1.1.0  
**Author:** Nishita Parija  
**Test Phase:** Beta (Multi-environment / Real Configurations)  
**Date:** 2026-02-03  
**Tester:** Nishita Parija  

---

## Objectives

Beta testing extends alpha coverage to:

1. Validate cross-version compatibility (Windows 10, 11, Server 2019, Server 2022).
2. Test real-world configurations — not deliberately misconfigured VMs.
3. Measure false-positive rate on production-like hardened systems.
4. Validate behaviour under non-admin execution (expect graceful degradation).
5. Stress-test dashboard with repeated scans across multiple hosts.
6. Validate the `-SkipNetwork` flag reduces scan time.
7. Confirm `--html-only` flag bypasses InfluxDB without error.

---

## Test Environments

| ID | OS | Type | Notes |
|----|-----|------|-------|
| ENV-1 | Windows 11 Pro 23H2 | Personal workstation | Relatively hardened; UAC on, Defender on |
| ENV-2 | Windows 10 Pro 22H2 | Corporate-image VM | Domain-joined; group policy applied |
| ENV-3 | Windows Server 2019 Standard | Bare-metal lab server | RDP enabled, remote admin required |
| ENV-4 | Windows Server 2022 Datacenter | Hyper-V guest | Fully patched, Defender AV disabled (SCCM manages AV) |
| ENV-5 | Windows 11 Home 23H2 | Consumer device | No Group Policy tools; home user config |

---

## Test Cases

### Cross-Version Compatibility

| TC | Description | All 5 Environments | Pass Criteria |
|----|-------------|-------------------|---------------|
| BTC-01 | Scanner completes without unhandled exception | Required | Exit code 0, JSON file written |
| BTC-02 | JSON schema valid on all platforms | Required | All top-level keys present |
| BTC-03 | HTML report renders on all platforms | Required | No missing sections |
| BTC-04 | `Get-CimInstance` available (replaces deprecated WMI) | Required | No fallback errors |

### Real-World Accuracy

| TC | Description | Expected |
|----|-------------|---------|
| BTC-05 | ENV-1 (hardened Win 11) — no Critical findings | Critical = 0 |
| BTC-06 | ENV-3 (Server 2019 with RDP) — RDP finding fires | RDP finding present |
| BTC-07 | ENV-4 (Defender disabled via SCCM) — Defender finding fires | Defender AV disabled finding present |
| BTC-08 | ENV-2 (domain-joined) — domain name correctly captured in baseline | baseline.domain != "WORKGROUP" |

### Non-Admin Execution

| TC | Description | Expected |
|----|-------------|---------|
| BTC-09 | Run as standard user | Modules requiring admin silently skip; tool completes; no crash |
| BTC-10 | Partial output — admin-only modules empty | JSON written; affected fields null or absent (not exception) |

### Flag Validation

| TC | Description | Expected |
|----|-------------|---------|
| BTC-11 | `-SkipNetwork` flag | Scan time < 8s; open_ports = [] |
| BTC-12 | `--html-only` in ingest.py | No InfluxDB connection attempted; HTML written |
| BTC-13 | `-ReportFormat JSON` | No HTML generated; JSON written |
| BTC-14 | `-ReportFormat HTML` | (html generated via ingest.py post-scan); no error |

### Dashboard Stress Test

| TC | Description | Expected |
|----|-------------|---------|
| BTC-15 | Push 10 scans from 3 different hosts | All hosts appear in Grafana hostname dropdown |
| BTC-16 | Time series panel shows 10 data points | No gaps; panel refreshes on 30s interval |
| BTC-17 | Finding table sortable by CVSS score | Highest CVSS at top when sorted descending |

### Edge Cases

| TC | Description | Expected |
|----|-------------|---------|
| BTC-18 | Host with 0 findings (fully hardened) | risk_score = 0.0; total_findings = 0; HTML shows "No findings." |
| BTC-19 | OutputPath directory doesn't exist | Directory auto-created; scan proceeds |
| BTC-20 | Very long service path (>260 chars) | No truncation error; evidence field captures full path |
| BTC-21 | WDigest key absent entirely (Windows 11 default) | No false positive; module skips gracefully |
| BTC-22 | InfluxDB unreachable | Error message printed; HTML report still generated |

---

## Pass/Fail Criteria

| Threshold | Requirement |
|-----------|-------------|
| Cross-version compatibility | 100% — all 5 environments complete without crash |
| True-positive rate (real-world) | ≥ 90% confirmed findings match manual inspection |
| False-positive rate | ≤ 5% (≤ 1 false positive per scan on hardened configs) |
| Non-admin graceful degradation | 100% — no unhandled exceptions |
| Flag correctness | 100% |
| Dashboard multi-host | All hosts appear and data is correct |
