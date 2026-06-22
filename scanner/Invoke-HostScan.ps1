# ==============================================================================
# HOST-SENTINEL: Invoke-HostScan.ps1
# Windows Host Security Posture Scanner
# Companion to Rubber-Ducky adversary emulation research
#
# Author  : Nishita Parija
# Version : 1.1.0
# GitHub  : github.com/nishitaparija/host-sentinel
#
# MITRE ATT&CK mapped | CVSS v3.1 scored | 15 detection modules
#
# LEGAL NOTICE: Run only on systems you own or have explicit written
# authorisation to test. For authorised security assessment and educational
# use only. Unauthorised use is illegal and unethical.
# ==============================================================================

#Requires -Version 5.1

param(
    [string]$OutputPath   = "$PSScriptRoot\..\reports",
    [switch]$SkipNetwork,
    [switch]$Verbose,
    [ValidateSet("JSON","HTML","Both")]
    [string]$ReportFormat = "Both"
)

$ErrorActionPreference = "SilentlyContinue"
$ScanTime   = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$ReportFile = Join-Path $OutputPath "scan_$ScanTime.json"
$findings   = [System.Collections.Generic.List[object]]::new()
$summary    = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }

function Write-Status  { param($m) Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Finding { param($m) Write-Host "[!] $m" -ForegroundColor Yellow }

function New-Finding {
    param(
        [string]$Title,
        [string]$Description,
        [ValidateSet("Critical","High","Medium","Low","Info")]
        [string]$Severity,
        [float] $CVSS,
        [string]$MITRE_ID,
        [string]$MITRE_Name,
        [string]$Evidence,
        [string]$Remediation
    )
    $summary[$Severity]++
    if ($Verbose) { Write-Finding "$Severity | $Title" }
    return [PSCustomObject]@{
        title        = $Title
        description  = $Description
        severity     = $Severity
        cvss_score   = $CVSS
        mitre_id     = $MITRE_ID
        mitre_name   = $MITRE_Name
        evidence     = $Evidence
        remediation  = $Remediation
        timestamp    = (Get-Date -Format "o")
    }
}

# ── MODULE 1: SYSTEM BASELINE ──────────────────────────────────────────────
Write-Status "Collecting system baseline..."

$os       = Get-CimInstance Win32_OperatingSystem
$cs       = Get-CimInstance Win32_ComputerSystem
$hostname = $env:COMPUTERNAME
$user     = $env:USERNAME
$domain   = $cs.Domain

$baseline = @{
    hostname        = $hostname
    username        = $user
    domain          = $domain
    os_name         = $os.Caption
    os_version      = $os.Version
    os_architecture = $os.OSArchitecture
    last_boot       = $os.LastBootUpTime.ToString("o")
    scan_time       = $ScanTime
    powershell_ver  = $PSVersionTable.PSVersion.ToString()
    install_date    = $os.InstallDate.ToString("o")
}

# ── MODULE 2: UAC STATUS [T1548.002] ───────────────────────────────────────
Write-Status "Checking UAC configuration..."

$uacKey   = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$uacProp  = Get-ItemProperty $uacKey
$uacEnabled = $uacProp.EnableLUA
$uacLevel   = $uacProp.ConsentPromptBehaviorAdmin

if ($uacEnabled -eq 0) {
    $findings.Add((New-Finding `
        -Title       "UAC Disabled" `
        -Description "User Account Control is completely disabled, allowing privilege escalation without any user prompt." `
        -Severity    "Critical" -CVSS 9.8 `
        -MITRE_ID    "T1548.002" -MITRE_Name "Bypass User Account Control" `
        -Evidence    "HKLM:\...\Policies\System: EnableLUA = 0" `
        -Remediation "Enable via GPO: Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options > 'Run all administrators in Admin Approval Mode' = Enabled"))
} elseif ($uacLevel -eq 0) {
    $findings.Add((New-Finding `
        -Title       "UAC Set to Never Notify" `
        -Description "UAC is enabled but at the lowest setting, providing minimal protection against privilege escalation." `
        -Severity    "High" -CVSS 7.8 `
        -MITRE_ID    "T1548.002" -MITRE_Name "Bypass User Account Control" `
        -Evidence    "ConsentPromptBehaviorAdmin = 0" `
        -Remediation "Increase UAC level to at least 'Notify me only when apps try to make changes' via Control Panel."))
}

# ── MODULE 3: AUTOSTART PERSISTENCE [T1547.001] ────────────────────────────
Write-Status "Enumerating autostart persistence locations..."

$autorunPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"
)
$suspiciousKW = @("temp","tmp","appdata","roaming","public","%","powershell","cmd","wscript","cscript","mshta","regsvr32","rundll32","certutil","bitsadmin")
$autorunEntries = @()

foreach ($path in $autorunPaths) {
    if (-not (Test-Path $path)) { continue }
    $entries = Get-ItemProperty $path
    $entries.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
        $val  = $_.Value.ToLower()
        $susp = $suspiciousKW | Where-Object { $val -match $_ }
        $autorunEntries += [PSCustomObject]@{
            key        = $path
            name       = $_.Name
            value      = $_.Value
            suspicious = ($susp.Count -gt 0)
        }
        if ($susp.Count -gt 0) {
            $findings.Add((New-Finding `
                -Title       "Suspicious Autorun Entry: $($_.Name)" `
                -Description "Registry autorun entry references a suspicious path or interpreter, consistent with malware persistence." `
                -Severity    "High" -CVSS 7.5 `
                -MITRE_ID    "T1547.001" -MITRE_Name "Boot or Logon Autostart Execution: Registry Run Keys" `
                -Evidence    "$path\$($_.Name) = $($_.Value)" `
                -Remediation "Investigate the binary. If unauthorised, remove the key and quarantine the file. Use Sysinternals Autoruns for full audit."))
        }
    }
}

# ── MODULE 4: SCHEDULED TASKS [T1053.005] ──────────────────────────────────
Write-Status "Inspecting scheduled tasks..."

$tasks          = Get-ScheduledTask | Where-Object { $_.State -ne "Disabled" }
$suspiciousTasks = @()

foreach ($task in $tasks) {
    foreach ($action in $task.Actions) {
        if (-not $action.Execute) { continue }
        $combined = "$($action.Execute) $($action.Arguments)".ToLower()
        $susp = $suspiciousKW | Where-Object { $combined -match $_ }
        if ($susp.Count -gt 0) {
            $suspiciousTasks += $task.TaskName
            $findings.Add((New-Finding `
                -Title       "Suspicious Scheduled Task: $($task.TaskName)" `
                -Description "Scheduled task executes via a suspicious interpreter or from a non-standard path." `
                -Severity    "High" -CVSS 7.5 `
                -MITRE_ID    "T1053.005" -MITRE_Name "Scheduled Task/Job: Scheduled Task" `
                -Evidence    "Task: $($task.TaskName) | Execute: $($action.Execute) | Args: $($action.Arguments)" `
                -Remediation "Review in Task Scheduler. If unauthorised, delete and investigate. Audit Event ID 4698 for task creation history."))
        }
    }
}

# ── MODULE 5: POWERSHELL EXECUTION POLICY [T1059.001] ──────────────────────
Write-Status "Checking PowerShell execution policy..."

$execPolicy  = Get-ExecutionPolicy -List
$localPolicy = ($execPolicy | Where-Object { $_.Scope -eq "LocalMachine" }).ExecutionPolicy.ToString()
$gpPolicy    = ($execPolicy | Where-Object { $_.Scope -eq "MachinePolicy" }).ExecutionPolicy.ToString()
$weakPolicies = @("Unrestricted","Bypass","Undefined")

if ($weakPolicies -contains $localPolicy) {
    $findings.Add((New-Finding `
        -Title       "Weak PowerShell Execution Policy: $localPolicy" `
        -Description "LocalMachine policy is '$localPolicy', allowing unsigned scripts without restriction — the primary vector for USB-delivered payload execution." `
        -Severity    "High" -CVSS 7.8 `
        -MITRE_ID    "T1059.001" -MITRE_Name "Command and Scripting Interpreter: PowerShell" `
        -Evidence    "LocalMachine ExecutionPolicy = $localPolicy" `
        -Remediation "Set-ExecutionPolicy RemoteSigned -Scope LocalMachine. Enforce via Group Policy and enable PowerShell ScriptBlock logging (Event ID 4104)."))
}

# ── MODULE 6: SMB CONFIGURATION [T1021.002] ────────────────────────────────
Write-Status "Checking SMB configuration..."

$smb1      = Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" 2>$null
$smbConfig = Get-SmbServerConfiguration 2>$null

if ($smb1 -and $smb1.State -eq "Enabled") {
    $findings.Add((New-Finding `
        -Title       "SMBv1 Enabled" `
        -Description "SMBv1 is enabled. This legacy protocol was exploited by EternalBlue (MS17-010) and is used in WannaCry ransomware campaigns. Microsoft deprecated SMBv1 in 2014." `
        -Severity    "Critical" -CVSS 9.8 `
        -MITRE_ID    "T1021.002" -MITRE_Name "Remote Services: SMB/Windows Admin Shares" `
        -Evidence    "SMB1Protocol feature state = Enabled" `
        -Remediation "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart"))
}

if ($smbConfig -and $smbConfig.RequireSecuritySignature -eq $false) {
    $findings.Add((New-Finding `
        -Title       "SMB Signing Not Required" `
        -Description "SMB packet signing is not enforced, exposing the host to SMB relay and NTLM relay attacks." `
        -Severity    "Medium" -CVSS 6.5 `
        -MITRE_ID    "T1557.001" -MITRE_Name "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning" `
        -Evidence    "SmbServerConfiguration.RequireSecuritySignature = False" `
        -Remediation "Set-SmbServerConfiguration -RequireSecuritySignature `$true. Enforce on clients via GPO."))
}

# ── MODULE 7: RDP EXPOSURE [T1021.001] ─────────────────────────────────────
Write-Status "Checking RDP configuration..."

$rdpKey     = "HKLM:\System\CurrentControlSet\Control\Terminal Server"
$rdpEnabled = (Get-ItemProperty $rdpKey -ErrorAction SilentlyContinue).fDenyTSConnections

if ($rdpEnabled -eq 0) {
    $findings.Add((New-Finding `
        -Title       "RDP Enabled" `
        -Description "Remote Desktop Protocol is active. Exposed without NLA or firewall restrictions, this is a significant remote attack surface." `
        -Severity    "Medium" -CVSS 6.8 `
        -MITRE_ID    "T1021.001" -MITRE_Name "Remote Services: Remote Desktop Protocol" `
        -Evidence    "fDenyTSConnections = 0" `
        -Remediation "Disable if unused. If required: enforce NLA, restrict via firewall to known IP ranges, and enable RDP logging (Event IDs 4624/4625)."))

    $nlaKey = "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    $nla    = (Get-ItemProperty $nlaKey -ErrorAction SilentlyContinue).UserAuthentication
    if ($nla -ne 1) {
        $findings.Add((New-Finding `
            -Title       "RDP Network Level Authentication (NLA) Disabled" `
            -Description "RDP is active without NLA. Unauthenticated connection attempts are possible, raising brute-force and credential exposure risk." `
            -Severity    "High" -CVSS 8.1 `
            -MITRE_ID    "T1021.001" -MITRE_Name "Remote Services: Remote Desktop Protocol" `
            -Evidence    "RDP-Tcp\UserAuthentication = $nla (expected 1)" `
            -Remediation "Set-ItemProperty 'HKLM:\...\RDP-Tcp' -Name UserAuthentication -Value 1. Enforceable via Group Policy."))
    }
}

# ── MODULE 8: UNQUOTED SERVICE PATHS [T1574.009] ───────────────────────────
Write-Status "Scanning for unquoted service paths..."

Get-CimInstance Win32_Service | Where-Object {
    $_.PathName -and
    $_.PathName -notmatch '^"' -and
    $_.PathName -match ' ' -and
    $_.PathName -notmatch '^[A-Z]:\\Windows\\'
} | ForEach-Object {
    $findings.Add((New-Finding `
        -Title       "Unquoted Service Path: $($_.Name)" `
        -Description "Service '$($_.Name)' has an unquoted executable path with spaces. An attacker with directory write access can plant a malicious binary executed with SYSTEM privileges." `
        -Severity    "Medium" -CVSS 6.7 `
        -MITRE_ID    "T1574.009" -MITRE_Name "Hijack Execution Flow: Path Interception by Unquoted Path" `
        -Evidence    "Service: $($_.Name) | StartMode: $($_.StartMode) | Path: $($_.PathName)" `
        -Remediation "Quote the path in HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\ImagePath. Verify no malicious binary exists at intermediate paths."))
}

# ── MODULE 9: CREDENTIAL EXPOSURE [T1003] ──────────────────────────────────
Write-Status "Checking credential exposure indicators..."

$wdigestKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
if (Test-Path $wdigestKey) {
    $useLogon = (Get-ItemProperty $wdigestKey -ErrorAction SilentlyContinue).UseLogonCredential
    if ($useLogon -eq 1) {
        $findings.Add((New-Finding `
            -Title       "WDigest Plaintext Credential Caching Enabled" `
            -Description "WDigest UseLogonCredential = 1 causes Windows to cache plaintext credentials in LSASS memory, directly exploitable by Mimikatz — a primary finding from the Rubber-Ducky adversary emulation research." `
            -Severity    "Critical" -CVSS 9.1 `
            -MITRE_ID    "T1003.001" -MITRE_Name "OS Credential Dumping: LSASS Memory" `
            -Evidence    "HKLM:\...\WDigest\UseLogonCredential = 1" `
            -Remediation "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -Value 0. Requires reboot. Enable Credential Guard on Windows 10/11 Enterprise."))
    }
}

$lsaKey        = "HKLM:\SYSTEM\CurrentControlSet\Control\LSA"
$lsaProtection = (Get-ItemProperty $lsaKey -ErrorAction SilentlyContinue).RunAsPPL
if ($lsaProtection -ne 1) {
    $findings.Add((New-Finding `
        -Title       "LSA Protection (PPL) Not Enabled" `
        -Description "LSASS is not running as Protected Process Light. Memory reading tools (Mimikatz, ProcDump) can access credentials without a kernel driver." `
        -Severity    "High" -CVSS 8.2 `
        -MITRE_ID    "T1003.001" -MITRE_Name "OS Credential Dumping: LSASS Memory" `
        -Evidence    "HKLM:\...\LSA\RunAsPPL = $lsaProtection (expected 1)" `
        -Remediation "Set RunAsPPL = 1 (DWORD) in HKLM:\SYSTEM\CurrentControlSet\Control\LSA. Requires Secure Boot and reboot. Test app compatibility first."))
}

# ── MODULE 10: WINDOWS DEFENDER STATUS [T1562.001] ─────────────────────────
Write-Status "Checking Windows Defender / AV status..."

$defender = Get-MpComputerStatus 2>$null
if ($defender) {
    if (-not $defender.AntivirusEnabled) {
        $findings.Add((New-Finding `
            -Title       "Windows Defender Antivirus Disabled" `
            -Description "Real-time antivirus is off, leaving the host without active malware detection." `
            -Severity    "Critical" -CVSS 9.3 `
            -MITRE_ID    "T1562.001" -MITRE_Name "Impair Defenses: Disable or Modify Tools" `
            -Evidence    "MpComputerStatus.AntivirusEnabled = False" `
            -Remediation "Re-enable: Set-MpPreference -DisableRealtimeMonitoring `$false. Investigate why it was disabled — possible tamper indicator."))
    }
    if (-not $defender.RealTimeProtectionEnabled) {
        $findings.Add((New-Finding `
            -Title       "Defender Real-Time Protection Disabled" `
            -Description "Files can be written and executed without Defender scanning them at creation time." `
            -Severity    "High" -CVSS 7.5 `
            -MITRE_ID    "T1562.001" -MITRE_Name "Impair Defenses: Disable or Modify Tools" `
            -Evidence    "MpComputerStatus.RealTimeProtectionEnabled = False" `
            -Remediation "Enable: Set-MpPreference -DisableRealtimeMonitoring `$false"))
    }
    $sigAge = (Get-Date) - $defender.AntivirusSignatureLastUpdated
    if ($sigAge.Days -gt 7) {
        $findings.Add((New-Finding `
            -Title       "Defender Signatures Outdated ($($sigAge.Days) days)" `
            -Description "AV signatures not updated in $($sigAge.Days) days, reducing detection of recent threats." `
            -Severity    "Medium" -CVSS 5.3 `
            -MITRE_ID    "T1562.001" -MITRE_Name "Impair Defenses: Disable or Modify Tools" `
            -Evidence    "Last update: $($defender.AntivirusSignatureLastUpdated)" `
            -Remediation "Force update: Update-MpSignature. Ensure Windows Update is configured to keep Defender signatures current."))
    }
    if (-not $defender.BehaviorMonitorEnabled) {
        $findings.Add((New-Finding `
            -Title       "Defender Behaviour Monitoring Disabled" `
            -Description "Behaviour-based detection is off, reducing the ability to catch fileless malware and script-based attacks." `
            -Severity    "Medium" -CVSS 5.8 `
            -MITRE_ID    "T1562.001" -MITRE_Name "Impair Defenses: Disable or Modify Tools" `
            -Evidence    "MpComputerStatus.BehaviorMonitorEnabled = False" `
            -Remediation "Enable: Set-MpPreference -DisableBehaviorMonitoring `$false"))
    }
}

# ── MODULE 11: WINDOWS FIREWALL STATUS [T1562.004] ─────────────────────────
Write-Status "Checking Windows Firewall status..."

$profiles = @("Domain","Private","Public")
foreach ($profile in $profiles) {
    $fw = Get-NetFirewallProfile -Profile $profile 2>$null
    if ($fw -and $fw.Enabled -eq $false) {
        $sev  = if ($profile -eq "Public") { "Critical" } else { "High" }
        $cvss = if ($profile -eq "Public") { 9.1 } else { 7.5 }
        $findings.Add((New-Finding `
            -Title       "Windows Firewall Disabled: $profile Profile" `
            -Description "The $profile firewall profile is disabled, removing network-layer protection for that connection type." `
            -Severity    $sev -CVSS $cvss `
            -MITRE_ID    "T1562.004" -MITRE_Name "Impair Defenses: Disable or Modify System Firewall" `
            -Evidence    "NetFirewallProfile($profile).Enabled = False" `
            -Remediation "Enable: Set-NetFirewallProfile -Profile $profile -Enabled True. All three profiles (Domain, Private, Public) should be enabled."))
    }
}

# ── MODULE 12: OPEN PORTS & LISTENING SERVICES [T1049] ─────────────────────
if (-not $SkipNetwork) {
    Write-Status "Enumerating open ports and listening services..."

    $riskyPorts = @{
        21   = @{ name="FTP";          sev="High";     cvss=7.5; mitre="T1021"     ; desc="FTP transmits credentials in plaintext. Use SFTP or FTPS." }
        23   = @{ name="Telnet";       sev="Critical"; cvss=9.8; mitre="T1021"     ; desc="Telnet is fully unencrypted. Replace immediately with SSH." }
        445  = @{ name="SMB";          sev="Medium";   cvss=6.5; mitre="T1021.002" ; desc="SMB port exposed. Ensure SMBv1 is disabled and signing enforced." }
        1433 = @{ name="MSSQL";        sev="Medium";   cvss=6.5; mitre="T1190"     ; desc="MSSQL exposed externally. Restrict via firewall." }
        3306 = @{ name="MySQL";        sev="Medium";   cvss=6.5; mitre="T1190"     ; desc="MySQL port exposed. Restrict to localhost unless required." }
        3389 = @{ name="RDP";          sev="High";     cvss=8.1; mitre="T1021.001" ; desc="RDP exposed. Restrict to VPN-only IP ranges." }
        4444 = @{ name="Metasploit";   sev="Critical"; cvss=10.0; mitre="T1059"   ; desc="Port 4444 is the default Metasploit listener — potential active compromise." }
        5985 = @{ name="WinRM HTTP";   sev="Medium";   cvss=6.3; mitre="T1021.006"; desc="WinRM over HTTP is unencrypted remote management." }
        5986 = @{ name="WinRM HTTPS";  sev="Low";      cvss=3.7; mitre="T1021.006"; desc="WinRM HTTPS — encrypted but review if remote management is required." }
        8080 = @{ name="HTTP-Alt";     sev="Low";      cvss=3.7; mitre="T1071.001"; desc="Alternate HTTP port open. Review what service is listening." }
    }

    $openPorts = @()
    $netConn   = Get-NetTCPConnection -State Listen 2>$null

    foreach ($conn in $netConn) {
        $port = $conn.LocalPort
        $openPorts += $port
        if ($riskyPorts.ContainsKey($port)) {
            $info = $riskyPorts[$port]
            $findings.Add((New-Finding `
                -Title       "Risky Port Listening: $port ($($info.name))" `
                -Description $info.desc `
                -Severity    $info.sev -CVSS $info.cvss `
                -MITRE_ID    $info.mitre -MITRE_Name "Network Service Discovery / Remote Services" `
                -Evidence    "TCP port $port in LISTEN state (local addr: $($conn.LocalAddress))" `
                -Remediation "Disable the service if not required. Restrict with Windows Firewall to trusted IPs."))
        }
    }
    $openPorts = $openPorts | Sort-Object -Unique
}

# ── MODULE 13: LOCAL ADMIN ACCOUNTS [T1078.003] ────────────────────────────
Write-Status "Enumerating local administrator accounts..."

$adminGroup   = Get-LocalGroupMember -Group "Administrators" 2>$null
$adminCount   = ($adminGroup | Measure-Object).Count
$adminNames   = ($adminGroup | Select-Object -ExpandProperty Name) -join ", "

if ($adminCount -gt 2) {
    $findings.Add((New-Finding `
        -Title       "Excessive Local Administrator Accounts ($adminCount)" `
        -Description "More than 2 accounts have local administrator privileges, expanding the blast radius for privilege escalation and lateral movement." `
        -Severity    "Medium" -CVSS 6.5 `
        -MITRE_ID    "T1078.003" -MITRE_Name "Valid Accounts: Local Accounts" `
        -Evidence    "Administrators group has $adminCount members: $adminNames" `
        -Remediation "Audit and reduce to only operationally required accounts. Apply principle of least privilege. Disable the built-in Administrator account if unused."))
}

# ── MODULE 14: USB / REMOVABLE DEVICE POLICY [T1091] ──────────────────────
Write-Status "Checking USB and removable device policy..."

$usbKey   = "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR"
$usbStart = (Get-ItemProperty $usbKey -ErrorAction SilentlyContinue).Start

if ($usbStart -ne 4) {
    $findings.Add((New-Finding `
        -Title       "USB Storage Devices Not Restricted" `
        -Description "USB mass storage is not disabled by policy. This is the primary physical attack vector for USB Rubber Ducky and BadUSB payloads — the exact attack class studied in the companion adversary emulation research." `
        -Severity    "High" -CVSS 7.6 `
        -MITRE_ID    "T1091" -MITRE_Name "Replication Through Removable Media" `
        -Evidence    "HKLM:\...\USBSTOR\Start = $usbStart (4 = disabled)" `
        -Remediation "Disable USB storage via GPO: Computer Configuration > Admin Templates > System > Removable Storage Access > All Removable Storage Classes: Deny All. Or set USBSTOR Start = 4 in registry."))
}

# ── MODULE 15: WINDOWS UPDATE / PATCH STATUS [T1190] ──────────────────────
Write-Status "Checking Windows Update / patch currency..."

$updateSession = New-Object -ComObject Microsoft.Update.Session 2>$null
$patchStatus   = "Unknown"
$daysSinceUpdate = -1

if ($updateSession) {
    $searcher    = $updateSession.CreateUpdateSearcher()
    $histCount   = $searcher.GetTotalHistoryCount()
    if ($histCount -gt 0) {
        $lastUpdate     = ($searcher.QueryHistory(0, 1))[0]
        $daysSinceUpdate = ((Get-Date) - $lastUpdate.Date).Days
        $patchStatus    = $lastUpdate.Date.ToString("yyyy-MM-dd")
    }
}

if ($daysSinceUpdate -gt 30) {
    $sev  = if ($daysSinceUpdate -gt 90) { "Critical" } else { "High" }
    $cvss = if ($daysSinceUpdate -gt 90) { 9.0 } else { 7.5 }
    $findings.Add((New-Finding `
        -Title       "Windows Updates Overdue ($daysSinceUpdate days)" `
        -Description "No Windows Update applied in $daysSinceUpdate days. Unpatched systems accumulate exploitable CVEs, including those leveraged by post-Ducky payload execution chains." `
        -Severity    $sev -CVSS $cvss `
        -MITRE_ID    "T1190" -MITRE_Name "Exploit Public-Facing Application" `
        -Evidence    "Last Windows Update installed: $patchStatus" `
        -Remediation "Run Windows Update immediately. Enable automatic updates: Settings > Windows Update > Advanced Options > Automatic Updates."))
}

# ── COMPILE & EXPORT ────────────────────────────────────────────────────────
Write-Status "Compiling results..."

$totalWeight   = [math]::Max(1, ($summary.Critical + $summary.High + $summary.Medium + $summary.Low + $summary.Info))
$weightedScore = ($summary.Critical * 10 + $summary.High * 7 + $summary.Medium * 4 + $summary.Low * 1)
$riskScore     = [math]::Round([math]::Min(10, $weightedScore / $totalWeight), 1)

$report = [ordered]@{
    meta = [ordered]@{
        tool        = "HOST-SENTINEL"
        version     = "1.1.0"
        author      = "Nishita Parija"
        github      = "github.com/nishitaparija/host-sentinel"
        scan_time   = $ScanTime
        description = "Windows host security posture scanner. Companion to Rubber-Ducky adversary emulation research. All findings mapped to MITRE ATT&CK and CVSS v3.1."
    }
    baseline         = $baseline
    summary          = $summary
    risk_score       = $riskScore
    total_findings   = $findings.Count
    findings         = $findings
    autorun_inventory = $autorunEntries
    open_ports       = if ($openPorts) { $openPorts } else { @() }
}

if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath | Out-Null }

if ($ReportFormat -in @("JSON","Both")) {
    $report | ConvertTo-Json -Depth 10 | Out-File -FilePath $ReportFile -Encoding UTF8
}

# ── CONSOLE SUMMARY ─────────────────────────────────────────────────────────
Write-Host ""
Write-Host "══════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Host "  HOST-SENTINEL v1.1.0 · SCAN COMPLETE"        -ForegroundColor Cyan
Write-Host "══════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Host "  Host     : $hostname ($($os.Caption))"        -ForegroundColor White
Write-Host "  Risk Score: $riskScore / 10"                  -ForegroundColor $(if ($riskScore -ge 8) {"Red"} elseif ($riskScore -ge 5) {"Yellow"} else {"Green"})
Write-Host "  Critical : $($summary.Critical)"              -ForegroundColor Red
Write-Host "  High     : $($summary.High)"                  -ForegroundColor DarkYellow
Write-Host "  Medium   : $($summary.Medium)"                -ForegroundColor Yellow
Write-Host "  Low      : $($summary.Low)"                   -ForegroundColor Green
Write-Host "  Total    : $($findings.Count)"                -ForegroundColor White
if ($ReportFormat -in @("JSON","Both")) {
    Write-Host "  JSON     : $ReportFile" -ForegroundColor Gray
}
Write-Host "══════════════════════════════════════════════" -ForegroundColor DarkCyan
Write-Host ""
if ($ReportFormat -in @("JSON","Both")) {
    Write-Host "Next: python dashboard\ingest.py `"$ReportFile`"" -ForegroundColor Cyan
    Write-Host "      (pushes to Grafana at http://localhost:3000)" -ForegroundColor DarkGray
}
