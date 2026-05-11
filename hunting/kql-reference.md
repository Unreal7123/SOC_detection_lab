# KQL Quick-Hunt Reference
# Paste directly into OpenSearch Dashboards search bar
# Set time range before running (top-right clock icon)

---

## EXECUTION — T1059 Family

```kql
# All PowerShell execution variants
rule.groups: "sysmon_event1" AND data.win.eventdata.image: *powershell*

# Encoded commands (all flag variants)
data.win.eventdata.commandLine: (*-enc* OR *-encodedcommand* OR *EncodedCommand*)

# PowerShell with download indicators
data.win.eventdata.commandLine: (*DownloadString* OR *DownloadFile* OR *WebClient* OR *IEX* OR *Invoke-Expression*)

# WMI execution (T1047)
data.win.eventdata.image: *wmic* AND data.win.eventdata.commandLine: (*process* OR *call* OR *create*)

# MSHTA remote execution (T1218.005)
data.win.eventdata.image: *mshta* AND data.win.eventdata.commandLine: *http*

# Regsvr32 squiblydoo (T1218.010)
data.win.eventdata.image: *regsvr32* AND data.win.eventdata.commandLine: (*scrobj* OR */s* OR */u* OR *http*)
```

---

## CREDENTIAL ACCESS — T1003 Family

```kql
# Any LSASS memory access
rule.groups: "sysmon_event10" AND data.win.eventdata.targetImage: *lsass*

# LSASS dump via comsvcs.dll (T1003.001)
data.win.eventdata.commandLine: (*comsvcs* AND *MiniDump*)

# SAM database access (T1003.002)
rule.groups: "sysmon_event10" AND data.win.eventdata.targetImage: (*sam* OR *ntds*)

# Linux shadow access (T1003.008)
rule.id: "100006"

# Credential files access on Linux
data.audit.key: "identity_files"

# Kerberoasting indicator (RC4 ticket request)
data.win.system.eventID: "4769" AND data.win.eventdata.ticketEncryptionType: "0x17"

# Pass-the-Hash (explicit credential use, T1550.002)
data.win.system.eventID: "4648" AND NOT data.win.eventdata.targetServerName: "localhost"
```

---

## PERSISTENCE — T1547, T1053, T1543

```kql
# All persistence tactic detections (last 7 days)
rule.mitre.tactic: "persistence"

# Registry Run key modifications (T1547.001)
rule.groups: "sysmon_event13" AND data.win.eventdata.targetObject: (*CurrentVersion\\Run*)

# Scheduled task creation (T1053.005)
data.win.system.eventID: "4698"

# Scheduled task via schtasks.exe command line
data.win.eventdata.image: *schtasks* AND data.win.eventdata.commandLine: (*create* OR */create*)

# Startup folder drops (T1547.001)
rule.groups: "sysmon_event11" AND data.win.eventdata.targetFilename: (*Startup*)

# Linux systemd persistence
data.audit.key: "systemd_persistence"

# SSH key injection (T1098.004)
syscheck.path: *.ssh* AND syscheck.event: "modified"

# Kernel module load (T1547.006)
data.audit.key: "kernel_module_load"
```

---

## DEFENSE EVASION — T1027, T1070, T1562

```kql
# Event log clearing (T1070.001)
data.win.system.eventID: "1102"

# Sysmon file delete events — attacker cleanup
rule.groups: "sysmon_event23" AND data.win.eventdata.targetFilename: (*winevt* OR *audit* OR *ossec*)

# Agent went silent — possible tamper (T1562.001)
rule.id: "100009"

# Wazuh agent tampering
data.audit.key: "wazuh_log_tampering"

# Log tampering on Linux
data.audit.key: "log_tampering"

# Auditd control executed — rule modification attempt
data.audit.key: "tamper_audit"

# Windows Defender disabled (T1562.001)
data.win.system.eventID: "5001"

# Binary masquerading — process in user-writable path
rule.groups: "sysmon_event1" AND data.win.eventdata.image: (*Users* OR *Temp* OR *AppData* OR *ProgramData*)

# Timestomping (T1070.006) — file creation time manipulation
rule.groups: "sysmon_event2"
```

---

## LATERAL MOVEMENT — T1021, T1550

```kql
# All lateral movement detections
rule.mitre.tactic: "lateral-movement"

# Successful remote logon (T1021)
data.win.system.eventID: "4624" AND data.win.eventdata.logonType: "3" AND NOT data.win.eventdata.subjectUserSid: "S-1-5-18"

# Remote PowerShell / WinRM (T1021.006)
data.win.system.eventID: "4624" AND data.win.eventdata.logonType: "3" AND data.win.eventdata.authenticationPackageName: "Kerberos"

# PsExec indicators (T1021.002)
rule.groups: "sysmon_event13" AND data.win.eventdata.targetObject: (*PSEXESVC*)

# SMB named pipe — lateral movement staging
rule.groups: "sysmon_event17" AND data.win.eventdata.pipeName: (*PSEXESVC* OR *paexec* OR *remcom*)

# SSH brute force result
rule.id: "100008"
```

---

## COMMAND AND CONTROL — T1071, T1105

```kql
# LOLBINs making network connections
rule.groups: "sysmon_event3" AND data.win.eventdata.image: (*certutil* OR *bitsadmin* OR *mshta* OR *wscript* OR *cscript* OR *regsvr32*)

# Connections to non-standard ports
rule.groups: "sysmon_event3" AND NOT data.win.eventdata.destinationPort: (80 OR 443 OR 53 OR 8080)

# Default C2 framework ports
rule.groups: "sysmon_event3" AND data.win.eventdata.destinationPort: (4444 OR 4445 OR 1337 OR 8443 OR 50050 OR 31337)

# Certutil download (T1105)
rule.id: "100004"

# Long DNS queries — possible DGA or DNS tunnel
rule.groups: "sysmon_event22" AND NOT data.win.eventdata.queryName: (*.microsoft.com OR *.windows.com OR *.amazon.com)

# netcat / reverse shell indicators (Linux)
data.audit.command: (*nc* OR *ncat* OR *netcat* OR *socat*) AND data.audit.key: "exec_commands"
```

---

## INITIAL ACCESS — T1566

```kql
# Office spawning scripting engines (T1566.001)
rule.id: "100005"

# Macro-enabled files created in temp (dropped by browser/email)
rule.groups: "sysmon_event11" AND data.win.eventdata.targetFilename: (*Temp* OR *Downloads*) AND data.win.eventdata.targetFilename: (*.doc OR *.xls OR *.ppt OR *.xlsm OR *.docm)

# Script files dropped from browser/email
rule.groups: "sysmon_event11" AND data.win.eventdata.targetFilename: (*Downloads* OR *Temp*) AND data.win.eventdata.targetFilename: (*.ps1 OR *.vbs OR *.js OR *.hta OR *.wsf)

# HTML smuggling — JS file executed from browser cache
data.win.eventdata.parentImage: (*chrome* OR *firefox* OR *msedge*) AND data.win.eventdata.image: (*wscript* OR *mshta* OR *powershell*)
```

---

## IMPACT — T1486, T1489, T1490

```kql
# Ransomware extension creation (T1486)
rule.groups: "sysmon_event11" AND data.win.eventdata.targetFilename: (*.locked OR *.encrypted OR *.enc OR *.crypted OR *.crypt OR *.ryuk OR *.wannacry)

# Shadow copy deletion — ransomware pre-encryption (T1490)
data.win.eventdata.commandLine: (*vssadmin* AND (*delete* OR *shadows*))
data.win.eventdata.commandLine: (*wmic* AND *shadowcopy* AND *delete*)
data.win.eventdata.commandLine: (*bcdedit* AND (*recoveryenabled* OR *bootstatuspolicy*))

# Service stopping — ransomware disables backups (T1489)
data.win.eventdata.image: *net* AND data.win.eventdata.commandLine: (*stop* AND (*vss* OR *backup* OR *sql* OR *exchange*))
```

---

## AGENT HEALTH — Operational

```kql
# Critical alerts only (last 24h)
rule.level >= 14

# High and critical (last 24h)
rule.level >= 12

# All alerts from attacker VM
srcip: "10.0.0.50"

# Specific agent alert history
agent.name: "WIN-ENDPOINT" AND rule.level >= 10

# Agents that haven't reported recently (adjust timestamp)
agent.name: "WIN-ENDPOINT" AND NOT timestamp >= "now-1h"

# All MITRE T1059 family
rule.mitre.id: T1059*

# All persistence techniques
rule.mitre.tactic: "persistence" AND timestamp >= "now-7d"

# High-fidelity rules only (tune these for on-call paging)
rule.groups: "high_fidelity" AND rule.level >= 12

# Active response executions
rule.groups: "active_response"

# FIM changes in last 24h
rule.groups: "syscheck" AND syscheck.event: "modified"
```

---

## INVESTIGATION PIVOTS — Analyst Workflows

```kql
# Start from an IP — find all activity
srcip: "10.0.0.50" OR data.win.eventdata.destinationIp: "10.0.0.50"

# Start from a hostname — full timeline
agent.name: "WIN-ENDPOINT" AND timestamp >= "now-4h"

# Start from a user — all activity across endpoints
data.win.eventdata.user: "CORP\\jsmith"

# Start from a process hash — where has this binary run?
data.win.eventdata.hashes: *abc123def456*

# Start from a rule — what triggered it and when?
rule.id: "100001" AND timestamp >= "now-24h"

# Start from MITRE ID — all detections of a technique
rule.mitre.id: "T1003.001"

# Find related alerts within 5 minutes of a specific alert
agent.name: "WIN-ENDPOINT" AND timestamp >= "2025-01-15T14:00:00Z" AND timestamp <= "2025-01-15T14:05:00Z"
```
