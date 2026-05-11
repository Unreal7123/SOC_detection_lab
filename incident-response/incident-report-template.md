# SECURITY INCIDENT REPORT
**Classification:** TLP:AMBER — Internal + Trusted Partners Only  
**Framework:** NIST SP 800-61r2 Incident Handling Guide  
**Template Version:** 1.0

---

## INCIDENT METADATA

| Field | Value |
|-------|-------|
| Incident ID | INC-YYYY-MMDD-001 |
| Severity | ☐ CRITICAL ☐ HIGH ☐ MEDIUM ☐ LOW |
| Status | ☐ Open ☐ Contained ☐ Eradicated ☐ Closed |
| Detection Time (UTC) | YYYY-MM-DDTHH:MM:SSZ |
| Containment Time (UTC) | YYYY-MM-DDTHH:MM:SSZ |
| Resolution Time (UTC) | YYYY-MM-DDTHH:MM:SSZ |
| **MTTD** | ___ minutes (Detection − First Event) |
| **MTTR** | ___ minutes (Resolution − Detection) |
| Lead Analyst | Name / Tier |
| Escalated To | Name / Role |
| Affected Asset(s) | Hostname / IP / Owner / Business Function |
| MITRE ATT&CK | T-IDs (comma separated) |
| Wazuh Rule(s) Fired | Rule IDs |
| Ticket/JIRA | LINK |

---

## 1. EXECUTIVE SUMMARY

> ⚡ **For CISO/Management — 3-5 sentences maximum.**  
> Cover: What happened, what was affected, what action was taken, current status.

On [DATE], [DETECTION TOOL] identified [TECHNIQUE/BEHAVIOR] activity on [ASSET/SYSTEM], 
owned by [TEAM/USER]. The activity is consistent with [THREAT ACTOR/TTP FAMILY] targeting 
[OBJECTIVE]. Automated containment [was/was not] executed at [TIME]. No evidence of 
[data exfiltration / lateral movement / persistence] has been confirmed at time of writing. 
The incident is currently [OPEN / CONTAINED / CLOSED].

---

## 2. DETECTION TIMELINE

> ⚡ **Every event requires UTC timestamp + log source. No estimates without a source.**

| Time (UTC) | Event | Log Source | Analyst |
|------------|-------|------------|---------|
| YYYY-MM-DDTHH:MM:SSZ | [Estimated] Attack activity begins | [Source] | |
| YYYY-MM-DDTHH:MM:SSZ | First malicious event logged | Sysmon EID X / Auditd | |
| YYYY-MM-DDTHH:MM:SSZ | Wazuh rule [ID] fired — Level [N] | Wazuh Manager | Automated |
| YYYY-MM-DDTHH:MM:SSZ | Alert delivered to SOC | Slack / SIEM webhook | Automated |
| YYYY-MM-DDTHH:MM:SSZ | Analyst [NAME] acknowledged | SIEM Ticket | [Name] |
| YYYY-MM-DDTHH:MM:SSZ | Active Response executed (if applicable) | Wazuh AR log | Automated |
| YYYY-MM-DDTHH:MM:SSZ | Host isolated / Account disabled | [Method] | [Name] |
| YYYY-MM-DDTHH:MM:SSZ | Forensic triage initiated | [Tool] | [Name] |
| YYYY-MM-DDTHH:MM:SSZ | Incident declared CONTAINED | Lead Analyst | [Name] |
| YYYY-MM-DDTHH:MM:SSZ | Root cause confirmed | Forensic review | [Name] |
| YYYY-MM-DDTHH:MM:SSZ | Incident CLOSED | SOC Manager | [Name] |

**MTTD Calculation:** `Containment Time − First Event Time = ___ minutes`  
**MTTR Calculation:** `Resolution Time − Detection Time = ___ minutes`

---

## 3. TECHNICAL ANALYSIS

### 3.1 — Triggering Alert (Wazuh JSON)

```json
{
  "timestamp": "YYYY-MM-DDTHH:MM:SSZ",
  "rule": {
    "id": "RULE_ID",
    "level": 0,
    "description": "[T-ID] Description here",
    "groups": ["group1", "group2"],
    "mitre": {
      "id": ["T0000.000"],
      "tactic": ["tactic-name"]
    }
  },
  "agent": {
    "name": "HOSTNAME",
    "ip": "10.0.0.X"
  },
  "data": {
    "PASTE_RELEVANT_FIELDS": "HERE"
  }
}
```

### 3.2 — Attack Chain Reconstruction

> Map each observed log event to its MITRE ATT&CK technique.  
> Use only evidence from logs — no speculation without a source.

```
ATTACK CHAIN — RECONSTRUCTED FROM TELEMETRY:

[TXXXX.XXX] [Technique Name]
     │  Source: [Log Source] at [HH:MM UTC]
     ▼
[TXXXX.XXX] [Technique Name]
     │  Source: [Log Source] at [HH:MM UTC]
     │  Wazuh Rule [ID] fired at [HH:MM UTC]
     ▼
[TXXXX.XXX] [Technique Name]
     │  Source: [Log Source]
     ▼
[CONTAINED / ONGOING]
```

### 3.3 — Indicators of Compromise (IOCs)

| Type | Value | Confidence | Source |
|------|-------|------------|--------|
| IP Address | | HIGH / MED / LOW | |
| File Hash (SHA256) | | HIGH | Sysmon EID 1 |
| File Path | | HIGH | Sysmon EID 11 |
| Process Chain | Parent → Child | HIGH | Sysmon EID 1 |
| Registry Key | | HIGH | Sysmon EID 13 |
| Scheduled Task | Task Name | HIGH | WinSec 4698 |
| DNS Query | Domain name | MED | Sysmon EID 22 |
| Command Line | Command string | HIGH | Sysmon EID 1 |
| Auditd Key | key_name | HIGH | Auditd |

### 3.4 — Scope Assessment

| Question | Answer | Evidence Source |
|----------|--------|-----------------|
| Lateral movement confirmed? | Yes / No / Unknown | |
| Additional hosts affected? | List or None | |
| Data exfiltration evidence? | Yes / No / Unknown | |
| Persistence mechanism found? | Yes / No — describe | |
| Accounts potentially compromised? | List | |
| Credentials at risk? | Yes / No — type | |
| Systems requiring reimaging? | List or None | |

---

## 4. CONTAINMENT ACTIONS

| Action | Method | Time (UTC) | By |
|--------|--------|------------|----|
| Source IP blocked | Wazuh AR ip-block.sh / Manual iptables | | Automated / [Name] |
| Host network isolated | Hypervisor VLAN / Firewall ACL | | [Name] |
| Malicious process killed | Wazuh AR / taskkill | | Automated / [Name] |
| Persistence removed | [Method + detail] | | [Name] |
| Compromised account disabled | AD / local | | [Name] |
| Payload quarantined | [Moved to path] | | [Name] |
| Forensic image captured | FTK Imager / dd / WinPmem | | [Name] |
| Event logs preserved | wevtutil / cp | | [Name] |

---

## 5. ROOT CAUSE ANALYSIS (5 Whys)

> ⚡ **Without RCA, the same incident recurs. Complete all 5 levels.**

**Why** did the incident occur?  
→ 

**Why** was that possible?  
→ 

**Why** was the control not in place / effective?  
→ 

**Why** was the gap not previously identified?  
→ 

**Why** did it take [N] minutes to detect after initial execution?  
→ 

**Root Cause Statement:**  
> [Single sentence: the fundamental control failure that allowed this incident]

---

## 6. REMEDIATION PLAN

| # | Finding | Remediation Action | Owner | Priority | Due Date | Status |
|---|---------|-------------------|-------|----------|----------|--------|
| 1 | | | | P1/P2/P3 | | Open |
| 2 | | | | | | |
| 3 | | | | | | |

**Priority Definitions:**  
- P1 = Patch/fix within 24h (critical exposure)  
- P2 = Fix within 7 days (high risk)  
- P3 = Fix within 30 days (medium risk / process change)

---

## 7. DETECTION RULE PERFORMANCE

| Rule ID | MITRE | Fired? | Time-to-Fire | False Positive? | Tuning Required? |
|---------|-------|--------|--------------|-----------------|-----------------|
| | | YES / NO | ___ seconds | Yes / No | |
| | | | | | |

**Overall MTTD for this incident:** ___ minutes  
**Target MTTD:** ___ minutes  
**Delta:** ±___ minutes — [above/below/at] target

**Detection Gaps Identified:**  
- [ ] Technique [T-ID] had no rule coverage → add to detection backlog
- [ ] Alert [ID] fired but was too noisy to action → FP reduction sprint
- [ ] Alert existed but threshold was too high → tune frequency/timeframe

---

## 8. LESSONS LEARNED

### What Went Well
- 
- 

### What Could Be Improved
- 
- 

### Process Changes Required
- 
- 

### Detection Improvements Required
- 
- 

---

## 9. SIGN-OFF

| Role | Name | Signature | Date (UTC) |
|------|------|-----------|------------|
| Lead Analyst | | | |
| SOC Team Lead | | | |
| SOC Manager | | | |
| CISO (CRITICAL severity only) | | | |

---

## APPENDIX A — Evidence Index

| # | Evidence Item | Location | Hash (SHA256) | Collected By | Time (UTC) |
|---|--------------|----------|---------------|--------------|------------|
| 1 | Memory image | | | | |
| 2 | Disk image | | | | |
| 3 | Wazuh alert export | | | | |
| 4 | Sysmon EVTX export | | | | |
| 5 | Auditd log copy | | | | |
| 6 | Malware sample | | | | |
| 7 | Network PCAP | | | | |

---

## APPENDIX B — Communication Log

| Time (UTC) | From | To | Channel | Content Summary |
|------------|------|----|---------|-----------------|
| | | | Slack / Email / Call | |
| | | | | |

---

*Report Classification: TLP:AMBER — Share only with trusted parties on a need-to-know basis.*  
*Template: wazuh-detection-lab/incident-response/incident-report-template.md*
