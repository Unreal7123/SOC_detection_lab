# 🛡️ Wazuh Detection Lab

> **Production-grade endpoint detection lab** using Wazuh 4.7+, Sysmon v15+, Auditd, Sigma rules, OpenSearch 2.x, and Atomic Red Team — built for SOC engineers who want validated, MITRE ATT&CK-mapped detection coverage.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Wazuh Version](https://img.shields.io/badge/Wazuh-4.7%2B-blue)](https://wazuh.com)
[![OpenSearch](https://img.shields.io/badge/OpenSearch-2.x-orange)](https://opensearch.org)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14-red)](https://attack.mitre.org)
[![Techniques Covered](https://img.shields.io/badge/Techniques%20Covered-20%2B-green)]()

---

## 📋 Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Phase Guide](#phase-guide)
- [Detection Coverage](#detection-coverage)
- [Repository Structure](#repository-structure)
- [Validation](#validation)
- [SOC Interview Kit](#soc-interview-kit)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

This lab provides a **fully deployable, production-hardened** Security Operations Center detection environment. Every component is:

- **Validated** against real TTPs using Atomic Red Team
- **Mapped** to MITRE ATT&CK techniques
- **Tuned** with false positive reduction logic
- **Documented** for SOC job interview preparation

### What You'll Builde

| Component | Purpose |
|-----------|---------|
| Wazuh 4.7+ Manager | Central correlation engine + Active Response |
| OpenSearch 2.x | Alert indexing, ILM lifecycle, threat hunting |
| OpenSearch Dashboards | MITRE ATT&CK heatmaps, alert visualizations |
| Sysmon v15+ (Windows) | Process, network, registry, file telemetry |
| Auditd (Linux) | Syscall-level kernel telemetry |
| Sigma Pipeline | Vendor-neutral rule conversion workflow |
| Atomic Red Team | TTP simulation and detection validation |
| Active Response | Automated IP blocking + process termination |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      DETECTION LAB TOPOLOGY                     │
│                                                                 │
│  ┌──────────────┐     ┌──────────────┐     ┌────────────────┐  │
│  │  WAZUH MGR   │────▶│  OPENSEARCH  │────▶│   DASHBOARDS   │  │
│  │  10.0.0.10   │     │  10.0.0.20   │     │   10.0.0.21    │  │
│  │  :1514 (TCP) │     │  :9200 (API) │     │   :5601 (UI)   │  │
│  │  :1515 (REG) │     └──────────────┘     └────────────────┘  │
│  │  :55000(API) │                                               │
│  └──────┬───────┘                                               │
│         │  mTLS (port 1514/TCP)                                 │
│    ┌────┴──────────────────────┐                                │
│  ┌─▼────────────┐   ┌──────────▼─────┐   ┌──────────────────┐  │
│  │ WIN-ENDPOINT │   │ LINUX-ENDPOINT │   │  KALI ATTACKER   │  │
│  │  10.0.0.30   │   │   10.0.0.40    │   │   10.0.0.50      │  │
│  │  Sysmon v15  │   │   Auditd       │   │  [ISOLATED VLAN] │  │
│  │  Wazuh Agent │   │   Wazuh Agent  │   │  ART / CALDERA   │  │
│  └──────────────┘   └────────────────┘   └──────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

---

## Prerequisites

### Hardware (Minimum)

| VM | OS | CPU | RAM | Disk |
|----|----|-----|-----|------|
| Wazuh Manager | Ubuntu 22.04 | 4 vCPU | 8 GB | 100 GB |
| OpenSearch | Ubuntu 22.04 | 4 vCPU | 16 GB | 500 GB |
| OSD | Ubuntu 22.04 | 2 vCPU | 4 GB | 20 GB |
| Windows Endpoint | Win 10/11 Eval | 2 vCPU | 4 GB | 60 GB |
| Linux Endpoint | Ubuntu 22.04 | 2 vCPU | 4 GB | 40 GB |
| Kali Attacker | Kali 2024.x | 2 vCPU | 4 GB | 40 GB |

### Software
- VirtualBox 7.x or VMware Workstation 17+
- [Wazuh 4.7+](https://documentation.wazuh.com/current/installation-guide/)
- [OpenSearch 2.13+](https://opensearch.org/downloads.html)
- [Sysmon v15+](https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- Python 3.10+ (for Sigma conversion + validation scripts)

---

## Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/wazuh-detection-lab.git
cd wazuh-detection-lab

# 2. Generate PKI (run on Wazuh Manager)
chmod +x pki/generate-certs.sh
sudo ./pki/generate-certs.sh

# 3. Deploy Wazuh Manager config
sudo cp wazuh/manager/ossec.conf /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-manager

# 4. Deploy detection rules
sudo cp wazuh/rules/*.xml /var/ossec/etc/rules/
sudo /var/ossec/bin/ossec-logtest  # Validate no parse errors

# 5. Deploy Active Response scripts
sudo cp wazuh/active-response/ip-block.sh /var/ossec/active-response/bin/
sudo chmod 750 /var/ossec/active-response/bin/ip-block.sh
sudo chown root:ossec /var/ossec/active-response/bin/ip-block.sh

# 6. Deploy Sysmon config (Windows — run as Admin)
# Sysmon64.exe -accepteula -i sysmon/sysmon-config-lab.xml

# 7. Deploy Auditd rules (Linux endpoint)
sudo cp auditd/soc-lab.rules /etc/audit/rules.d/
sudo auditctl -R /etc/audit/rules.d/soc-lab.rules

# 8. Apply OpenSearch ILM + index template
chmod +x scripts/opensearch-setup.sh
./scripts/opensearch-setup.sh

# 9. Run validation
chmod +x scripts/validate-coverage.sh
sudo ./scripts/validate-coverage.sh
```

---

## Phase Guide

Work through the phases in order. Each builds on the previous.

| Phase | Content | Doc |
|-------|---------|-----|
| **Phase 1** | Architecture, VM provisioning, network topology, mTLS, agent registration | [docs/phase1-architecture.md](docs/phase1-architecture.md) |
| **Phase 2** | Sysmon config, Auditd rules, custom Wazuh rules, Sigma conversion, FP reduction | [docs/phase2-detection.md](docs/phase2-detection.md) |
| **Phase 3** | OpenSearch ILM, RBAC, dashboards, MITRE heatmap, threat hunting queries | [docs/phase3-opensearch.md](docs/phase3-opensearch.md) |
| **Phase 4** | Atomic Red Team simulation, Active Response, full TTP validation playbook | [docs/phase4-validation.md](docs/phase4-validation.md) |
| **Phase 5** | Incident report template, SOC interview Q&A, resume bullets | [docs/phase5-interview.md](docs/phase5-interview.md) |

---

## Detection Coverage

### MITRE ATT&CK Coverage Matrix

| Tactic | Technique | Rule ID | Source | Severity |
|--------|-----------|---------|--------|----------|
| Initial Access | T1566.001 Spearphishing | 100005 | Sysmon EID 1 | CRITICAL |
| Execution | T1059.001 PowerShell | 100002 | Sysmon EID 1 | HIGH |
| Execution | T1059.004 Unix Shell | Hunt-6 | Auditd | HIGH |
| Persistence | T1053.005 Scheduled Task | 100003 | WinSec 4698 | HIGH |
| Persistence | T1543.002 Systemd Service | Auditd-k | Auditd | HIGH |
| Persistence | T1547.001 Registry Run Keys | Sysmon EID 13 | Sysmon | HIGH |
| Persistence | T1547.006 Kernel Module | 100007 | Auditd | CRITICAL |
| Persistence | T1098.004 SSH Auth Keys | Hunt-4 | FIM | HIGH |
| Privilege Escalation | T1548.003 Sudoers Abuse | Auditd-k | Auditd | HIGH |
| Privilege Escalation | T1055 Process Injection | Sysmon EID 8 | Sysmon | CRITICAL |
| Defense Evasion | T1562.001 Disable Tools | 100009 | Wazuh Int | CRITICAL |
| Defense Evasion | T1027 Obfuscation | 100002 | Sysmon EID 1 | HIGH |
| Defense Evasion | T1070.004 Log Deletion | Sysmon EID 23 | Sysmon | CRITICAL |
| Credential Access | T1003.001 LSASS Dump | 100001 | Sysmon EID 10 | CRITICAL |
| Credential Access | T1003.008 /etc/shadow | 100006 | Auditd | CRITICAL |
| Credential Access | T1110.001 Brute Force | 100008 | Auth Log | HIGH |
| Credential Access | T1558.003 Kerberoasting | Hunt-5 | WinSec 4769 | CRITICAL |
| Discovery | T1040 Network Sniffing | Auditd-k | Auditd | HIGH |
| Lateral Movement | T1550.002 Pass-the-Hash | WinSec 4648 | WinSec | CRITICAL |
| C2 | T1105 Ingress Tool Transfer | 100004 | Sysmon EID 1 | HIGH |
| C2 | T1071.004 DNS C2 | Hunt-3 | Sysmon EID 22 | HIGH |
| Impact | T1486 Ransomware | Sysmon EID 11 | Sysmon | CRITICAL |

**Current coverage: 22 techniques across 9 MITRE ATT&CK tactics.**

---

## Repository Structure

```
wazuh-detection-lab/
├── README.md                        # This file
├── LICENSE                          # MIT License
├── .gitignore                       # Excludes certs, keys, local configs
│
├── docs/                            # Phase-by-phase setup guides
│   ├── phase1-architecture.md
│   ├── phase2-detection.md
│   ├── phase3-opensearch.md
│   ├── phase4-validation.md
│   └── phase5-interview.md
│
├── wazuh/
│   ├── manager/
│   │   └── ossec.conf               # Wazuh Manager production config
│   ├── agents/
│   │   ├── windows-ossec.conf       # Windows agent config (Sysmon + WinSec)
│   │   └── linux-ossec.conf         # Linux agent config (Auditd + FIM)
│   ├── rules/
│   │   ├── soc-lab-rules.xml        # 9 custom MITRE-mapped detection rules
│   │   └── fp-reduction.xml         # False positive suppression rules
│   ├── active-response/
│   │   ├── ip-block.sh              # Linux IP blocking + auto-unblock
│   │   └── windows-kill-process.cmd # Windows process termination + FW block
│   └── integrations/
│       └── custom-slack.py          # Slack/Teams webhook alert integration
│
├── sysmon/
│   └── sysmon-config-lab.xml        # Sysmon v15+ config (EID 1,3,7,8,10,11,13,22,23)
│
├── auditd/
│   └── soc-lab.rules                # Auditd rules: 12 TTP categories
│
├── opensearch/
│   ├── opensearch.yml               # OpenSearch node configuration
│   ├── ilm-policy.json              # Hot/warm/cold/delete lifecycle policy
│   ├── index-template.json          # Custom mappings with MITRE fields
│   └── rbac/
│       ├── soc-analyst-role.json    # Read-only analyst role
│       └── filebeat-role.json       # Write-only ingest role
│
├── filebeat/
│   └── filebeat.yml                 # Filebeat → OpenSearch pipeline config
│
├── sigma/
│   ├── convert.sh                   # Batch Sigma → Wazuh XML conversion
│   └── rules/                       # Custom Sigma rules (pre-conversion)
│       └── lsass-comsvcs-dump.yml
│
├── hunting/
│   ├── queries-dsl.md               # 6 OpenSearch DSL threat hunting queries
│   └── kql-reference.md             # KQL quick-hunt reference library
│
├── atomic-red-team/
│   └── simulation-playbook.md       # Ordered TTP simulation + validation steps
│
├── pki/
│   └── generate-certs.sh            # Root CA + Manager + per-agent cert generation
│
├── incident-response/
│   └── incident-report-template.md  # Production IR template (NIST 800-61r2)
│
├── scripts/
│   ├── opensearch-setup.sh          # ILM + index template + RBAC setup
│   └── validate-coverage.sh         # Post-simulation rule coverage checker
│
└── interview/
    └── soc-defense-kit.md           # Resume bullets, Q&A, evidence cheat sheet
```

---

## Validation

After completing all phases, run the coverage validation script:

```bash
sudo ./scripts/validate-coverage.sh
```

Expected output after full ART simulation:

```
======================================================
 SOC LAB — DETECTION COVERAGE VALIDATION REPORT
======================================================
  ✅ PASS | Rule 100001 | T1003.001 | LSASS Memory Access     | 2 alerts
  ✅ PASS | Rule 100002 | T1059.001 | PowerShell Encoded Cmd   | 4 alerts
  ✅ PASS | Rule 100003 | T1053.005 | Scheduled Task Created   | 1 alerts
  ✅ PASS | Rule 100004 | T1105     | Certutil Download        | 1 alerts
  ✅ PASS | Rule 100005 | T1566.001 | Office→PowerShell Chain  | 1 alerts
  ✅ PASS | Rule 100006 | T1003.008 | Linux Shadow Read        | 1 alerts
  ✅ PASS | Rule 100007 | T1547.006 | Kernel Module Load       | 1 alerts
  ✅ PASS | Rule 100008 | T1110.001 | SSH Brute Force          | 1 alerts
======================================================
 RESULTS: 8 PASSED / 0 FAILED
 COVERAGE: 100%
======================================================
```

---

## SOC Interview Kit

See [`interview/soc-defense-kit.md`](interview/soc-defense-kit.md) for:

- Evidence-backed resume bullets
- 9 common SOC interview questions with lab-referenced answers
- STAR-format behavioral answers
- MTTD/MTTR metrics from real simulations
- Quick-reference cheat sheet for interviews

---

## ⚠️ Legal & Ethical Notice

This lab is for **educational and authorized security research only**.

- Deploy only in isolated lab environments you own or have explicit written authorization to test
- The attacker VM must be network-isolated at the hypervisor level (see [docs/phase1-architecture.md](docs/phase1-architecture.md))
- Never run ART simulations against production systems
- All simulated payloads should be cleaned up immediately after validation (see cleanup commands in [docs/phase4-validation.md](docs/phase4-validation.md))

---

## Contributing

Contributions welcome. Please follow the structure:

1. New detection rules → `wazuh/rules/` with MITRE tag, FP rate, and tuning strategy in comments
2. New threat hunting queries → `hunting/queries-dsl.md` with hypothesis and log source
3. New Sigma rules → `sigma/rules/` in valid YAML format with `status: stable`
4. Open a PR with: what TTP it covers, expected FP rate, and how you validated it

---

## License

MIT — see [LICENSE](LICENSE). Use freely. Attribution appreciated.

---

*Built for SOC Detection Engineers. Validated against real TTPs. Ready for production.*
