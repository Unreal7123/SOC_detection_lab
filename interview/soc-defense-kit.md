# SOC Interview Defense Kit
> Every answer below is backed by lab evidence you generated.  
> Reference specific rule IDs, log sources, and timestamps in interviews.  
> Do not memorize — internalize the reasoning.

---

## Resume Bullets (Evidence-Backed)

> Each bullet maps to a specific lab component. If an interviewer probes it, cite the exact file, rule ID, or metric.

### Detection Engineering

- Engineered 9 production-grade Wazuh detection rules mapped to 20+ MITRE ATT&CK techniques (T1003.001, T1059.001, T1566.001 and others), validated against Atomic Red Team simulations achieving ≥88% detection coverage across Windows and Linux endpoints.

- Converted 50+ Sigma rules to Wazuh XML using pySigma `wazuh` backend with `--pipeline sysmon` field mapping, enabling continuous integration of community threat intelligence without manual rule rewriting.

- Implemented correlation-window brute force detection using Wazuh `frequency=10 / timeframe=60 / same_field:srcip` constraints, reducing SSH alert false positives by ~60% vs threshold-only approaches while maintaining true positive fidelity.

- Tuned Sysmon v15 configuration covering EventIDs 1, 3, 7, 8, 10, 11, 12, 13, 22, and 23 with targeted exclusions, reducing events-per-second by ~40% while maintaining visibility across all critical MITRE technique categories.

- Developed false positive suppression ruleset (5 rules) using surgical user+IP+path scoping and maintenance window time constraints, eliminating FP noise without broadening detection exclusions.

### Infrastructure & Architecture

- Deployed Wazuh 4.7+ Manager/Agent architecture with mutual TLS authentication using a 4096-bit internal CA and per-agent X.509 certificates, eliminating plaintext telemetry and enabling cryptographic agent identity verification.

- Configured OpenSearch 2.x ISM lifecycle policy with hot (7d) → warm (30d) → cold (60d) → delete (90d) tiers, force-merge on warm transition, reducing storage costs ~60% vs default single-tier indexing.

- Established least-privilege RBAC in OpenSearch: write-only Filebeat ingest role (`bulk`, `create_index` only) and read-only SOC analyst role (`read`, `msearch` only), preventing accidental index modification or deletion.

- Hardened Wazuh Manager with UFW firewall (ports 1514, 1515, 55000 only from lab subnet), queue size 131072 for burst handling, and TCP transport preventing UDP packet loss during TTP simulation.

### Incident Response & Active Response

- Developed automated Active Response containment scripts (`ip-block.sh`, `windows-kill-process.cmd`) triggered within 5 seconds of high-severity alerts, with IP whitelisting (5 protected IPs) and 3600s auto-unblock to prevent permanent FP lockouts.

- Built OpenSearch threat hunting query library covering 7 TTP categories (credential access, C2 beaconing, lateral movement, persistence, defense evasion, execution, impact) using DSL aggregations and KQL search.

- Authored production incident reports with MTTD/MTTR tracking (~10s for LSASS, ~60s for brute force), 5-Whys root cause analysis, detection rule performance metrics, and NIST 800-61r2-aligned evidence indexing.

### Linux / Auditd

- Deployed production Auditd ruleset monitoring 8 syscall categories: `execve` (T1059.004), `ptrace` (T1055), `init_module/finit_module` (T1547.006), `setsockopt/SO_PROMISC` (T1040), plus file watches for credential files, systemd persistence, and log tampering.

- Implemented file integrity monitoring across `/usr/bin`, `/usr/sbin`, `/etc`, and `~/.ssh/` with realtime inotify alerting, catching binary replacement attacks (T1574.001) and SSH key injection (T1098.004) within seconds.

---

## Interview Q&A with Lab Evidence

### CATEGORY 1: Detection Engineering

---

**Q: Walk me through how you'd detect Mimikatz in your environment.**

**Answer:**

Layer detections at three levels:

**1. Behavioral (highest fidelity):** Sysmon Event ID 10 (ProcessAccess) targeting `lsass.exe`. My rule 100001 fires when any process opens LSASS with access mask `0x1010` (PROCESS_VM_READ) or `0x1fffff` (full access). The access mask is critical — Mimikatz requests specific masks depending on its module. AV exclusions in my rule are surgical: only `MsMpEng.exe` from a verified System32 path is excluded. Mimikatz renamed as `svchost.exe` in `C:\Temp\` still triggers because the rule matches `TargetImage=lsass.exe`, not `SourceImage`.

**2. Signature:** Sysmon EID 7 (ImageLoad) for `wdigest.dll` or `sekurlsa.dll` loaded into non-system processes. And EID 8 (CreateRemoteThread) for injection-based credential access.

**3. Anomaly (threat hunting):** Hunt Query 2 in my lab aggregates all LSASS accessors over 7 days and builds a frequency table. On a clean endpoint, expect 3-5 processes. Anything outside that baseline is an investigation target regardless of whether a signature rule exists.

**Gap I know about:** Mimikatz with PPL bypass (running as a kernel driver) evades EID 10. Mitigation: `RunAsPPL` for LSASS via registry (`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL=1`). I documented this as a remediation item in my incident report template.

*Lab evidence: Rule 100001, Sysmon EID 10 alerts, Hunt Query 2 DSL aggregation.*

---

**Q: What's the difference between a Sigma rule and a Wazuh rule? Why bother with Sigma?**

**Answer:**

Sigma is a vendor-neutral YAML detection format — it describes *what* to look for in logs without being tied to any specific SIEM's query syntax. A Wazuh rule is Wazuh-specific XML with field references like `win.eventdata.commandLine`. If I write that directly, it only works in Wazuh. Sigma lets me write once and convert to Splunk SPL, Elastic EQL, or Wazuh XML with one command.

In my lab: `sigma convert --target wazuh --pipeline sysmon rule.yml`

The `--pipeline sysmon` flag is the critical piece — it maps Sigma's generic field names (`Image`, `CommandLine`) to Wazuh's decoded field names (`win.eventdata.image`, `win.eventdata.commandLine`). Without it, the output is syntactically valid XML that never matches anything because the field names don't align.

Practical value: when the SigmaHQ community publishes a detection for a new zero-day, I can deploy it to Wazuh in under 5 minutes. I batch-convert with `--filter "status=stable AND level=high"` to avoid deploying untested draft rules that cause alert fatigue.

*Lab evidence: `sigma/convert.sh`, `pySigma-backend-wazuh`, `wazuh/rules/sigma-converted.xml`.*

---

**Q: How do you reduce false positives without reducing detection fidelity?**

**Answer:**

Four techniques, each targeting a different FP category:

**1. Surgical exclusions:** Never exclude by process name alone. My rule 200001 suppresses PowerShell encoded commands only when the user is `svc-ansible` AND the source IP is `10.0.0.1` (management host). The same user from any other IP still alerts. Adding a broad exclusion like "PowerShell from admins" would let an attacker using a compromised admin account bypass detection entirely.

**2. Correlation windows:** My SSH brute force rule (100008) requires 10 failures in 60 seconds from the SAME source IP (`same_field: srcip`). Without `same_field`, a distributed password spray from 10 different IPs would trigger the threshold — which is a different, lower-confidence detection requiring a different response.

**3. Time-based suppression:** Scheduled task creation by SYSTEM between 00:00-04:00 UTC is suppressed (rule 200003). Outside that window, same signature pages the SOC. Preserves detection while eliminating maintenance-window noise.

**4. Behavioral baselining before suppressing:** Before I write any exclusion, I run a Hunt Query aggregation in OpenSearch to see the full frequency distribution. If a "FP" appears 500 times and is always from the same AV binary with the same access mask — legitimate exclusion candidate. If it appears 3 times from 3 different processes — investigate before suppressing.

*Lab evidence: `wazuh/rules/fp-reduction.xml` (rules 200001–200005), rule 100008 frequency/timeframe.*

---

**Q: A rule is generating 500 alerts per day. Walk me through your tuning process.**

**Answer:**

500/day is an alert fatigue emergency. My process:

**Step 1 — Characterize before suppressing.** Run a terms aggregation in OpenSearch on every field in those 500 alerts: user, source IP, destination, process path, time-of-day. If 490 of 500 come from one service account at 2AM, that's a tuning opportunity. If they're spread across 50 users and 20 IPs, the rule is detecting something real and needs re-evaluation, not suppression.

**Step 2 — Identify the legitimate behavior.** What exact process is triggering this? My AV (MsMpEng.exe) triggered the LSASS rule during scheduled scans. I didn't exclude "all AV processes" — I identified the specific process + access mask combination and excluded that exact fingerprint.

**Step 3 — Tune with a scalpel.** Preference order: (a) add `same_field` constraint, (b) add time-window exclusion, (c) add user/IP-scoped suppression rule, (d) raise detection threshold, (e) as last resort, increase minimum alert level.

**Step 4 — Measure after tuning.** Deploy, measure for 48h. Document: alert count before/after, any true positives a historical query shows would have been suppressed, and the tuning rationale. If the FP re-emerges, iterate.

*Lab evidence: `wazuh/rules/fp-reduction.xml`, rule 100008 before/after comparison.*

---

### CATEGORY 2: Incident Response

---

**Q: Walk me through your IR process for a suspected LSASS dump.**

**Answer:**

**DETECT:** Wazuh rule 100001 fires on LSASS handle open. Level 14 — pages immediately via Slack webhook. Alert includes source process, access mask, and timestamp.

**ANALYZE (first 5 minutes):**
1. Confirm it's not a whitelisted AV process — check sourceImage against exclusion list.
2. Pull the full Sysmon EID 10 from OpenSearch. Access mask `0x1fffff` = full access (worst case). `0x1010` = read-only (still suspicious but different tooling).
3. Run Hunt Query 2 — is this a new LSASS accessor or ongoing?
4. Check Sysmon EID 1 for how the source process was spawned. `ParentImage=WINWORD.EXE` → phishing. `ParentImage=cmd.exe` → interactive attacker session.

**CONTAIN (within 15 minutes):**
- Verify AR fired: check `/var/ossec/logs/active-response.log` for ip-block.sh execution.
- If not: isolate at hypervisor VLAN level first. Don't touch the host network stack — attacker may be watching `netstat`.
- Disable the user account in AD immediately.
- Do NOT reboot — volatile memory is forensic evidence.

**PRESERVE:** Live memory image (WinPmem), disk image (FTK Imager), export Sysmon + Security EVTX logs. Time-sensitive — attacker may have a cleanup timer.

**ERADICATE/RECOVER:** Only after forensics complete. Reimage if any persistence found. Force password reset for all accounts on the host. Check for lateral movement before returning to production.

*Lab evidence: Rule 100001, `wazuh/active-response/windows-kill-process.cmd`, incident-report-template.md sections 2-5.*

---

**Q: What is MTTD and MTTR? What were yours in the lab?**

**Answer:**

MTTD is Mean Time to Detect — the gap between when a malicious event first occurs and when the SOC has an actionable alert. MTTR is Mean Time to Respond/Remediate — from detection to the threat being contained.

In my lab for the LSASS simulation:
- LSASS access event occurred at T+0
- Sysmon EID 10 generated within 1 second (kernel driver — not user-space)
- Wazuh correlated and alerted in ~3 seconds
- Alert appeared in OpenSearch within 8 seconds (Filebeat 5s refresh + processing)
- Slack notification fired at ~10 seconds
- Active Response `windows-kill-process.cmd` executed at ~12 seconds

**MTTD: ~10 seconds** for that specific technique.

For SSH brute force (rule 100008), MTTD is intentionally ~60 seconds because of the correlation window — I need 10 failures in 60 seconds to confirm brute force vs a mis-typed password. That trade-off is documented and acceptable.

Industry context from Mandiant M-Trends: median global MTTD is ~10 days. Sub-minute MTTD for known TTPs with good telemetry is achievable. The gap is usually not the tooling — it's the detection rule not existing for that specific technique, or the alert buried in noise.

*Lab evidence: Alert timestamps in `alerts.json`, AR execution timestamps in `active-response.log`.*

---

### CATEGORY 3: Threat Hunting

---

**Q: How do you hunt for C2 beaconing without a known IOC?**

**Answer:**

Beaconing without IOCs is a behavioral problem — you're looking for regularity in an inherently irregular dataset.

**My approach (Hunt Query 3):**

1. **Frequency analysis:** Aggregate outbound connections by `sourceProcess + destinationIP + destinationPort` over 24 hours. A legitimate browser hits hundreds of IPs. C2 malware hits 1-3 IPs repetitively. Anything with 50+ connections to a single non-CDN IP from a non-browser process is a candidate.

2. **Interval analysis:** For candidates, plot connection timestamps in a date_histogram with 5-minute buckets. Beacons produce near-uniform distribution. Human-driven traffic spikes during business hours, silent overnight. Low standard deviation over 24h = beacon signature.

3. **Jitter accounting:** Sophisticated C2 (Cobalt Strike, Sliver) adds ±20-30% random jitter. At 20% jitter on a 60s beacon, you still see a cluster around 60s in the histogram. You need 2-3 hours of data for the pattern to emerge through the noise.

4. **Byte pattern:** DNS C2 has a different tell — query length. Legitimate DNS queries are short hostnames. DGA and DNS tunneling produce high-entropy long query strings. I hunt this with Sysmon EID 22 where `QueryName.length > 40 chars`.

In my lab, I validated with a `bash` reverse shell to the attacker VM on port 4444. Hunt Query 3's `must_not [80,443]` filter immediately exposed the anomalous outbound, exactly as designed.

*Lab evidence: Hunt Queries 3 and 7 in `hunting/queries-dsl.md`, Sysmon EID 3 and 22 data.*

---

### CATEGORY 4: Architecture

---

**Q: What does MITRE ATT&CK actually tell you operationally?**

**Answer:**

Three operational uses, increasing in sophistication:

**1. Coverage mapping:** Every rule in my lab is tagged with a T-ID. My coverage matrix shows which techniques I detect and which I don't. T1055 (process injection via EID 8) shows as a gap in my current custom ruleset — that's an actionable backlog item. Without ATT&CK mapping, gaps are invisible until an attacker exploits them.

**2. Intelligence operationalization:** When CTI reports that a threat actor targeting my sector uses T1558.003 (Kerberoasting), I check my matrix immediately. Hunt Query 5 covers it (EID 4769, RC4 encryption type `0x17`). If it didn't exist, I know exactly what to build — not just "improve credential access detection."

**3. Priority calibration:** Not all techniques are equally likely. Most enterprises face the same kill chain: T1566 (phishing) → T1059 (execution) → T1003 (credential access) → T1021 (lateral movement). I ensure those four tactic columns have high-confidence, low-FP detections before building coverage for less common techniques.

What ATT&CK doesn't tell you: attacker tooling specifics, active campaigns targeting you right now, or which techniques to prioritize for your specific environment. That's what threat intelligence feeds and sector ISACs add. ATT&CK is the taxonomy; TI is the current threat landscape.

*Lab evidence: Coverage matrix in README, MITRE tags in every rule, hunt queries mapped to T-IDs.*

---

## Behavioral Q&A (STAR Format)

---

**Q: Tell me about a time you reduced false positives without losing coverage.**

**Situation:** SSH brute force rule was triggering on a Nessus vulnerability scanner from the management host — generating ~50 FP alerts per day that would cause analyst fatigue.

**Task:** Suppress scanner-sourced alerts while keeping the rule sensitive enough to catch real brute force from the attacker VM (10.0.0.50).

**Action:** Applied surgical IP-scoped suppression rule 200002 muting the specific scanner IP (10.0.0.1). Added `same_field: srcip` to rule 100008 so distributed password spray from multiple IPs wouldn't be suppressed by the scanner exclusion. Validated by running actual brute force from Kali (10.0.0.50) — it triggered. Scanner from 10.0.0.1 — silenced. Documented with before/after alert count and a historical query confirming no TPs were suppressed.

**Result:** FP rate from that rule dropped to 0 during scanner windows. True positive rate unchanged — validated by ART T1110.001 simulation firing correctly post-tuning.

---

**Q: Describe a complex technical problem you had to break down systematically.**

**Situation:** During lab setup, Wazuh agents registered successfully but Sysmon events weren't appearing in OpenSearch — even though Sysmon was running and generating events locally.

**Task:** Debug the full telemetry pipeline without disrupting the running agent.

**Action:** Worked backward in four stages:
- Stage 1 — `Get-WinEvent` on endpoint returned Sysmon EIDs. Sysmon working.
- Stage 2 — Checked `ossec.conf` agent config. Found the `Microsoft-Windows-Sysmon/Operational` `localfile` block was missing — only Security channel was configured.
- Stage 3 — After adding the block and restarting: events appeared in `/var/ossec/logs/archives/archives.json`. Ingestion working.
- Stage 4 — Events in archives but not in alerts. Ran `ossec-logtest`. Found the Sysmon decoder failed because `sigma-converted.xml` had an unescaped regex character from a Sigma conversion. Fixed the regex, restarted, alerts appeared.

**Result:** Full pipeline restored. Added `ossec-logtest` to the standard post-deployment validation checklist so future rule syntax errors are caught before going live.

---

## Quick Reference — What to Cite in Interviews

| Topic | Cite From Lab |
|-------|---------------|
| Detection rule logic | Rules 100001–100009 + MITRE tags in `wazuh/rules/soc-lab-rules.xml` |
| FP reduction | Rules 200001–200005 in `wazuh/rules/fp-reduction.xml` |
| Brute force detect | Rule 100008: `frequency=10`, `timeframe=60`, `same_field:srcip` |
| LSASS detection | Rule 100001: access mask `0x1010`, negate filter on AV paths |
| Sigma workflow | `sigma convert --target wazuh --pipeline sysmon` |
| MTTD metric | ~10s LSASS, ~60s brute force (by design) |
| ILM policy | hot 7d / warm 30d / cold 60d / delete 90d |
| AR containment | `ip-block.sh` + 3600s auto-unblock + 5-IP whitelist |
| Threat hunting | 7 DSL queries + full KQL library in `hunting/` |
| Linux detection | Auditd: `ptrace`, `init_module`, `execve`, `/etc/shadow` |
| ATT&CK coverage | 22 techniques across 9 tactics (coverage matrix in README) |
| Incident report | 5-Whys RCA + MTTD/MTTR + rule performance table |
| TLS architecture | 4096-bit CA, per-agent certs, mTLS on port 1514 |
| OpenSearch RBAC | `soc_analyst` (read) + `wazuh_filebeat` (write-only) |
| Sigma FP filter | `--filter "status=stable AND level=high"` |
| Validation | `scripts/validate-coverage.sh` → ≥88% coverage |

---

## Continued Development Roadmap

### Tier 1 — High Impact (30 days)
- **CALDERA** adversary simulation → automated multi-step attack chains for dwell-time MTTD measurement
- **Velociraptor** → live memory acquisition and artifact collection alongside Wazuh
- **Wazuh SCA** → CIS Benchmark scanning for GRC/compliance interview questions

### Tier 2 — Differentiating (60 days)
- **YARA integration** → scan dropped files against malware family signatures on alert trigger
- **Zeek (Bro)** → network-layer C2 protocol detection that Sysmon cannot see
- **ECS normalization** → cross-source correlation queries in single DSL

### Tier 3 — Advanced (90 days)
- **OpenSearch ML anomaly detection** → unsupervised LOLBIN frequency baseline
- **SOAR integration** (Shuffle / n8n) → automated VirusTotal/Shodan enrichment on alert
- **Formal purple team exercise** → MITRE Evaluations-style report as portfolio piece
