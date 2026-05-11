# Threat Hunting Queries — OpenSearch DSL
# Run via: OpenSearch Dashboards → Dev Tools (Ctrl+/)
# Or via API: curl -X GET "https://10.0.0.20:9200/wazuh-alerts-4.x-*/_search" -d '<query>'

---

## HUNT-1: PowerShell Download Cradles
**MITRE:** T1059.001, T1105  
**Hypothesis:** Attacker used PowerShell to download a stage-2 payload.  
**Log Source:** Sysmon EID 1 (ProcessCreate)

```json
GET wazuh-alerts-4.x-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "rule.groups": "sysmon_event1" }},
        { "regexp": {
            "data.win.eventdata.commandLine": {
              "value": ".*(IEX|Invoke-Expression|DownloadString|WebClient|Net\\.WebRequest|DownloadFile|BitsTransfer|curl|wget|certutil).*",
              "flags": "CASE_INSENSITIVE"
            }
        }}
      ],
      "filter": [{ "range": { "timestamp": { "gte": "now-24h" }}}]
    }
  },
  "_source": [
    "timestamp","agent.name","data.win.eventdata.image",
    "data.win.eventdata.commandLine","data.win.eventdata.parentImage",
    "rule.mitre.id"
  ],
  "size": 100,
  "sort": [{ "timestamp": { "order": "desc" }}]
}
```

**Analysis Notes:**
- Flag any PowerShell → non-IT user account
- Flag cmdline containing URLs to non-corporate domains
- IEX + DownloadString in same command = one-liner cradle (highest priority)

---

## HUNT-2: LSASS Accessor Enumeration
**MITRE:** T1003.001  
**Hypothesis:** Enumerate all processes accessing LSASS to find anomalies.  
**Log Source:** Sysmon EID 10 (ProcessAccess)

```json
GET wazuh-alerts-4.x-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "rule.groups": "sysmon_event10" }},
        { "match": { "data.win.eventdata.targetImage": "lsass.exe" }}
      ],
      "filter": [{ "range": { "timestamp": { "gte": "now-7d" }}}]
    }
  },
  "aggs": {
    "source_processes": {
      "terms": { "field": "data.win.eventdata.sourceImage", "size": 50 },
      "aggs": {
        "access_masks": {
          "terms": { "field": "data.win.eventdata.grantedAccess", "size": 10 }
        },
        "timeline": {
          "date_histogram": { "field": "timestamp", "fixed_interval": "1h" }
        }
      }
    }
  },
  "size": 0
}
```

**Analysis Notes:**
- Build baseline of expected LSASS accessors (AV, EDR, backup agent)
- Flag: access mask 0x1010, 0x1410, 0x1fffff — credential dump masks
- Flag: any process not in the expected baseline set
- Spike in access count from one process = possible repeated dump attempts

---

## HUNT-3: C2 Beaconing via Non-Standard Ports
**MITRE:** T1071.001, T1568  
**Hypothesis:** C2 framework using non-standard port for communication.  
**Log Source:** Sysmon EID 3 (NetworkConnect)

```json
GET wazuh-alerts-4.x-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "rule.groups": "sysmon_event3" }}
      ],
      "must_not": [
        { "terms": { "data.win.eventdata.destinationPort": [80, 443, 8080, 8443, 53] }}
      ],
      "filter": [{ "range": { "timestamp": { "gte": "now-24h" }}}]
    }
  },
  "aggs": {
    "by_process": {
      "terms": { "field": "data.win.eventdata.image", "size": 20 },
      "aggs": {
        "by_dest_ip": {
          "terms": { "field": "data.win.eventdata.destinationIp", "size": 10 },
          "aggs": {
            "connection_count": {
              "date_histogram": { "field": "timestamp", "fixed_interval": "5m" }
            }
          }
        },
        "by_dest_port": {
          "terms": { "field": "data.win.eventdata.destinationPort", "size": 20 }
        }
      }
    }
  },
  "size": 0
}
```

**Analysis Notes:**
- Default Metasploit listener: port 4444
- Default Cobalt Strike: 50050
- Any LOLBin (certutil, bitsadmin, mshta) making outbound connections = high priority
- Same process → same IP on regular interval = beaconing signature

---

## HUNT-4: SSH Authorized Key Injection
**MITRE:** T1098.004  
**Hypothesis:** Attacker injected SSH public key for persistent access.  
**Log Source:** Wazuh FIM (syscheck)

```json
GET wazuh-alerts-4.x-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "rule.groups": "syscheck" }},
        { "regexp": { "syscheck.path": ".*\\.ssh/authorized_keys$" }}
      ],
      "filter": [{ "range": { "timestamp": { "gte": "now-7d" }}}]
    }
  },
  "_source": [
    "timestamp","agent.name","syscheck.path","syscheck.event",
    "syscheck.uname_after","syscheck.sha256_after","syscheck.sha256_before",
    "syscheck.size_after","syscheck.size_before"
  ],
  "sort": [{ "timestamp": { "order": "desc" }}],
  "size": 50
}
```

**Analysis Notes:**
- `syscheck.event: added` = new authorized_keys file (new user compromised)
- `syscheck.event: modified` = key added to existing file
- sha256_before → sha256_after = proof of modification for IR report
- size increase = new key line appended

---

## HUNT-5: Kerberoasting (RC4 Service Ticket Requests)
**MITRE:** T1558.003  
**Hypothesis:** Attacker requesting Kerberos service tickets for offline cracking.  
**Log Source:** Windows Security EID 4769

```json
GET wazuh-alerts-4.x-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "data.win.system.eventID": "4769" }},
        { "match": { "data.win.eventdata.ticketEncryptionType": "0x17" }}
      ],
      "must_not": [
        { "wildcard": { "data.win.eventdata.serviceAccount": "*$" }}
      ],
      "filter": [{ "range": { "timestamp": { "gte": "now-1h" }}}]
    }
  },
  "aggs": {
    "requesting_accounts": {
      "terms": { "field": "data.win.eventdata.subjectUserName", "size": 20 },
      "aggs": {
        "target_spns": {
          "terms": { "field": "data.win.eventdata.serviceName", "size": 50 }
        },
        "source_ips": {
          "terms": { "field": "data.win.eventdata.ipAddress", "size": 10 }
        }
      }
    }
  },
  "size": 20
}
```

**Analysis Notes:**
- 0x17 = RC4-HMAC encryption. Modern AD uses AES (0x12/0x11). RC4 request = attacker downgrading for crackability.
- `must_not serviceName ends with $` = excludes machine accounts (legit)
- One user requesting many SPNs in short window = bulk enumeration
- Correlate requesting IP with Sysmon EID 1 to find the attacking process

---

## HUNT-6: Webshell / RCE — Web Process Spawning Shell
**MITRE:** T1059.004, T1505.003  
**Hypothesis:** Webshell or RCE executing system commands via web process.  
**Log Source:** Auditd EXECVE (Linux)

```json
GET wazuh-alerts-4.x-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "rule.groups": "audit_command" }},
        { "regexp": {
            "data.audit.command": ".*(bash|sh|dash|python3?|perl|ruby|nc|ncat|netcat|socat).*"
        }}
      ],
      "should": [
        { "regexp": { "data.audit.exe": ".*(apache2|nginx|httpd|php|php-fpm|tomcat|java|node).*" }}
      ],
      "minimum_should_match": 0,
      "filter": [{ "range": { "timestamp": { "gte": "now-24h" }}}]
    }
  },
  "_source": [
    "timestamp","agent.name","data.audit.exe","data.audit.command",
    "data.audit.pid","data.audit.ppid","data.audit.auid","data.audit.key",
    "data.audit.cwd"
  ],
  "sort": [{ "timestamp": "desc" }],
  "size": 50
}
```

**Analysis Notes:**
- Web process (apache, nginx, php) directly in `data.audit.exe` = confirmed webshell/RCE
- Shell in data.audit.command where auid=-1 = no interactive login session = automated execution
- data.audit.cwd in /var/www/ + shell execution = classic PHP webshell indicator
- Correlate pid/ppid for full process chain reconstruction

---

## HUNT-7: DNS Exfiltration / DGA Detection
**MITRE:** T1071.004, T1568.002  
**Hypothesis:** Data exfiltration via DNS TXT records or DGA C2 domains.  
**Log Source:** Sysmon EID 22 (DnsQuery)

```json
GET wazuh-alerts-4.x-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "rule.groups": "sysmon_event22" }},
        { "script": {
            "script": {
              "source": "doc['data.win.eventdata.queryName'].size() > 0 && doc['data.win.eventdata.queryName'].value.length() > 40",
              "lang": "painless"
            }
        }}
      ],
      "must_not": [
        { "wildcard": { "data.win.eventdata.queryName": "*.microsoft.com" }},
        { "wildcard": { "data.win.eventdata.queryName": "*.windows.com" }},
        { "wildcard": { "data.win.eventdata.queryName": "*.amazonaws.com" }},
        { "wildcard": { "data.win.eventdata.queryName": "*.cloudflare.com" }}
      ],
      "filter": [{ "range": { "timestamp": { "gte": "now-6h" }}}]
    }
  },
  "_source": [
    "timestamp","agent.name","data.win.eventdata.queryName",
    "data.win.eventdata.image","data.win.eventdata.queryResults"
  ],
  "sort": [{ "timestamp": "desc" }],
  "size": 100
}
```

**Analysis Notes:**
- Query name length > 40 chars = possible DGA or DNS tunnel subdomain
- High entropy in query names = DGA (random character distribution)
- Same query repeated every N seconds = beaconing via DNS
- TXT record queries from non-DNS-tool processes = data exfil attempt
