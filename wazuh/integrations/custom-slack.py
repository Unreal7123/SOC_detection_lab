#!/usr/bin/env python3
# /var/ossec/integrations/custom-slack.py
# Wazuh → Slack/Teams webhook alert integration
#
# DEPLOYMENT:
#   cp custom-slack.py /var/ossec/integrations/
#   chmod 750 /var/ossec/integrations/custom-slack.py
#   chown root:ossec /var/ossec/integrations/custom-slack.py
#
# CONFIGURE in ossec.conf:
#   <integration>
#     <name>custom-slack</name>
#     <hook_url>https://hooks.slack.com/services/YOUR/WEBHOOK</hook_url>
#     <level>12</level>
#     <alert_format>json</alert_format>
#   </integration>

import sys
import json
import urllib.request
import urllib.parse
from datetime import datetime, timezone

# ============================================================
# WAZUH PASSES ARGUMENTS POSITIONALLY:
# sys.argv[1] = alert file path (JSON)
# sys.argv[2] = API key (unused for webhook)
# sys.argv[3] = webhook URL (from hook_url in ossec.conf)
# ============================================================

def main():
    if len(sys.argv) < 4:
        print(f"Usage: {sys.argv[0]} <alert_file> <api_key> <webhook_url>", file=sys.stderr)
        sys.exit(1)

    alert_file  = sys.argv[1]
    webhook_url = sys.argv[3]

    # Read alert JSON
    try:
        with open(alert_file, 'r') as f:
            alert = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"ERROR reading alert file: {e}", file=sys.stderr)
        sys.exit(1)

    rule      = alert.get("rule", {})
    agent     = alert.get("agent", {})
    level     = rule.get("level", 0)

    # Only notify on high/critical alerts
    # WHY level 12+: Levels 0-11 = informational/medium.
    #     Paging on level 5 = analyst fatigue = missed critical alerts.
    if level < 12:
        sys.exit(0)

    # Extract fields
    mitre_ids   = rule.get("mitre", {}).get("id", [])
    mitre_str   = ", ".join(mitre_ids) if mitre_ids else "No MITRE mapping"
    tactics     = rule.get("mitre", {}).get("tactic", [])
    tactic_str  = ", ".join(tactics) if tactics else "Unknown"
    groups      = ", ".join(rule.get("groups", []))
    timestamp   = alert.get("timestamp", datetime.now(timezone.utc).isoformat())
    agent_name  = agent.get("name", "Unknown")
    agent_ip    = agent.get("ip", "Unknown")
    rule_id     = rule.get("id", "Unknown")
    description = rule.get("description", "No description")

    # Deep-link to OpenSearch Dashboards for the specific rule
    # Update the base URL if your Dashboards runs on a different host/port
    dashboard_base = "https://10.0.0.21:5601"
    kql_query = urllib.parse.quote(f'rule.id:"{rule_id}"')
    dashboard_url  = (
        f"{dashboard_base}/app/discover#/"
        f"?_g=(time:(from:now-15m,to:now))"
        f"&_a=(query:(language:kuery,query:'{kql_query}'))"
    )

    # Color coding by severity
    # WHY: Visual triage — analysts see red = drop everything, orange = handle next
    if level >= 15:
        color = "#8B0000"  # Dark red — maximum severity
        emoji = "🚨🚨🚨"
    elif level >= 14:
        color = "#FF0000"  # Red — critical
        emoji = "🚨"
    elif level >= 12:
        color = "#FF8C00"  # Orange — high
        emoji = "⚠️"
    else:
        color = "#FFD700"  # Yellow — medium (shouldn't reach here given level check)
        emoji = "ℹ️"

    # Build Slack message payload
    payload = {
        "attachments": [
            {
                "color": color,
                "title": f"{emoji} [{mitre_str}] {description}",
                "title_link": dashboard_url,
                "fields": [
                    {
                        "title": "Agent",
                        "value": f"`{agent_name}` ({agent_ip})",
                        "short": True
                    },
                    {
                        "title": "Severity",
                        "value": f"Level {level} | Rule {rule_id}",
                        "short": True
                    },
                    {
                        "title": "Timestamp (UTC)",
                        "value": timestamp,
                        "short": True
                    },
                    {
                        "title": "MITRE Tactic",
                        "value": tactic_str,
                        "short": True
                    },
                    {
                        "title": "Rule Groups",
                        "value": groups if groups else "None",
                        "short": False
                    }
                ],
                "actions": [
                    {
                        "type": "button",
                        "text": "🔍 Investigate in Dashboards",
                        "url": dashboard_url,
                        "style": "primary" if level >= 14 else "default"
                    }
                ],
                "footer": "Wazuh Detection Lab | SOC Alert",
                "footer_icon": "https://wazuh.com/favicon.ico",
                "ts": int(datetime.now(timezone.utc).timestamp())
            }
        ]
    }

    # Send to webhook
    try:
        req_data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            webhook_url,
            data=req_data,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status not in (200, 201):
                print(f"WARNING: Webhook returned HTTP {resp.status}", file=sys.stderr)
    except urllib.error.URLError as e:
        print(f"ERROR sending webhook: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
