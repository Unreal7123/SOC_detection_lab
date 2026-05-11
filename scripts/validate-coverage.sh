#!/bin/bash
# scripts/validate-coverage.sh
# Post-simulation detection coverage validator
#
# USAGE:
#   sudo chmod +x scripts/validate-coverage.sh
#   sudo ./scripts/validate-coverage.sh
#
# Run AFTER completing the full ART simulation playbook
# (see atomic-red-team/simulation-playbook.md)
#
# EXIT CODE: 0 = all rules passed, 1 = one or more failures

set -uo pipefail

ALERTS_LOG="/var/ossec/logs/alerts/alerts.json"
PASS=0
FAIL=0
WARN=0
RESULTS=()
TIMEFRAME="${1:-3600}"  # Default: check alerts from last hour

# ============================================================
# PREREQUISITE CHECKS
# ============================================================
if [[ ! -f "${ALERTS_LOG}" ]]; then
    echo "ERROR: Alerts log not found at ${ALERTS_LOG}"
    echo "       Is Wazuh Manager running? Run: systemctl status wazuh-manager"
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "ERROR: python3 required for timestamp parsing."
    exit 1
fi

# ============================================================
# RULE CHECK FUNCTION
# ============================================================
check_rule() {
    local RULE_ID=$1
    local MITRE=$2
    local DESC=$3
    local MIN_COUNT=${4:-1}  # Minimum expected alert count

    COUNT=$(grep "\"id\":\"${RULE_ID}\"" "${ALERTS_LOG}" 2>/dev/null | \
        python3 -c "
import sys, json, time
from datetime import datetime, timezone

cutoff = time.time() - ${TIMEFRAME}
count = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        a = json.loads(line)
        ts_str = a.get('timestamp', '')
        if not ts_str:
            continue
        # Handle both formats: with and without timezone
        ts_str = ts_str.replace('Z', '+00:00')
        try:
            dt = datetime.fromisoformat(ts_str)
        except ValueError:
            # Try without timezone
            dt = datetime.fromisoformat(ts_str[:19]).replace(tzinfo=timezone.utc)
        if dt.timestamp() > cutoff:
            count += 1
    except (json.JSONDecodeError, ValueError, KeyError):
        pass
print(count)
" 2>/dev/null || echo "0")

    COUNT="${COUNT:-0}"

    if [[ "${COUNT}" -ge "${MIN_COUNT}" ]]; then
        PASS=$((PASS + 1))
        RESULTS+=("✅ PASS | Rule ${RULE_ID} | ${MITRE} | ${DESC} | ${COUNT} alerts")
    else
        FAIL=$((FAIL + 1))
        RESULTS+=("❌ FAIL | Rule ${RULE_ID} | ${MITRE} | ${DESC} | ${COUNT}/${MIN_COUNT} expected")
    fi
}

# ============================================================
# HUNT QUERY CHECK (checks for any matching alerts in field)
# ============================================================
check_field() {
    local FIELD=$1
    local VALUE=$2
    local MITRE=$3
    local DESC=$4

    COUNT=$(grep "\"${FIELD}\":\"${VALUE}\"" "${ALERTS_LOG}" 2>/dev/null | \
        wc -l || echo "0")

    if [[ "${COUNT}" -gt 0 ]]; then
        PASS=$((PASS + 1))
        RESULTS+=("✅ PASS | Field ${FIELD}=${VALUE} | ${MITRE} | ${DESC} | ${COUNT} alerts")
    else
        WARN=$((WARN + 1))
        RESULTS+=("⚠️  WARN | Field ${FIELD}=${VALUE} | ${MITRE} | ${DESC} | 0 alerts (run hunt query manually)")
    fi
}

# ============================================================
# VALIDATION CHECKS
# ============================================================
echo ""
echo "======================================================"
echo " SOC LAB — DETECTION COVERAGE VALIDATION REPORT"
echo " Time: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo " Checking alerts from last ${TIMEFRAME}s ($(( TIMEFRAME / 60 )) minutes)"
echo "======================================================"

echo ""
echo "--- CORE DETECTION RULES ---"
check_rule "100001" "T1003.001" "LSASS Memory Access"
check_rule "100002" "T1059.001" "PowerShell Encoded Command"
check_rule "100003" "T1053.005" "Scheduled Task Created"
check_rule "100004" "T1105"     "Certutil Download (LOLBIN)"
check_rule "100005" "T1566.001" "Office → Scripting Engine"
check_rule "100006" "T1003.008" "Linux /etc/shadow Read"
check_rule "100007" "T1547.006" "Kernel Module Load"
check_rule "100008" "T1110.001" "SSH Brute Force (10/60s)"

echo ""
echo "--- BUILT-IN WAZUH RULES (should fire automatically) ---"
check_rule "63103"  "T1070.001" "Windows Event Log Cleared (EID 1102)"
check_rule "5710"   "T1110.001" "SSH Auth Failure (base rule)"

echo ""
echo "--- FIM INTEGRITY CHECKS ---"
check_field "syscheck.event" "modified" "T1565.001" "File Integrity Event Detected"

echo ""
echo "--- AGENT HEALTH ---"
AGENT_STATUS=$(
    /var/ossec/bin/agent_control -l 2>/dev/null | \
    grep -c "Active" || echo "0"
)
if [[ "${AGENT_STATUS}" -ge 2 ]]; then
    PASS=$((PASS + 1))
    RESULTS+=("✅ PASS | Agent Health | N/A | Both agents reporting Active | ${AGENT_STATUS} active")
else
    FAIL=$((FAIL + 1))
    RESULTS+=("❌ FAIL | Agent Health | T1562.001 | Agents not Active | ${AGENT_STATUS}/2 expected")
fi

# ============================================================
# DISPLAY RESULTS
# ============================================================
echo ""
for result in "${RESULTS[@]}"; do
    echo "  ${result}"
done

TOTAL=$((PASS + FAIL))
COVERAGE_PCT=0
if [[ "${TOTAL}" -gt 0 ]]; then
    COVERAGE_PCT=$(echo "scale=1; ${PASS}*100/${TOTAL}" | bc)
fi

echo ""
echo "======================================================"
echo " RESULTS"
echo "   Passed:   ${PASS}"
echo "   Failed:   ${FAIL}"
echo "   Warnings: ${WARN}"
echo "   Coverage: ${COVERAGE_PCT}% (${PASS}/${TOTAL} rules validated)"
echo "======================================================"

if [[ "${FAIL}" -gt 0 ]]; then
    echo ""
    echo " REMEDIATION STEPS for failed rules:"
    echo "   1. Confirm ART simulation was executed for the failed TTP"
    echo "   2. Check /var/ossec/logs/ossec.log for decode/rule errors"
    echo "   3. Run: /var/ossec/bin/ossec-logtest to validate rule syntax"
    echo "   4. Verify agent is reporting: /var/ossec/bin/agent_control -l"
    echo "   5. Check Sysmon is running on Windows: Get-Service Sysmon64"
    echo "   6. Check Auditd rules loaded: sudo auditctl -l | grep -c key="
    echo ""
    exit 1
fi

if [[ "${COVERAGE_PCT}" == "100.0" ]]; then
    echo ""
    echo " 🎉 FULL COVERAGE ACHIEVED — Lab is interview-ready!"
fi

exit 0
