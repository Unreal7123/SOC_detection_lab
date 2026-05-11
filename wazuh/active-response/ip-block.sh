#!/bin/bash
# /var/ossec/active-response/bin/ip-block.sh
# Active Response: IP-based blocking with auto-unblock and whitelist
#
# MITRE: T1562.001 countermeasure (we're the defender here)
# Triggers: Rule 100008 (SSH Brute Force)
# Owner: SOC Detection Engineering
#
# DEPLOYMENT:
#   cp ip-block.sh /var/ossec/active-response/bin/
#   chmod 750 /var/ossec/active-response/bin/ip-block.sh
#   chown root:ossec /var/ossec/active-response/bin/ip-block.sh

set -euo pipefail

# ============================================================
# ARGUMENTS — Wazuh passes these positionally
# ============================================================
ACTION=$1          # "add" (block) or "delete" (unblock)
USER=$2            # Triggering username (often "-" for network events)
IP=$3              # Source IP from alert
ALERT_ID=${4:-"unknown"}   # Wazuh alert ID for audit correlation
RULE_ID=${5:-"unknown"}    # Rule that triggered this AR

# ============================================================
# CONFIGURATION
# ============================================================
LOG_FILE="/var/ossec/logs/active-response.log"
BLOCKED_FILE="/var/ossec/tmp/blocked-ips.txt"
BLOCK_TIMEOUT=3600  # Auto-unblock after 1 hour (seconds)

# WHITELIST — IPs that must NEVER be blocked
# WHY: Blocking Wazuh Manager cuts AR feedback loop.
#      Blocking management host locks out the SOC.
#      Edit this list for your environment.
WHITELIST=(
    "10.0.0.1"    # Management workstation / hypervisor host
    "10.0.0.10"   # Wazuh Manager — NEVER block (breaks AR channel)
    "10.0.0.20"   # OpenSearch — NEVER block
    "10.0.0.21"   # OpenSearch Dashboards — NEVER block
    "127.0.0.1"   # Localhost
    "::1"         # IPv6 localhost
)

# ============================================================
# LOGGING FUNCTION
# ============================================================
log() {
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [AR:ip-block] ACTION=${ACTION} IP=${IP} RULE=${RULE_ID} ALERT=${ALERT_ID} $*" \
        | tee -a "${LOG_FILE}"
}

# ============================================================
# ENSURE LOG DIRECTORY EXISTS
# ============================================================
mkdir -p "$(dirname "${LOG_FILE}")"
mkdir -p "$(dirname "${BLOCKED_FILE}")"
touch "${BLOCKED_FILE}"

# ============================================================
# WHITELIST CHECK — MUST RUN FIRST
# WHY: An error in the rule that triggers AR could attempt to
#      block the Manager itself. The whitelist is the safety net.
# ============================================================
for safe_ip in "${WHITELIST[@]}"; do
    if [[ "${IP}" == "${safe_ip}" ]]; then
        log "SKIPPED — IP ${IP} is in whitelist. No action taken."
        exit 0
    fi
done

# ============================================================
# INPUT VALIDATION
# WHY: Malformed IPs from a spoofed Wazuh alert could cause
#      unexpected iptables behavior. Validate before touching firewall.
# ============================================================
if ! [[ "${IP}" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    log "ERROR — Invalid IPv4 format: '${IP}'. Refusing to proceed."
    exit 1
fi

# Validate each octet is 0-255
IFS='.' read -r -a OCTETS <<< "${IP}"
for OCTET in "${OCTETS[@]}"; do
    if [[ "${OCTET}" -lt 0 ]] || [[ "${OCTET}" -gt 255 ]]; then
        log "ERROR — IP octet out of range: ${OCTET}. Refusing to proceed."
        exit 1
    fi
done

# ============================================================
# MAIN LOGIC
# ============================================================
case "${ACTION}" in

    "add")
        # Check if already blocked (idempotent)
        if iptables -C INPUT -s "${IP}" -j DROP 2>/dev/null; then
            log "ALREADY_BLOCKED — iptables rule already exists for ${IP}."
            exit 0
        fi

        # Block inbound connections from attacker
        iptables -I INPUT  1 -s "${IP}" -j DROP
        # Block outbound (potential C2 callback from compromised host)
        iptables -I OUTPUT 1 -d "${IP}" -j DROP
        # WHY both directions:
        #   INPUT  = attacker cannot send more attacks
        #   OUTPUT = if host was compromised, C2 callback is cut off

        # Log the block with metadata for SOC audit trail
        echo "${IP}|$(date -u +%s)|${RULE_ID}|${ALERT_ID}|${USER}" \
            >> "${BLOCKED_FILE}"

        log "BLOCKED — iptables DROP added for ${IP}. Auto-unblock in ${BLOCK_TIMEOUT}s."

        # ------------------------------------------------
        # AUTO-UNBLOCK — Background subshell with timer
        # WHY: Permanent blocks from FPs accumulate over time
        #      and cause legitimate lockouts. 1-hour auto-unblock
        #      forces analyst review before extending block.
        # ------------------------------------------------
        (
            sleep "${BLOCK_TIMEOUT}"
            iptables -D INPUT  -s "${IP}" -j DROP 2>/dev/null || true
            iptables -D OUTPUT -d "${IP}" -j DROP 2>/dev/null || true
            # Remove from blocked-ips tracking file
            sed -i "/^${IP}|/d" "${BLOCKED_FILE}" 2>/dev/null || true
            echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) [AR:ip-block] AUTO-UNBLOCK ${IP} after ${BLOCK_TIMEOUT}s timeout." \
                >> "${LOG_FILE}"
        ) &

        # Disown the subshell so it survives script exit
        disown
        ;;

    "delete")
        iptables -D INPUT  -s "${IP}" -j DROP 2>/dev/null || true
        iptables -D OUTPUT -d "${IP}" -j DROP 2>/dev/null || true
        sed -i "/^${IP}|/d" "${BLOCKED_FILE}" 2>/dev/null || true
        log "UNBLOCKED — Manual delete of iptables rules for ${IP}."
        ;;

    *)
        log "ERROR — Unknown action: '${ACTION}'. Expected 'add' or 'delete'."
        exit 1
        ;;
esac

exit 0
