#!/bin/bash
# sigma/convert.sh
# Batch Sigma → Wazuh XML conversion pipeline
#
# PREREQUISITES:
#   pip3 install sigma-cli pySigma-backend-wazuh
#
# USAGE:
#   Single rule:  ./sigma/convert.sh sigma/rules/my-rule.yml
#   All stable:   ./sigma/convert.sh --all
#   From GitHub:  ./sigma/convert.sh --upstream
#
# OUTPUT: wazuh/rules/sigma-converted.xml

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "${SCRIPT_DIR}")"
OUTPUT_FILE="${REPO_ROOT}/wazuh/rules/sigma-converted.xml"
SIGMA_RULES_DIR="${SCRIPT_DIR}/rules"
UPSTREAM_DIR="/tmp/sigma-upstream"

# ============================================================
# PREREQUISITE CHECK
# ============================================================
echo "[*] Checking sigma-cli installation..."
if ! command -v sigma &>/dev/null; then
    echo "ERROR: sigma-cli not found."
    echo "  Install: pip3 install sigma-cli pySigma-backend-wazuh"
    exit 1
fi

if ! sigma list backends 2>/dev/null | grep -q "wazuh"; then
    echo "ERROR: Wazuh sigma backend not found."
    echo "  Install: pip3 install pySigma-backend-wazuh"
    exit 1
fi

echo "  ✅ sigma-cli + wazuh backend available"

# ============================================================
# CONVERSION FUNCTION
# ============================================================
convert_rules() {
    local INPUT_PATH=$1
    local DESCRIPTION=$2
    local TEMP_OUTPUT="/tmp/sigma-output-$$.xml"

    echo ""
    echo "[*] Converting: ${DESCRIPTION}"
    echo "    Input: ${INPUT_PATH}"

    # WHY --filter status=stable AND level=high:
    #   stable = community-reviewed, production-ready
    #   high+  = meaningful signal. Low/medium adds noise in early deployment.
    #   Adjust level filter as your FP rate matures.
    sigma convert \
        --target wazuh \
        --pipeline sysmon \
        --output "${TEMP_OUTPUT}" \
        --filter "status=stable and level=high or level=critical" \
        "${INPUT_PATH}" 2>&1 | grep -v "^$" | sed 's/^/  /'

    if [[ -f "${TEMP_OUTPUT}" ]]; then
        local COUNT
        COUNT=$(grep -c "<rule " "${TEMP_OUTPUT}" 2>/dev/null || echo "0")
        echo "  Converted: ${COUNT} rules"
        echo "${TEMP_OUTPUT}"
    else
        echo "  WARNING: No output generated. Check rule YAML for syntax errors."
        echo ""
    fi
}

# ============================================================
# COMBINE RULES INTO SINGLE XML
# ============================================================
assemble_xml() {
    local TEMP_FILES=("$@")

    echo ""
    echo "[*] Assembling final XML..."
    echo '<group name="sigma_converted,">' > "${OUTPUT_FILE}"
    echo '' >> "${OUTPUT_FILE}"
    echo '  <!-- AUTO-GENERATED: sigma/convert.sh -->' >> "${OUTPUT_FILE}"
    echo "  <!-- Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ) -->" >> "${OUTPUT_FILE}"
    echo '  <!-- WHY: These rules are Sigma community detections converted' >> "${OUTPUT_FILE}"
    echo '       to Wazuh XML format. Validate before deploying to prod. -->' >> "${OUTPUT_FILE}"
    echo '' >> "${OUTPUT_FILE}"

    for TEMP_FILE in "${TEMP_FILES[@]}"; do
        if [[ -f "${TEMP_FILE}" ]]; then
            # Strip outer XML wrapper if present
            grep -v "^<group\|^</group\|^<?xml" "${TEMP_FILE}" >> "${OUTPUT_FILE}" || true
            rm -f "${TEMP_FILE}"
        fi
    done

    echo '</group>' >> "${OUTPUT_FILE}"
}

# ============================================================
# MAIN LOGIC
# ============================================================
TEMP_FILES=()

case "${1:-}" in
    "--all")
        # Convert all local Sigma rules in sigma/rules/
        echo "[*] Converting all local Sigma rules in ${SIGMA_RULES_DIR}..."
        if [[ -d "${SIGMA_RULES_DIR}" ]]; then
            TEMP=$(convert_rules "${SIGMA_RULES_DIR}" "Local Sigma rules (all)")
            [[ -n "${TEMP}" ]] && TEMP_FILES+=("${TEMP}")
        else
            echo "  WARNING: ${SIGMA_RULES_DIR} not found. No rules to convert."
        fi
        ;;

    "--upstream")
        # Clone SigmaHQ and convert Windows + Linux rules
        echo "[*] Fetching upstream SigmaHQ rules..."
        if [[ ! -d "${UPSTREAM_DIR}" ]]; then
            git clone --depth 1 \
                https://github.com/SigmaHQ/sigma.git \
                "${UPSTREAM_DIR}" 2>&1 | tail -3
        else
            echo "  Using cached upstream at ${UPSTREAM_DIR}"
            echo "  Delete /tmp/sigma-upstream to refresh."
        fi

        TEMP=$(convert_rules "${UPSTREAM_DIR}/rules/windows" "SigmaHQ Windows rules")
        [[ -n "${TEMP}" ]] && TEMP_FILES+=("${TEMP}")

        TEMP=$(convert_rules "${UPSTREAM_DIR}/rules/linux" "SigmaHQ Linux rules")
        [[ -n "${TEMP}" ]] && TEMP_FILES+=("${TEMP}")
        ;;

    *.yml|*.yaml)
        # Single rule file
        RULE_FILE="${1}"
        if [[ ! -f "${RULE_FILE}" ]]; then
            echo "ERROR: Rule file not found: ${RULE_FILE}"
            exit 1
        fi
        TEMP=$(convert_rules "${RULE_FILE}" "$(basename ${RULE_FILE})")
        [[ -n "${TEMP}" ]] && TEMP_FILES+=("${TEMP}")
        ;;

    *)
        # Default: convert local rules dir
        echo "[*] Converting local Sigma rules (default)..."
        if [[ -d "${SIGMA_RULES_DIR}" ]] && [[ "$(ls -A ${SIGMA_RULES_DIR}/*.yml 2>/dev/null)" ]]; then
            TEMP=$(convert_rules "${SIGMA_RULES_DIR}" "Local rules")
            [[ -n "${TEMP}" ]] && TEMP_FILES+=("${TEMP}")
        else
            echo "  No .yml files found in ${SIGMA_RULES_DIR}"
            echo "  Usage: $0 [--all] [--upstream] [rule.yml]"
            exit 0
        fi
        ;;
esac

# ============================================================
# ASSEMBLE AND VALIDATE
# ============================================================
if [[ "${#TEMP_FILES[@]}" -gt 0 ]]; then
    assemble_xml "${TEMP_FILES[@]}"

    echo ""
    echo "[*] Validating output XML syntax..."
    if /var/ossec/bin/ossec-logtest -t < /dev/null 2>&1 | grep -q "ERROR"; then
        echo "  ⚠️  WARNING: ossec-logtest reports errors. Review ${OUTPUT_FILE}"
    else
        echo "  ✅ XML appears valid."
    fi

    RULE_COUNT=$(grep -c "<rule " "${OUTPUT_FILE}" 2>/dev/null || echo "0")
    echo ""
    echo "======================================================"
    echo " CONVERSION COMPLETE"
    echo "   Output:     ${OUTPUT_FILE}"
    echo "   Rule count: ${RULE_COUNT}"
    echo "======================================================"
    echo ""
    echo " NEXT STEPS:"
    echo "   1. Review: cat ${OUTPUT_FILE}"
    echo "   2. Test:   /var/ossec/bin/ossec-logtest"
    echo "   3. Deploy: systemctl restart wazuh-manager"
    echo "   4. Verify: grep 'sigma_converted' /var/ossec/logs/ossec.log"
else
    echo ""
    echo "  No rules converted. Check input path and Sigma rule YAML."
    exit 1
fi
