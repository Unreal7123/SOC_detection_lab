#!/bin/bash
# scripts/opensearch-setup.sh
# Applies ILM policy, index template, and RBAC roles to OpenSearch
#
# PREREQUISITES:
#   - OpenSearch running at 10.0.0.20:9200
#   - rootCA.pem in pki/ directory
#   - OS_ADMIN_PASS environment variable set
#
# USAGE:
#   export OS_ADMIN_PASS="your_admin_password"
#   chmod +x scripts/opensearch-setup.sh
#   ./scripts/opensearch-setup.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "${SCRIPT_DIR}")"

OS_HOST="${OS_HOST:-10.0.0.20}"
OS_PORT="${OS_PORT:-9200}"
OS_URL="https://${OS_HOST}:${OS_PORT}"
OS_USER="${OS_USER:-admin}"
OS_PASS="${OS_ADMIN_PASS:?ERROR: Set OS_ADMIN_PASS environment variable}"
CA_CERT="${REPO_ROOT}/pki/rootCA.pem"
CURL_OPTS="--cacert ${CA_CERT} -u ${OS_USER}:${OS_PASS} -s -w '\n%{http_code}'"

echo "============================================="
echo " OpenSearch Lab Setup"
echo " Target: ${OS_URL}"
echo "============================================="

check_http() {
    local RESPONSE=$1
    local CODE=$(echo "${RESPONSE}" | tail -1)
    local BODY=$(echo "${RESPONSE}" | head -n -1)
    if [[ "${CODE}" =~ ^2 ]]; then
        echo "  ✅ HTTP ${CODE}"
    else
        echo "  ❌ HTTP ${CODE}: ${BODY}"
        return 1
    fi
}

# ============================================================
# STEP 1: HEALTH CHECK
# ============================================================
echo ""
echo "[1/5] Checking OpenSearch cluster health..."
HEALTH=$(curl ${CURL_OPTS} "${OS_URL}/_cluster/health" 2>/dev/null)
CODE=$(echo "${HEALTH}" | tail -1)
STATUS=$(echo "${HEALTH}" | head -n -1 | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('status','unknown'))" 2>/dev/null || echo "unknown")
echo "  Cluster status: ${STATUS} (HTTP ${CODE})"
if [[ "${STATUS}" == "red" ]]; then
    echo "  ❌ Cluster is RED. Fix before proceeding."
    exit 1
fi

# ============================================================
# STEP 2: ILM POLICY
# ============================================================
echo ""
echo "[2/5] Applying ILM lifecycle policy..."
RESP=$(curl ${CURL_OPTS} \
    -X PUT "${OS_URL}/_plugins/_ism/policies/wazuh-alerts-policy" \
    -H "Content-Type: application/json" \
    -d @"${REPO_ROOT}/opensearch/ilm-policy.json" 2>/dev/null)
check_http "${RESP}"

# ============================================================
# STEP 3: INDEX TEMPLATE
# ============================================================
echo ""
echo "[3/5] Applying index template with MITRE field mappings..."
RESP=$(curl ${CURL_OPTS} \
    -X PUT "${OS_URL}/_index_template/wazuh-alerts-template" \
    -H "Content-Type: application/json" \
    -d @"${REPO_ROOT}/opensearch/index-template.json" 2>/dev/null)
check_http "${RESP}"

# ============================================================
# STEP 4: RBAC ROLES
# ============================================================
echo ""
echo "[4/5] Creating RBAC roles..."

# SOC Analyst — read-only
echo "  Creating soc_analyst role (read-only)..."
RESP=$(curl ${CURL_OPTS} \
    -X PUT "${OS_URL}/_plugins/_security/api/roles/soc_analyst" \
    -H "Content-Type: application/json" \
    -d @"${REPO_ROOT}/opensearch/rbac/soc-analyst-role.json" 2>/dev/null)
check_http "${RESP}"

# Filebeat — write-only ingest
echo "  Creating wazuh_filebeat role (write-only)..."
RESP=$(curl ${CURL_OPTS} \
    -X PUT "${OS_URL}/_plugins/_security/api/roles/wazuh_filebeat" \
    -H "Content-Type: application/json" \
    -d @"${REPO_ROOT}/opensearch/rbac/filebeat-role.json" 2>/dev/null)
check_http "${RESP}"

# ============================================================
# STEP 5: APPLY ILM TO EXISTING INDICES
# ============================================================
echo ""
echo "[5/5] Attaching ILM policy to existing indices..."
RESP=$(curl ${CURL_OPTS} \
    -X PUT "${OS_URL}/wazuh-alerts-4.x-*/_settings" \
    -H "Content-Type: application/json" \
    -d '{
      "index": {
        "plugins.index_state_management.policy_id": "wazuh-alerts-policy"
      }
    }' 2>/dev/null)
check_http "${RESP}"

# ============================================================
# SUMMARY
# ============================================================
echo ""
echo "============================================="
echo " OPENSEARCH SETUP COMPLETE"
echo "============================================="
echo ""
echo " Verify with:"
echo "   curl -k -u admin:\${OS_ADMIN_PASS} ${OS_URL}/_plugins/_ism/policies/wazuh-alerts-policy"
echo "   curl -k -u admin:\${OS_ADMIN_PASS} ${OS_URL}/_index_template/wazuh-alerts-template"
echo "   curl -k -u admin:\${OS_ADMIN_PASS} ${OS_URL}/_plugins/_security/api/roles/soc_analyst"
echo "============================================="
