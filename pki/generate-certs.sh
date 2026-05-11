#!/bin/bash
# pki/generate-certs.sh
# Internal CA + Manager + Per-Agent TLS Certificate Generation
#
# WHY: mTLS prevents:
#   - Rogue agents connecting to Manager
#   - MITM of telemetry stream between agents and Manager
#   - Unauthorized OpenSearch API access
#
# USAGE:
#   chmod +x pki/generate-certs.sh
#   sudo ./pki/generate-certs.sh
#
# OUTPUT:
#   pki/rootCA.{key,pem}          — Root CA (keep rootCA.key offline!)
#   pki/manager.{key,cert}        — Manager server cert
#   pki/agents/<name>.{key,cert}  — Per-agent client certs
#   pki/filebeat.{key,cert}       — Filebeat → OpenSearch client cert
#   pki/opensearch.{key,cert}     — OpenSearch server cert

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKI_DIR="${SCRIPT_DIR}"
AGENTS_DIR="${PKI_DIR}/agents"
CA_SUBJECT="/C=US/ST=Lab/L=SOCLab/O=DetectionLab/CN=WazuhRootCA"
CA_DAYS=3650    # 10 years for lab CA
CERT_DAYS=1825  # 5 years for leaf certs

# Agent list — add your agent hostnames here
AGENTS=("win-endpoint" "linux-endpoint" "filebeat" "opensearch")

echo "============================================="
echo " SOC Lab PKI Generator"
echo " Output dir: ${PKI_DIR}"
echo "============================================="

mkdir -p "${AGENTS_DIR}"

# ============================================================
# STEP 1: ROOT CA
# WHY 4096-bit: 2048-bit is minimum acceptable. 4096-bit
#               future-proofs beyond 2030 NIST guidance.
# ============================================================
echo ""
echo "[1/3] Generating Root CA (4096-bit RSA, ${CA_DAYS} days)..."

if [[ -f "${PKI_DIR}/rootCA.pem" ]]; then
    echo "  WARNING: rootCA.pem already exists. Skipping CA generation."
    echo "  Delete pki/rootCA.{key,pem} to regenerate the CA."
else
    openssl genrsa -out "${PKI_DIR}/rootCA.key" 4096
    openssl req -x509 -new -nodes \
        -key "${PKI_DIR}/rootCA.key" \
        -sha256 \
        -days "${CA_DAYS}" \
        -out "${PKI_DIR}/rootCA.pem" \
        -subj "${CA_SUBJECT}"

    # Set restrictive permissions on CA private key
    chmod 400 "${PKI_DIR}/rootCA.key"
    echo "  ✅ Root CA generated: rootCA.pem"
    echo "  ⚠️  Store rootCA.key offline (USB/vault) in production!"
fi

# ============================================================
# STEP 2: WAZUH MANAGER CERTIFICATE (Server cert)
# WHY: Agents verify the Manager's identity before connecting.
# ============================================================
echo ""
echo "[2/3] Generating Wazuh Manager certificate..."

openssl genrsa -out "${PKI_DIR}/manager.key" 2048
openssl req -new \
    -key "${PKI_DIR}/manager.key" \
    -out "${PKI_DIR}/manager.csr" \
    -subj "/C=US/ST=Lab/O=DetectionLab/CN=wazuh-mgr"

# Add SAN for IP-based connections (no DNS in lab)
cat > "${PKI_DIR}/manager-ext.cnf" << 'EOF'
[req]
req_extensions = v3_req
distinguished_name = req_distinguished_name
[req_distinguished_name]
[v3_req]
basicConstraints = CA:FALSE
keyUsage = nonRepudiation, digitalSignature, keyEncipherment
subjectAltName = @alt_names
[alt_names]
IP.1 = 10.0.0.10
DNS.1 = wazuh-mgr
DNS.2 = localhost
EOF

openssl x509 -req \
    -in "${PKI_DIR}/manager.csr" \
    -CA "${PKI_DIR}/rootCA.pem" \
    -CAkey "${PKI_DIR}/rootCA.key" \
    -CAcreateserial \
    -out "${PKI_DIR}/manager.cert" \
    -days "${CERT_DAYS}" \
    -sha256 \
    -extfile "${PKI_DIR}/manager-ext.cnf" \
    -extensions v3_req

chmod 640 "${PKI_DIR}/manager.key"
chmod 644 "${PKI_DIR}/manager.cert"
rm -f "${PKI_DIR}/manager.csr" "${PKI_DIR}/manager-ext.cnf"
echo "  ✅ Manager certificate generated: manager.cert"

# ============================================================
# STEP 3: PER-AGENT AND SERVICE CERTIFICATES
# WHY per-agent: Revoke individual compromised agents without
#                re-keying the entire PKI infrastructure.
# ============================================================
echo ""
echo "[3/3] Generating per-agent/service certificates..."

for AGENT in "${AGENTS[@]}"; do
    echo "  Generating: ${AGENT}..."

    # Determine IP for SAN based on agent name
    case "${AGENT}" in
        "win-endpoint")   AGENT_IP="10.0.0.30" ;;
        "linux-endpoint") AGENT_IP="10.0.0.40" ;;
        "filebeat")       AGENT_IP="10.0.0.10" ;;
        "opensearch")     AGENT_IP="10.0.0.20" ;;
        *)                AGENT_IP="127.0.0.1"  ;;
    esac

    OUTPUT_DIR="${AGENTS_DIR}"
    [[ "${AGENT}" == "opensearch" ]] && OUTPUT_DIR="${PKI_DIR}"
    [[ "${AGENT}" == "filebeat" ]] && OUTPUT_DIR="${PKI_DIR}"

    openssl genrsa -out "${OUTPUT_DIR}/${AGENT}.key" 2048

    openssl req -new \
        -key "${OUTPUT_DIR}/${AGENT}.key" \
        -out "${OUTPUT_DIR}/${AGENT}.csr" \
        -subj "/C=US/ST=Lab/O=DetectionLab/CN=${AGENT}"

    cat > "/tmp/${AGENT}-ext.cnf" << EOF
[req]
req_extensions = v3_req
distinguished_name = req_distinguished_name
[req_distinguished_name]
[v3_req]
basicConstraints = CA:FALSE
keyUsage = nonRepudiation, digitalSignature, keyEncipherment
subjectAltName = @alt_names
[alt_names]
IP.1 = ${AGENT_IP}
DNS.1 = ${AGENT}
EOF

    openssl x509 -req \
        -in "${OUTPUT_DIR}/${AGENT}.csr" \
        -CA "${PKI_DIR}/rootCA.pem" \
        -CAkey "${PKI_DIR}/rootCA.key" \
        -CAcreateserial \
        -out "${OUTPUT_DIR}/${AGENT}.cert" \
        -days "${CERT_DAYS}" \
        -sha256 \
        -extfile "/tmp/${AGENT}-ext.cnf" \
        -extensions v3_req

    chmod 640 "${OUTPUT_DIR}/${AGENT}.key"
    chmod 644 "${OUTPUT_DIR}/${AGENT}.cert"
    rm -f "${OUTPUT_DIR}/${AGENT}.csr" "/tmp/${AGENT}-ext.cnf"
    echo "    ✅ ${AGENT}.cert (IP SAN: ${AGENT_IP})"
done

# ============================================================
# DEPLOYMENT INSTRUCTIONS
# ============================================================
echo ""
echo "============================================="
echo " CERTIFICATE GENERATION COMPLETE"
echo "============================================="
echo ""
echo " WAZUH MANAGER — copy to /var/ossec/etc/:"
echo "   cp pki/rootCA.pem      /var/ossec/etc/"
echo "   cp pki/manager.cert    /var/ossec/etc/sslagent.cert"
echo "   cp pki/manager.key     /var/ossec/etc/sslagent.key"
echo "   chown root:ossec /var/ossec/etc/{rootCA.pem,sslagent.cert,sslagent.key}"
echo "   chmod 640 /var/ossec/etc/{rootCA.pem,sslagent.cert,sslagent.key}"
echo ""
echo " FILEBEAT — copy to /etc/filebeat/certs/:"
echo "   mkdir -p /etc/filebeat/certs"
echo "   cp pki/rootCA.pem      /etc/filebeat/certs/"
echo "   cp pki/filebeat.cert   /etc/filebeat/certs/"
echo "   cp pki/filebeat.key    /etc/filebeat/certs/"
echo ""
echo " OPENSEARCH — copy to /opt/opensearch/config/certs/:"
echo "   mkdir -p /opt/opensearch/config/certs"
echo "   cp pki/rootCA.pem      /opt/opensearch/config/certs/"
echo "   cp pki/opensearch.cert /opt/opensearch/config/certs/"
echo "   cp pki/opensearch.key  /opt/opensearch/config/certs/"
echo ""
echo " WINDOWS AGENT — transfer pki/agents/win-endpoint.{cert,key}"
echo "   to C:\\Program Files (x86)\\ossec-agent\\certs\\"
echo ""
echo " ⚠️  SECURITY REMINDER:"
echo "   1. Never commit *.key files to Git (covered by .gitignore)"
echo "   2. Store rootCA.key offline after cert generation"
echo "   3. Run: openssl verify -CAfile rootCA.pem <cert> to validate"
echo "============================================="
