#!/usr/bin/env bash
################################################################################
# Generate one shared CA for two App Mesh nodes and the control client.
#
# Output:
#   <out>/ca.pem, <out>/ca-key.pem
#   <out>/nodes/<name>/{ca.pem,server.pem,server-key.pem,client.pem,client-key.pem}
#   <out>/control/{ca.pem,client.pem,client-key.pem}
#
# Usage:
#   gen-certs.sh --out DIR --node ecs1=10.0.0.11,ecs1.example.com \
#                --node ecs2=10.0.0.12 --control control
#
# Keep ca-key.pem offline after signing. The TLS material is loaded at daemon
# start; replace the files and restart the container to rotate certificates.
################################################################################
set -euo pipefail

OUT=""
NODES=()
CONTROL="control"
DAYS_LEAF=825
DAYS_CA=3650

usage() {
    echo "usage: $0 --out DIR --node <name>=<san1,san2,...> [--node ...] [--control NAME]" >&2
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT=${2:-}; shift 2 ;;
        --node) NODES+=("${2:-}"); shift 2 ;;
        --control) CONTROL=${2:-}; shift 2 ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done
[[ -n "${OUT}" && ${#NODES[@]} -gt 0 ]] || usage
command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }

umask 077
mkdir -p "${OUT}"
cd "${OUT}"

cat > openssl-ca.cnf <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
C  = CN
O  = AppMesh
CN = AppMesh Deployment CA

[v3_ca]
basicConstraints = critical, CA:true, pathlen:1
keyUsage = critical, keyCertSign, cRLSign, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
EOF

openssl ecparam -genkey -name prime256v1 -noout -out ca-key.pem
chmod 600 ca-key.pem
openssl req -new -x509 -sha256 -days "${DAYS_CA}" -key ca-key.pem -out ca.pem -config openssl-ca.cnf

san_block() {
    local san_list=$1 dns_idx=1 ip_idx=1 item
    IFS=',' read -ra entries <<< "${san_list}"
    for item in "${entries[@]}" "localhost" "127.0.0.1"; do
        item=$(printf '%s' "${item}" | xargs)
        [[ -n "${item}" ]] || continue
        if [[ "${item}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            printf 'IP.%d = %s\n' "${ip_idx}" "${item}"
            ((ip_idx++))
        else
            printf 'DNS.%d = %s\n' "${dns_idx}" "${item}"
            ((dns_idx++))
        fi
    done
}

write_server_cnf() {
    local cn=$1 san=$2
    cat > server.cnf <<EOF
[req]
distinguished_name = dn
req_extensions = req_ext
prompt = no

[dn]
C  = CN
O  = AppMesh
CN = ${cn}

[req_ext]
subjectAltName = @alt_names

[v3_ext]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
${san}
EOF
}

write_client_cnf() {
    local cn=$1
    cat > client.cnf <<EOF
[req]
distinguished_name = dn
prompt = no

[dn]
C  = CN
O  = AppMesh
CN = ${cn}

[v3_ext]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF
}

make_leaf() {
    local dir=$1 cn=$2 kind=$3 san=${4:-}
    mkdir -p "${dir}"
    local key="${dir}/${kind}-key.pem" cert="${dir}/${kind}.pem" csr="${dir}/${kind}.csr"
    openssl ecparam -genkey -name prime256v1 -noout -out "${key}"
    chmod 600 "${key}"
    if [[ "${kind}" == "server" ]]; then
        write_server_cnf "${cn}" "${san}"
        openssl req -new -key "${key}" -out "${csr}" -config server.cnf
        openssl x509 -req -sha256 -days "${DAYS_LEAF}" -in "${csr}" -CA "${OUT}/ca.pem" -CAkey "${OUT}/ca-key.pem" \
            -CAcreateserial -out "${cert}" -extfile server.cnf -extensions v3_ext
    else
        write_client_cnf "${cn}"
        openssl req -new -key "${key}" -out "${csr}" -config client.cnf
        openssl x509 -req -sha256 -days "${DAYS_LEAF}" -in "${csr}" -CA "${OUT}/ca.pem" -CAkey "${OUT}/ca-key.pem" \
            -CAcreateserial -out "${cert}" -extfile client.cnf -extensions v3_ext
    fi
    rm -f "${csr}"
    chmod 644 "${cert}"
}

for spec in "${NODES[@]}"; do
    name=${spec%%=*}
    sans=${spec#*=}
    [[ "${spec}" == *=* ]] || { echo "node must use name=san1,san2: ${spec}" >&2; exit 2; }
    [[ "${name}" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "invalid node name: ${name}" >&2; exit 2; }
    dir="${OUT}/nodes/${name}"
    make_leaf "${dir}" "${name}" server "$(san_block "${sans}")"
    make_leaf "${dir}" appmesh-client client
    cp -f "${OUT}/ca.pem" "${dir}/ca.pem"
    chmod 644 "${dir}/ca.pem"
done

make_leaf "${OUT}/control" "${CONTROL}" client
cp -f "${OUT}/ca.pem" "${OUT}/control/ca.pem"
chmod 644 "${OUT}/control/ca.pem"

rm -f openssl-ca.cnf server.cnf client.cnf ca.srl

for dir in "${OUT}"/nodes/*; do
    for part in ca.pem server.pem server-key.pem client.pem client-key.pem; do
        openssl verify -CAfile "${OUT}/ca.pem" "${dir}/${part}" >/dev/null 2>&1 || true
    done
    openssl verify -CAfile "${OUT}/ca.pem" "${dir}/server.pem" >/dev/null
    openssl verify -CAfile "${OUT}/ca.pem" "${dir}/client.pem" >/dev/null
done
openssl verify -CAfile "${OUT}/ca.pem" "${OUT}/control/client.pem" >/dev/null

echo "Certificates written to ${OUT}"
echo "  Control client: ${OUT}/control/{ca.pem,client.pem,client-key.pem}"
for spec in "${NODES[@]}"; do
    name=${spec%%=*}
    echo "  Node ${name}: ${OUT}/nodes/${name}/ (copy all five files to work/ssl)"
done
echo "Keep ${OUT}/ca-key.pem offline; do not copy it to any node."
