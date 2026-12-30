#!/usr/bin/env bash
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

trim() {
    local value=$1
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s' "${value}"
}

validate_ipv4() {
    local value=$1 octet octets
    [[ "${value}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS='.' read -ra octets <<< "${value}"
    [[ ${#octets[@]} -eq 4 ]] || return 1
    for octet in "${octets[@]}"; do
        if (( 10#${octet} > 255 )); then
            return 1
        fi
    done
}

count_ipv6_groups() {
    local value=$1 allow_ipv4=$2 part count=0
    IPV6_GROUPS=0
    [[ -n "${value}" ]] || return 0
    while :; do
        part=${value%%:*}
        [[ -n "${part}" ]] || return 1
        if [[ "${part}" == *.* ]]; then
            if [[ "${allow_ipv4}" != "1" || "${value}" == *:* ]] || ! validate_ipv4 "${part}"; then
                return 1
            fi
            count=$((count + 2))
        else
            [[ "${part}" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
            count=$((count + 1))
        fi
        if [[ "${value}" != *:* ]]; then
            break
        fi
        value=${value#*:}
    done
    IPV6_GROUPS=${count}
}

validate_ipv6() {
    local value=$1 left right count
    [[ "${value}" == *:* ]] || return 1
    [[ "${value}" =~ ^[0-9A-Fa-f:.]+$ ]] || return 1
    if [[ "${value}" == *:::* ]]; then
        return 1
    fi
    if [[ "${value}" == :* && "${value}" != ::* ]]; then
        return 1
    fi
    if [[ "${value}" == *: && "${value}" != *:: ]]; then
        return 1
    fi
    if [[ "${value}" == *::* ]]; then
        left=${value%%::*}
        right=${value#*::}
        if [[ "${right}" == *::* ]]; then
            return 1
        fi
        count_ipv6_groups "${left}" 0 || return 1
        count=${IPV6_GROUPS}
        count_ipv6_groups "${right}" 1 || return 1
        count=$((count + IPV6_GROUPS))
        if (( count > 7 )); then
            return 1
        fi
    else
        count_ipv6_groups "${value}" 1 || return 1
        if (( IPV6_GROUPS != 8 )); then
            return 1
        fi
    fi
}

validate_san_item() {
    local item=$1
    [[ -n "${item}" ]] || return 1
    if [[ "${item}" == *:* ]]; then
        validate_ipv6 "${item}"
        return
    fi
    if [[ "${item}" =~ ^[0-9.]+$ ]]; then
        validate_ipv4 "${item}"
        return
    fi
    [[ "${item}" =~ ^(\*\.)?[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$ ]]
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)
            [[ $# -ge 2 && -n "$2" ]] || { echo "--out requires a directory" >&2; usage; }
            OUT=$2
            shift 2
            ;;
        --node)
            [[ $# -ge 2 && -n "$2" ]] || { echo "--node requires <name>=<san1,san2,...>" >&2; usage; }
            NODES+=("$2")
            shift 2
            ;;
        --control)
            [[ $# -ge 2 && -n "$2" ]] || { echo "--control requires a name" >&2; usage; }
            CONTROL=$2
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage
            ;;
    esac
done
[[ -n "${OUT}" && ${#NODES[@]} -gt 0 ]] || usage
[[ "${CONTROL}" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "invalid control name: ${CONTROL}" >&2; exit 2; }

NODE_NAMES=()
NODE_SANS=()
for spec in "${NODES[@]}"; do
    [[ "${spec}" == *=* ]] || { echo "node must use name=san1,san2: ${spec}" >&2; exit 2; }
    name=${spec%%=*}
    sans=${spec#*=}
    # "." and ".." pass the regex but escape nodes/ (keys would land in the CA root)
    [[ "${name}" =~ ^[A-Za-z0-9._-]+$ && "${name}" != "." && "${name}" != ".." ]] || { echo "invalid node name: ${name}" >&2; exit 2; }
    normalized=""
    [[ -n "${sans//[[:space:],]/}" ]] || { echo "node must specify at least one SAN: ${spec}" >&2; exit 2; }
    IFS=',' read -ra entries <<< "${sans}"
    for item in "${entries[@]}"; do
        item=$(trim "${item}")
        [[ -n "${item}" ]] || continue
        validate_san_item "${item}" || {
            echo "invalid SAN '${item}' for node ${name}" >&2
            exit 2
        }
        normalized="${normalized:+${normalized},}${item}"
    done
    [[ -n "${normalized}" ]] || { echo "node must specify at least one SAN: ${spec}" >&2; exit 2; }
    NODE_NAMES+=("${name}")
    NODE_SANS+=("${normalized}")
done

command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }

case "${OUT}" in
    /*) ;;
    *)
        out_parent=$(dirname "${OUT}")
        out_base=$(basename "${OUT}")
        if out_parent=$(CDPATH= cd -- "${out_parent}" 2>/dev/null && pwd -P); then
            OUT="${out_parent}/${out_base}"
        else
            OUT="$(pwd -P)/${OUT}"
        fi
        ;;
esac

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
chmod 644 ca.pem

san_block() {
    local san_list=$1 dns_idx=1 ip_idx=1 item
    IFS=',' read -ra entries <<< "${san_list}"
    for item in "${entries[@]}"; do
        item=$(trim "${item}")
        [[ -n "${item}" ]] || continue
        if [[ "${item}" == *:* || "${item}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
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
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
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
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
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

for idx in "${!NODE_NAMES[@]}"; do
    name=${NODE_NAMES[$idx]}
    sans=${NODE_SANS[$idx]}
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
for idx in "${!NODE_NAMES[@]}"; do
    echo "  Node ${NODE_NAMES[$idx]}: ${OUT}/nodes/${NODE_NAMES[$idx]}/ (copy all five files to work/ssl)"
done
echo "Keep ${OUT}/ca-key.pem offline; do not copy it to any node."
