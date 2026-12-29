#!/bin/sh
set -eu
umask 077
STATE=/vault-init-state/init.json
AUDIT_MAX_BYTES="${APPMESH_VAULT_AUDIT_MAX_BYTES:-67108864}"
AUDIT_KEEP="${APPMESH_VAULT_AUDIT_KEEP:-3}"
DONE=/vault-init-state/init.done
rm -f "$DONE"
# The official image drops to its vault user (resolve the name: the uid
# differs across image families); this sidecar runs as root, so it prepares
# the writable mounts the server needs. Idempotent no-ops when ownership
# already matches.
[ -d /vault/data ] && chown -R vault:vault /vault/data 2>/dev/null || true
[ -d /vault/audit ] && chown -R vault:vault /vault/audit 2>/dev/null || true
# Wait for the API port, not `vault status`: that exits non-zero (2) for an
# uninitialized or sealed server, so it cannot gate this wait. busybox (the
# official image) ships nc but no curl; the local base ships curl but no nc.
api_up() {
    # Pure shell parsing: busybox sed rejects several standard s||| forms.
    host=${VAULT_ADDR#*//}
    host=${host%%:*}
    port=${VAULT_ADDR##*:}
    if command -v nc >/dev/null 2>&1; then
        nc -z -w 3 "$host" "$port" 2>/dev/null
    else
        curl -s -o /dev/null --max-time 3 "$VAULT_ADDR/v1/sys/health"
    fi
}
while ! api_up; do sleep 1; done
if [ ! -f "$STATE" ]; then
    vault operator init -key-shares=1 -key-threshold=1 -format=json >"$STATE"
    chmod 600 "$STATE"
fi
KEY=$(sed -n '/"unseal_keys_b64"/{n;p}' "$STATE" | tr -d ' ",')
ROOT=$(awk -F'"' '/"root_token"/{print $4}' "$STATE")

seal_status() {
    if command -v wget >/dev/null 2>&1; then
        wget -q -T 3 -O - "$VAULT_ADDR/v1/sys/seal-status" 2>/dev/null
    else
        curl -s --max-time 3 "$VAULT_ADDR/v1/sys/seal-status"
    fi
}

unseal_until_ready() {
    while seal_status | grep -q '"sealed":true'; do
        # The key goes as an argument: `unseal -` would pass the literal "-"
        # as the key, which the server rejects as an invalid format.
        vault operator unseal "$KEY" >/dev/null
        sleep 1
    done
}

# Copytruncate, not rename: the server keeps the audit fd open; truncating in
# place preserves the inode, so no cross-container SIGHUP is needed.
rotate_audit() {
    log=/vault/audit/audit.log
    if [ ! -f "$log" ] ||
        [ "$(stat -c %s "$log" 2>/dev/null || echo 0)" -lt "$AUDIT_MAX_BYTES" ]; then
        return 0
    fi
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    cp "$log" "${log}.${stamp}"
    : >"$log"
    gzip -f "${log}.${stamp}"
    ls -1t /vault/audit/audit.log.*.gz 2>/dev/null |
        tail -n +"$((AUDIT_KEEP + 1))" | xargs -r rm -f
}
unseal_until_ready
export VAULT_TOKEN="$ROOT"

vault secrets list | grep -q 'secret/' || vault secrets enable -path=secret kv-v2
vault auth list | grep -q 'approle/' || vault auth enable approle
vault audit list | grep -q '^file/' || vault audit enable file file_path=/vault/audit/audit.log
vault secrets list | grep -q '^pki/' || vault secrets enable -path=pki pki
vault secrets tune -max-lease-ttl=87600h pki
# Roots predating the subject-bearing generation carry an empty subject, and
# strict-chain clients (macOS SecureTransport among them) reject those leaves
# outright. Existence alone cannot stay the only guard: warn loudly instead
# of silently keeping one, because re-creating the root invalidates every
# issued leaf.
if ! vault read pki/cert/ca >/dev/null 2>&1; then
    vault write pki/root/generate/internal \
        common_name="AppMesh Root CA" issuer_name=appmesh-root \
        key_type=ec key_bits=256 ttl=87600h >/dev/null
    touch "$STATE.root-subject-ok"
elif [ ! -f "$STATE.root-subject-ok" ]; then
    echo "WARNING: the existing PKI root predates the subject-bearing root (common_name=\"AppMesh Root CA\"). Strict-chain clients will reject its leaves. To migrate: 'vault secrets disable pki' and restart this sidecar (invalidates every issued leaf)." >&2
fi
# Underscore hostnames are rejected either way (Vault drops underscore SANs;
# enforce_hostnames is back at its default true), so nodes use the hyphenated
# alias and the bootstrap maps underscore names onto it.
PKI_DOMAINS="${APPMESH_PKI_ALLOWED_DOMAINS:-localhost,appmesh-master,appmesh-slave1,appmesh-slave2,appmesh-llm,appmesh-client}"
echo "PKI role appmesh-node issues for domains: ${PKI_DOMAINS}"
vault write pki/roles/appmesh-node \
    allowed_domains="${PKI_DOMAINS}" allow_bare_domains=true allow_subdomains=false \
    server_flag=true client_flag=true \
    key_type=ec key_bits=256 ttl=19800h max_ttl=19800h >/dev/null

KV_PATH="${APPMESH_REPLICATION_VAULT_KV_PATH:-appmesh/replication}"
vault policy write appmesh-replication-owner - <<HCL
path "secret/data/${KV_PATH}/*" {
    capabilities = ["create", "read", "update", "delete", "list"]
}
path "secret/metadata/${KV_PATH}" {
    capabilities = ["list"]
}
path "secret/metadata/${KV_PATH}/*" {
    capabilities = ["read", "list", "delete"]
}
path "pki/issue/appmesh-node" {
    capabilities = ["create", "update"]
}
path "sys/policies/acl/appmesh-follower-*" {
    capabilities = ["create", "read", "update", "delete"]
}
path "auth/approle/role/appmesh-follower-*" {
    capabilities = ["create", "read", "update", "delete"]
}
HCL

if [ ! -f /vault-owner/owner.vault-token ]; then
    # An explicit TTL matching the root's horizon: "-ttl=0" silently falls
    # back to the system default (32 days) and nothing renews a service
    # token, so the cluster would stop replicating a month in without this.
    # The vault.hcl max_lease_ttl (10 years, matching the root) lifts the
    # system clamp that would otherwise cut this request to 768h; a token
    # created before that config change stays clamped until re-created.
    vault token create -policy=appmesh-replication-owner -ttl=87600h \
        -display-name=appmesh-replication-owner -format=json |
        awk -F'"' '/"client_token"/{print $4; exit}' >/vault-owner/owner.vault-token
    chmod 600 /vault-owner/owner.vault-token
fi
chown 482:482 /vault-owner/owner.vault-token 2>/dev/null || true

touch "$DONE"

while true; do
    unseal_until_ready
    rotate_audit || echo "WARNING: audit log rotation failed" >&2
    sleep 10
done
