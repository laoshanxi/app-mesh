#!/usr/bin/env bash
################################################################################
# Build Script for App-Mesh Packages
################################################################################
set -euo pipefail

export PACKAGE_HOME="${CMAKE_INSTALL_PREFIX:-}"
export INSTALL_LOCATION="/opt/appmesh"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
info() { log "INFO" "$@"; }
die() { log "ERROR" "$@" && exit 1; }

[[ -z "${CMAKE_SOURCE_DIR:-}" ]] && die "CMAKE_SOURCE_DIR is not set"
[[ -z "${CMAKE_BINARY_DIR:-}" ]] && die "CMAKE_BINARY_DIR is not set"
[[ ! -d "${CMAKE_BINARY_DIR}" ]] && die "Directory ${CMAKE_BINARY_DIR} does not exist"
[[ -z "${CMAKE_INSTALL_PREFIX:-}" ]] && die "CMAKE_INSTALL_PREFIX is not set"
[[ ! -d "${PACKAGE_HOME}" ]] && die "Package root does not exist: ${PACKAGE_HOME}"

export GOARCH
GOARCH=$(go env GOARCH)

################################################################################
# Keep the bundled OpenSSL out of lib/: setup.sh registers lib/ with
# ldconfig, and on RHEL-family loaders the extra dir outranks /usr/lib64 in
# the cache, so the bundled copies hijack the distro's /usr/bin/openssl.
# The daemon reaches them through its own RUNPATH entry instead.
################################################################################
segregate_bundled_openssl() {
    local ssl_dir="${PACKAGE_HOME}/lib/openssl"
    mkdir -p "$ssl_dir"
    local lib
    shopt -s nullglob
    for lib in "${PACKAGE_HOME}"/lib/libssl.so.* "${PACKAGE_HOME}"/lib/libcrypto.so.*; do
        mv "$lib" "$ssl_dir/" && info "Segregated $(basename "$lib") into lib/openssl"
    done
    shopt -u nullglob
}

################################################################################
# Rewrite every bundled library's RUNPATH to the packaged layout. Builds bake
# host paths like /usr/local/ssl/lib, and RUNPATH is not transitive: bundled
# libraries would otherwise resolve their own libssl/libcrypto from the distro
# instead of the bundled copies in lib/openssl.
################################################################################
canonicalize_bundled_rpaths() {
    if ! command -v patchelf >/dev/null 2>&1; then
        info "Installing patchelf to rewrite bundled RUNPATHs"
        if command -v apt-get >/dev/null 2>&1; then
            apt-get update -qq && apt-get install -y -qq patchelf
        elif command -v yum >/dev/null 2>&1; then
            yum install -y -q patchelf
        fi
    fi
    command -v patchelf >/dev/null 2>&1 || die "patchelf is required to rewrite bundled RUNPATHs"
    local file
    while IFS= read -r -d '' file; do
        patchelf --set-rpath '$ORIGIN:$ORIGIN/openssl' "$file" || die "Failed to set RUNPATH on $file"
    done < <(find "${PACKAGE_HOME}/lib" -maxdepth 1 -type f -name '*.so*' -print0)
    # The segregated OpenSSL pair resolves each other inside its own directory.
    while IFS= read -r -d '' file; do
        patchelf --set-rpath '$ORIGIN' "$file" || die "Failed to set RUNPATH on $file"
    done < <(find "${PACKAGE_HOME}/lib/openssl" -maxdepth 1 -type f -name '*.so*' -print0)
    info "Canonicalized bundled RUNPATHs to the packaged layout"
}

################################################################################
# Copy the Dex server binaries into the main package. install_build_deps.sh
# installs dex/dexuser into /usr/local/bin; the passhash helper is repo-native
# (src/apps/identity) and already staged by cmake.
################################################################################
copy_dex() {
    local bin
    for bin in /usr/local/bin/dex /usr/local/bin/dexuser; do
        [[ -x "$bin" ]] || die "Dex binary not found at ${bin} (install_build_deps.sh installs it there)"
        # The packaged dex must be the fork build: upstream dex silently ignores
        # oauth2.pkce, so the appmesh- version stamp proves PKCE enforcement is real.
        if [[ "$bin" == */dex ]] && ! "$bin" version 2>/dev/null | grep -q 'appmesh-'; then
            die "Dex at ${bin} is not the fork build (no appmesh- version stamp): rebuild it with install_build_deps.sh"
        fi
        install -m 755 "$bin" "${PACKAGE_HOME}/bin/$(basename "$bin")"
        info "Copied $(basename "$bin") into the main package ($("$bin" version 2>/dev/null || echo 'version unknown'))"
    done
}

info "Packaging contents of: ${PACKAGE_HOME}"
# Clean previous artifacts
find . -maxdepth 1 -type f \( -name "*.rpm" -o -name "*.deb" \) -delete

if [[ "$OSTYPE" != "linux"* ]]; then
    die "Unsupported platform: $OSTYPE"
fi

# Dex is a mandatory content of the main package.
copy_dex
segregate_bundled_openssl
canonicalize_bundled_rpaths

    # Render nfpm config
    envsubst <"${CMAKE_SOURCE_DIR}/script/pack/nfpm.yaml" >"${CMAKE_BINARY_DIR}/nfpm_config.yaml"
    if grep -q '\${[^}]*}' "${CMAKE_BINARY_DIR}/nfpm_config.yaml"; then
        die "Variables not substituted in nfpm.yaml"
    fi

    export GLIBC_VERSION
    GLIBC_VERSION=$(ldd --version | awk 'NR==1{print $NF}')
    export GCC_VERSION
    GCC_VERSION=$(gcc -dumpversion)
    export ARCH
    ARCH=$(arch)

    info "Building DEB/RPM (GLIBC: $GLIBC_VERSION, GCC: $GCC_VERSION, ARCH: $ARCH)"
    nfpm pkg --config "${CMAKE_BINARY_DIR}/nfpm_config.yaml" --packager deb
    nfpm pkg --config "${CMAKE_BINARY_DIR}/nfpm_config.yaml" --packager rpm

# Rename packages
for pkg in appmesh*.{rpm,deb}; do
    export PACKAGE_FILE_NAME="${PROJECT_NAME}_${PROJECT_VERSION}_gcc_${GCC_VERSION}_glibc_${GLIBC_VERSION}_${ARCH}.${pkg##*.}"
    mv "$pkg" "${PACKAGE_FILE_NAME}" && info "Created: ${PACKAGE_FILE_NAME}"
done

info "Build completed successfully!"
