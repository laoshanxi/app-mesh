#!/usr/bin/env bash
################################################################################
## Script to install 3rd-party dependency libraries for macOS
################################################################################

# Fail on any error and undefined variables
set -euo pipefail

# Disable Homebrew auto-update
export HOMEBREW_NO_AUTO_UPDATE=1


# Define key directories
REPO_DIR="$(pwd)"
TMP_DIR="$(mktemp -d "$(pwd)/appmesh.tmp.XXXXXX")"

cleanup() {
	echo "Cleaning up temporary directory..."
	rm -rf "${TMP_DIR}"
}

# Set up trap for temporary directory removal.
trap cleanup EXIT

# Change to temporary directory
cd "${TMP_DIR}"

# brew dependencies
# spdlog is intentionally NOT in this list — see the build-from-source block
# below. brew tracks the latest spdlog release, which drifts from the v1.17.0
# that the Linux bootstrap scripts build; pinning all platforms to the same
# source build makes runtime LOG_DBG behaviour match regardless of where the
# daemon was built.
BREW_PACKAGES=(
    wget
    cmake
    go
    rust
    openssl@3
    yaml-cpp
    jsoncpp
    drogon
    uriparser
    boost
)

# Ensure brew is available
if ! command -v brew &>/dev/null; then
    echo "Installing Homebrew"
    NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
fi

# Install the packages, skipping if they are already installed
for package in "${BREW_PACKAGES[@]}"; do
    # brew rust/openssl@3 expose no same-named binary; probe the real command,
    # else an already-present toolchain still pulls the brew formula (rust
    # currently requires llvm@22, which has no arm64_sonoma bottle).
    case "$package" in
        rust)      probe="rustc" ;;
        openssl@3) probe="openssl" ;;
        *)         probe="$package" ;;
    esac
    if command -v "$probe" &>/dev/null; then
        echo "$package is already installed, skipping."
    else
        echo "Installing $package..."
        brew install "$package"
    fi
done

# Install Go tools
echo "Installing Go tools..."
export GO111MODULE=on
export GOBIN=/usr/local/bin
export CGO_ENABLED=0
LDFLAGS="-s -w"
BUILDFLAGS="-trimpath -buildvcs=false"
go install -ldflags="$LDFLAGS" $BUILDFLAGS github.com/cloudflare/cfssl/cmd/cfssl@latest
go install -ldflags="$LDFLAGS" $BUILDFLAGS github.com/cloudflare/cfssl/cmd/cfssljson@latest
go install -ldflags="$LDFLAGS" $BUILDFLAGS github.com/goreleaser/nfpm/v2/cmd/nfpm@latest

# Dex OIDC server: the fork's appmesh branch = upstream/master plus the
# pure-Go SQLite driver patch for CGO-free builds and the App Mesh hardening
# (password lockout, ...). Both binaries come from ONE clone so the packaged
# dex and dexuser are same-source, same-version, and the version stamp records
# which fork commit was built. Mirrors install_build_deps.sh (Linux).
DEX_REPO="https://github.com/laoshanxi/dex.git"
DEX_REF="${DEX_REF:-appmesh}"
DEX_VERSION_SYM="github.com/dexidp/dex/version.Version"
git init dex
(cd dex &&
    git remote add origin "${DEX_REPO}" &&
    git fetch --quiet --depth 1 origin "${DEX_REF}" &&
    git checkout --quiet FETCH_HEAD)
DEX_VERSION="appmesh-$(git -C dex rev-parse --short=7 HEAD)-$(date -u +%Y%m%d)"
echo "Building Dex ${DEX_VERSION} from ${DEX_REPO}@${DEX_REF}"
DEX_LDFLAGS="-s -w -X ${DEX_VERSION_SYM}=${DEX_VERSION}"
(cd dex && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "${DEX_LDFLAGS}" -o /usr/local/bin/dex ./cmd/dex)
# Dex administration web UI (the fork's examples/example-app, a separate Go
# module): packaged as dexuser and run as the dexuser System App.
(cd dex/examples && CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags "netgo,osusergo" -ldflags "${DEX_LDFLAGS}" -o /usr/local/bin/dexuser ./example-app)

echo "Installing spdlog from source (pinned to v1.17.0)..."
cd ${TMP_DIR}
git clone -b v1.17.0 --depth 1 https://github.com/gabime/spdlog.git spdlog-src
cd spdlog-src
mkdir -p build && cd build
# Install into /usr/local so we don't sudo-write into $(brew --prefix) (brew
# refuses to operate on a prefix it doesn't own; subsequent `brew doctor`
# would flag root-owned files under /opt/homebrew). CMake's default
# CMAKE_SYSTEM_PREFIX_PATH on macOS includes /usr/local on every arch, so
# find_package(spdlog) locates this build regardless of brew prefix.
cmake .. -DCMAKE_INSTALL_PREFIX=/usr/local \
         -DCMAKE_BUILD_TYPE=MinSizeRel \
         -DSPDLOG_BUILD_SHARED=ON \
         -DSPDLOG_BUILD_EXAMPLES=OFF \
         -DSPDLOG_BUILD_TESTS=OFF
cmake --build . --parallel
sudo cmake --install .
# After /usr/local install succeeds, unlink any brew copy so find_package
# resolves to the pinned v1.17.0 (`brew unlink` keeps the keg around for
# easy rollback, unlike `uninstall --force` which would have left dependent
# brew formulae with dangling dylib references on failure).
brew unlink spdlog 2>/dev/null || true
cd ${TMP_DIR}

echo "Installing croncpp..."
cd ${TMP_DIR}
git clone --depth=1 https://github.com/mariusbancila/croncpp.git
sudo cp croncpp/include/croncpp.h /usr/local/include/

echo "Installing wildcards..."
cd ${TMP_DIR}
git clone --depth=1 https://github.com/laoshanxi/wildcards.git
sudo mkdir -p /usr/local/include/wildcards
sudo cp -rf wildcards/single_include/* /usr/local/include/wildcards

echo "Installing prometheus-cpp..."
cd ${TMP_DIR}
sudo mkdir -p /usr/local/src/prometheus
git clone --depth=1 https://github.com/jupp0r/prometheus-cpp.git
sudo cp -rf prometheus-cpp/core/src/* /usr/local/src/prometheus/
sudo cp -rf prometheus-cpp/core/include/prometheus /usr/local/include/
sudo tee /usr/local/include/prometheus/detail/core_export.h <<EOF
#ifndef PROMETHEUS_CPP_CORE_EXPORT
#define PROMETHEUS_CPP_CORE_EXPORT
#endif
EOF

echo "Installing jwt-cpp..."
cd ${TMP_DIR}
git clone --depth=1 https://github.com/Thalhammer/jwt-cpp.git
sudo cp -rf jwt-cpp/include/jwt-cpp /usr/local/include/

echo "Installing Catch2..."
cd ${TMP_DIR}
git clone --depth=1 -b v2.x https://github.com/catchorg/Catch2.git
sudo cp Catch2/single_include/catch2/catch.hpp /usr/local/include/

echo "Installing concurrentqueue..."
cd ${TMP_DIR}
git clone --depth=1 https://github.com/cameron314/concurrentqueue.git
sudo cp -rf concurrentqueue /usr/local/include/

echo "Building and installing msgpack-cxx..."
cd $TMP_DIR
git clone -b cpp_master --depth 1 https://github.com/msgpack/msgpack-c.git
cd msgpack-c
cmake .
sudo cmake --build . --target install

# Warm the dependency download caches only; nothing is compiled here.
(cd "${REPO_DIR}/src/apps/workflow" && go mod download)
for d in src/cli src/apps/identity/passhash src/sdk/rust; do
    (cd "${REPO_DIR}/$d" && cargo fetch)
done

# Keep the Go module download cache for offline builds; only the compiled
# build cache is wiped (the go binaries themselves went to /usr/local/bin).
go clean -cache -fuzzcache

echo "Build completed successfully!"
