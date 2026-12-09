#!/usr/bin/env bash
################################################################################
## This script is used to install all 3rd-party dependency libraries
################################################################################
set -x
set -e
WGET_A="wget --continue --quiet --backups=1 --tries=30 --no-check-certificate"
# https://stackoverflow.com/questions/48678152/how-to-detect-386-amd64-arm-or-arm64-os-architecture-via-shell-bash
architecture="arm64" # TODO: can not get arm64, set to default
case $(uname -m) in
    i386)   architecture="386" ;;
    i686)   architecture="386" ;;
    x86_64) architecture="amd64" ;;
    arm)    dpkg --print-architecture | grep -q "arm64" && architecture="arm64" || architecture="arm" ;;
esac

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="$(dirname "$(dirname "$(dirname "$(readlink -f "$0")")")")"

ROOTDIR="$(pwd)/appmesh.tmp"
export ROOTDIR
mkdir -p "${ROOTDIR}"
cd "${ROOTDIR}"

# check root permission
if [ "$(id -u)" != "0" ]; then
    echo "This script must be run as root"
    exit 1
fi

export LD_LIBRARY_PATH=/usr/local/ssl/lib:$LD_LIBRARY_PATH

# install compiler and tools
if [ -f "/usr/bin/yum" ]; then
    #RHEL
    # yum update -q -y
    RHEL_VER=$(cat /etc/redhat-release | sed -r 's/.* ([0-9]+)\..*/\1/')
    if [[ $RHEL_VER = "7" ]]; then
        cp -a /etc/yum.repos.d /etc/yum.repos.d.backup
        rm -f /etc/yum.repos.d/*.repo
        curl -o /etc/yum.repos.d/CentOS-Base.repo http://mirrors.aliyun.com/repo/Centos-7.repo
        yum clean all
        yum makecache
    fi
    if [[ $RHEL_VER = "8" ]]; then
        sed -i -e "s|mirrorlist=|#mirrorlist=|g" /etc/yum.repos.d/CentOS-*
        sed -i -e "s|#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|g" /etc/yum.repos.d/CentOS-*
    fi
    yum install -y epel-release
    yum install -y git make gcc-c++ patchelf
    yum install -y wget which gettext unzip
    yum install -y python3-pip
    yum install -y zlib-devel #for libcurl
    yum install -y ninja-build 2>/dev/null || (yum install -y python3-pip && pip3 install ninja)
    #yum install -y boost169-devel boost169-static
    #export BOOST_LIBRARYDIR=/usr/lib64/boost169
    #export BOOST_INCLUDEDIR=/usr/include/boost169
    #ln -s /usr/include/boost169/boost /usr/local/include/boost
    #ln -s /usr/lib64/boost169/ /usr/local/lib64/boost
elif [ -f "/usr/bin/apt" ]; then
    #Ubuntu
    # for old archived ubuntu version, the apt update may fail, run below command before update
    # sed -i s/archive.ubuntu/old-releases.ubuntu/g /etc/apt/sources.list
    # sed -i s/security.ubuntu/old-releases.ubuntu/g /etc/apt/sources.list
    export DEBIAN_FRONTEND=noninteractive
    apt update
    apt install -y g++ git make ninja-build patchelf
    apt install -y wget alien gettext unzip
    apt install -y python3-pip
    apt install -y zlib1g-dev #for libcurl
    #apt install -y libboost-all-dev libace-dev libace
fi
# Provision pip without ever uninstalling the distro copy: a debian-managed pip
# has no RECORD and dies on "Cannot uninstall", and an in-place upgrade races
# whatever module resolution runs next. --ignore-installed installs over, and
# --break-system-packages is added only when this pip understands it.
PIP_BREAK=""
python3 -m pip install --help 2>/dev/null | grep -q -- --break-system-packages && PIP_BREAK="--break-system-packages"
python3 -m pip install $PIP_BREAK --ignore-installed pip || true

# Golang
bash "$SCRIPT_DIR/install_golang.sh"
go env -w GOPROXY=https://goproxy.cn,direct;go env -w GOBIN=/usr/local/bin;go env -w GO111MODULE=on

# Rust (for CLI build)
bash "$SCRIPT_DIR/install_rust.sh"

# check libssl in case of bootstrap/install_openssl.sh not executed
if [ -f "/usr/local/ssl/include/openssl/ssl.h" ]; then
    echo 'openssl was already installed'
    # set for appmesh cmake
    export OPENSSL_ROOT_DIR=/usr/local/ssl
    # set for ACE SSL: https://www.dre.vanderbilt.edu/~schmidt/DOC_ROOT/ACE/ACE-INSTALL.html#sslinstall
    export SSL_ROOT=/usr/local/ssl
else
    if [ -f "/usr/bin/yum" ]; then
        yum install -y openssl-devel
    else
        apt install -y libssl-dev
    fi
fi

# install cmake (depend on g++, make, openssl-devel)
# https://askubuntu.com/questions/355565/how-do-i-install-the-latest-version-of-cmake-from-the-command-line
if [ true ]; then
    version=3.22
    build=1
    os="linux"
    platform="x86_64"
    if [ "$architecture" = "arm64" ]; then
        platform="aarch64"
    fi
    $WGET_A https://cmake.org/files/v$version/cmake-$version.$build-$os-$platform.sh
    sh cmake-$version.$build-$os-$platform.sh --prefix=/usr/local/ --skip-license
fi

# build static libcurl
$WGET_A https://curl.se/download/curl-8.5.0.tar.gz
tar zxvf curl-8.5.0.tar.gz >/dev/null; cd curl-8.5.0
mkdir build; cd build; # http2: -DHTTP_ONLY=OFF -DCURL_USE_NGHTTP2=ON
cmake .. -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DHTTP_ONLY=ON -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF -DOPENSSL_ROOT_DIR=/usr/local/ssl || cmake .. -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DHTTP_ONLY=ON -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF -DCURL_USE_OPENSSL=ON
make -j"$(nproc)" >/dev/null
make install
ldconfig
cd $ROOTDIR

# build boost
if [ true ]; then
    BOOST_VER=76
    # https://www.boost.org/users/download/
    $WGET_A https://zenlayer.dl.sourceforge.net/project/boost/boost/1.${BOOST_VER}.0/boost_1_${BOOST_VER}_0.tar.gz
    tar zxvf boost_1_${BOOST_VER}_0.tar.gz >/dev/null
    cd ./boost_1_${BOOST_VER}_0
    ./bootstrap.sh --without-libraries=context,coroutine,exception,locale,log,math,python,random,serialization,mpi,test,wave,container,graph,graph_parallel,chrono,contract,json,nowide,stacktrace,type_erasure
    ./b2 -j"$(($(nproc) / 2))"
    ./b2 install >/dev/null
    ls -al /usr/local/lib/libboost_system.so.1.${BOOST_VER}.0 /usr/local/include/boost/thread.hpp
fi
cd $ROOTDIR

# json
$WGET_A https://github.com/nlohmann/json/releases/download/v3.11.3/include.zip
unzip -o include.zip
mv include/nlohmann /usr/local/include/

# spdlog
# spdlog - build from source
GCC_MAJOR_VER=$(gcc -dumpversion 2>/dev/null | cut -d'.' -f1 | tr -dc '0-9')
echo "Detected GCC major version: ${GCC_MAJOR_VER:-unknown}"
cd "$ROOTDIR"
if [ -n "$GCC_MAJOR_VER" ] && [ "$GCC_MAJOR_VER" -lt 8 ]; then
    echo "GCC < 8: build spdlog from v1.9.2 branch"
    git clone -b v1.9.2 --depth 1 https://github.com/gabime/spdlog.git
else
    echo "GCC >= 8: build spdlog from v1.17.0 tag"
    git clone -b v1.17.0 --depth 1 https://github.com/gabime/spdlog.git
fi
cd spdlog || exit 1
mkdir -p build && cd build || exit 1
cmake .. -DSPDLOG_BUILD_SHARED=ON -DSPDLOG_BUILD_EXAMPLES=OFF -DSPDLOG_BUILD_TESTS=OFF
cmake --build . --parallel
cmake --install .
cd "$ROOTDIR"

# build ACE
if [ true ]; then
    # https://www.cnblogs.com/tanzi-888/p/5342431.html
    # http://download.dre.vanderbilt.edu/
    # https://www.dre.vanderbilt.edu/~schmidt/DOC_ROOT/ACE/ACE-INSTALL.html#aceinstall
    if [[ -f "/usr/bin/yum" ]] && [[ $RHEL_VER = "7" ]]; then
        $WGET_A https://github.com/DOCGroup/ACE_TAO/releases/download/ACE%2BTAO-6_5_16/ACE-6.5.16.tar.gz
        tar zxvf ACE-6.5.16.tar.gz >/dev/null
    else
        $WGET_A https://github.com/DOCGroup/ACE_TAO/releases/download/ACE%2BTAO-7_1_2/ACE-7.1.2.tar.gz
        tar zxvf ACE-7.1.2.tar.gz >/dev/null
    fi
    cd ACE_wrappers
    export ACE_ROOT=$(pwd)
    cp ace/config-linux.h ace/config.h
    cp include/makeinclude/platform_linux.GNU include/makeinclude/platform_macros.GNU
    cd ${ACE_ROOT}/ace
    # ACE defaults to debug=1. debug=0 omits -ggdb from the release library.
    make ssl=1 debug=0 -j"$(($(nproc) / 2))"
    make install ssl=1 debug=0 INSTALL_PREFIX=/usr/local
    # cd ${ACE_ROOT}/protocols/ace
    # make ssl=1 -j"$(($(nproc) / 2))"
    # make install ssl=1 INSTALL_PREFIX=/usr/local
    ls -al /usr/local/lib*/libACE.so
fi
cd $ROOTDIR

# cryptopp: AES encrypt https://www.cryptopp.com/
mkdir -p cryptopp
cd cryptopp/
$WGET_A https://github.com/weidai11/cryptopp/releases/download/CRYPTOPP_8_9_0/cryptopp890.zip
unzip -o cryptopp890.zip
export CXXFLAGS="-DNDEBUG -Os -std=c++11"
make -j"$(nproc)"
make install

cd $ROOTDIR
# go binaries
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
# which fork commit was built.
DEX_REPO="https://github.com/laoshanxi/dex.git"
DEX_REF="${DEX_REF:-appmesh}"
# The fork carries a dedicated version package (cmd/dex serves it from
# version.Version; the old package-main variable is gone). Centralized here so
# a fork-side move only changes this line.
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
# After a fork change, re-run the ci-image-* workflows (workflow_dispatch) so
# the build images pick up the new pair; `dex version` shows the baked stamp.

cd $ROOTDIR
# Message Pack
# https://github.com/msgpack/msgpack-c/tree/cpp_master
if [ true ]; then
    git clone -b cpp_master --depth 1 https://github.com/msgpack/msgpack-c.git
    cd msgpack-c
    cmake .
    cmake --build . --target install
fi

PIP_PACKAGES="msgpack requests requests_toolbelt aniso8601 twine wheel"
python3 -m pip install $PIP_BREAK --ignore-installed $PIP_PACKAGES

# syft for SBOM
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

cd $ROOTDIR
git clone --depth=1 https://github.com/schoentoon/hashidsxx.git
cp -rf hashidsxx /usr/local/include/

git clone --depth=1 https://github.com/mariusbancila/croncpp.git
cp croncpp/include/croncpp.h /usr/local/include/

git clone --depth=1 https://github.com/laoshanxi/wildcards.git
cp -rf wildcards/single_include/ /usr/local/include/wildcards

# prometheus-cpp master needs C++14/17 (transparent comparator, nested namespace);
# CentOS 7 (GCC 4.8, C++11) pins the last C++11-capable release
if [[ -f "/usr/bin/yum" ]] && [[ $RHEL_VER = "7" ]]; then
    git clone --depth=1 -b v1.3.0 https://github.com/jupp0r/prometheus-cpp.git
else
    git clone --depth=1 https://github.com/jupp0r/prometheus-cpp.git
fi
cp -rf prometheus-cpp/core/src /usr/local/src/prometheus
cp -rf prometheus-cpp/core/include/prometheus /usr/local/include/
cat << EOF > /usr/local/include/prometheus/detail/core_export.h
#ifndef PROMETHEUS_CPP_CORE_EXPORT
#define PROMETHEUS_CPP_CORE_EXPORT
#endif
EOF

git clone --depth=1 https://github.com/Thalhammer/jwt-cpp.git
cp -rf jwt-cpp/include/jwt-cpp /usr/local/include/

cd $ROOTDIR
git clone https://github.com/jbeder/yaml-cpp.git
cd yaml-cpp/ && mkdir build && cd build && cmake -DBUILD_SHARED_LIBS=ON ..
if [[ -f "/usr/bin/yum" ]] && [[ $RHEL_VER = "7" ]]; then
    while ! make; do make clean && git reset --hard HEAD^ && cmake -DBUILD_SHARED_LIBS=ON ..; sleep 0.5; done
fi
make && make install

cd $ROOTDIR
# v2.x branch head dropped the C++11 `operator "" _x` space form; GCC 4.8 pins v2.13.10
if [[ -f "/usr/bin/yum" ]] && [[ $RHEL_VER = "7" ]]; then
    git clone --depth=1 -b v2.13.10 https://github.com/catchorg/Catch2.git
else
    git clone --depth=1 -b v2.x https://github.com/catchorg/Catch2.git
fi
cp Catch2/single_include/catch2/catch.hpp /usr/local/include/

cd ${ROOTDIR}
git clone --depth=1 https://github.com/cameron314/concurrentqueue.git
cp -rf concurrentqueue /usr/local/include/

cd $ROOTDIR
git clone --depth=1 -b v5.0.0 https://github.com/warmcat/libwebsockets.git
# v5 defaults HTTP/3 and QUIC on, and QUIC needs GnuTLS; this stack serves h1/h2/ws only.
if [[ -f "/usr/bin/yum" ]] && [[ $RHEL_VER = "7" ]]; then
    # GCC 4.8 rejects lws' own initializers under -Werror.
    cd libwebsockets/ && mkdir build && cd build && cmake -DLWS_WITH_SHARED=ON -DLWS_WITH_STATIC=OFF -DLWS_WITHOUT_TESTAPPS=ON -DLWS_WITH_HTTP3=OFF -DLWS_ROLE_QUIC=OFF -DDISABLE_WERROR=ON -DOPENSSL_ROOT_DIR=/usr/local/ssl -DLWS_HAVE_LINUX_IPV6_H=0 -DCMAKE_C_STANDARD=99 -DCMAKE_C_STANDARD_REQUIRED=ON ..
else
    cd libwebsockets/ && mkdir build && cd build && cmake -DLWS_WITH_SHARED=ON -DLWS_WITH_STATIC=OFF -DLWS_WITHOUT_TESTAPPS=ON -DLWS_WITH_HTTP3=OFF -DLWS_ROLE_QUIC=OFF -DOPENSSL_ROOT_DIR=/usr/local/ssl ..
fi
make -j"$(nproc)" && make install

cd $ROOTDIR
git clone --depth=1 https://github.com/uriparser/uriparser.git
cd uriparser && mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Release -DURIPARSER_BUILD_TESTS=OFF -DURIPARSER_BUILD_DOCS=OFF ..
make && make install

# -----------------------------------------------------------------------------
# Smoke build: prove the environment compiles the agent (artifacts discarded)
# -----------------------------------------------------------------------------
if [ -f /.dockerenv ] || [ -f /run/.containerenv ]; then
    cd $SRC_DIR; mkdir -p b; cd b; cmake ..; make agent appm passhash
fi

# -----------------------------------------------------------------------------
# Run after the smoke build (it repopulates the Go caches). Cache wipes only
# apply to container builds; a dev machine keeps its shared toolchain caches.
# -----------------------------------------------------------------------------
# Leave the smoke-build tree before wiping it: the rm deletes the cwd.
cd "${SRC_DIR}"
rm -rf ${ROOTDIR} "${SRC_DIR}/b"
if [ -f /.dockerenv ] || [ -f /run/.containerenv ]; then
    # Keep the download caches (Go modules, cargo registry/git) so image
    # builds can run offline; only the compiled Go build cache is wiped.
    go clean -cache -fuzzcache
    # Pure caches, rebuilt from crates.io on the next build; downloads/ keeps
    # the installed toolchain dist archives.
    # rm -rf "${HOME}/.cargo/registry" "${HOME}/.cargo/git" "${HOME}/.rustup/downloads"
    pip3 cache purge
    if [ -f "/usr/bin/yum" ]; then
        yum clean all
    else
        apt-get clean
        rm -rf /var/lib/apt/lists/*
    fi
fi
# memory test tool
# https://docs.microsoft.com/en-us/cpp/linux/linux-asan-configuration?view=msvc-170#install-the-asan-debug-symbols
#asanversion="0"
#case $(gcc -dumpversion) in
#    5)   asanversion="2" ;;
#    6)   asanversion="3" ;;
#    7)   asanversion="4" ;;
#    8)   asanversion="5" ;;
#    9)   asanversion="6" ;;
#    10)   asanversion="7" ;;
#    11)   asanversion="8" ;;
#    12)   asanversion="9" ;;
#    *)   asanversion="0"
#esac
#if [ -f "/usr/bin/yum" ]; then
#    yum install -y valgrind libasan
#elif [ -f "/usr/bin/apt" ]; then
#    apt install -y valgrind libasan$asanversion
#fi
