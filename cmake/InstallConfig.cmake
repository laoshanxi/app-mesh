# =============================================================================
# Install Rules & Layout
# =============================================================================

set(SRC ${CMAKE_SOURCE_DIR})

# Repo-native authentication configuration is installed on every platform.
# Prepared third-party Dex executables remain outside the CMake install graph
# and are copied into the package by the platform packaging script.
set(APPMESH_INSTALL_AUTH_CONFIG ON)

# Configuration Files (Root)
install(FILES
    "${SRC}/src/daemon/config.yaml"
    "${SRC}/src/daemon/security/authorization.yaml"
    "${SRC}/src/daemon/security/oidc.yaml"
    DESTINATION config
    COMPONENT configs
)

# Project and dependency notices are package contents. Prepared runtime
# components add their own exact upstream license beside these files later.
install(FILES
    "${SRC}/LICENSE"
    "${SRC}/NOTICE"
    DESTINATION share/licenses/appmesh
    COMPONENT configs
)
install(DIRECTORY "${SRC}/THIRD_PARTY_LICENSES/"
    DESTINATION share/licenses/third-party
    COMPONENT configs
)

if(APPMESH_INSTALL_AUTH_CONFIG)
    install(FILES
        "${SRC}/src/daemon/security/auth-stack.yaml"
        DESTINATION config
        COMPONENT configs
    )
endif()

# Application definitions (apps/) are installed by their owning directories
# under src/apps/. The Windows-only fixups live in cmake/InstallAppsWindows.cmake,
# included after add_subdirectory(src) so that it sees the installed files.

# Scripts (script/)
install(FILES
    "${SRC}/script/pack/grafana_infinity.html"
    "${SRC}/src/daemon/rest/openapi.yaml"
    "${SRC}/src/daemon/rest/index.html"
    $<$<BOOL:${UNIX}>:${SRC}/src/cli/bash_completion.sh>
    $<$<BOOL:${UNIX}>:${SRC}/src/cli/container_monitor.py>
    $<$<BOOL:${UNIX}>:${SRC}/src/cli/appmesh_agent.py>
    $<$<BOOL:${UNIX}>:${SRC}/src/cli/client_credentials.py>
    DESTINATION script
    PERMISSIONS OWNER_EXECUTE OWNER_WRITE OWNER_READ GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
    COMPONENT scripts
)

# OS-Specific Service Files
if(APPLE)
    install(PROGRAMS
        "${SRC}/script/pack/appmesh.launchd.plist"
        "${SRC}/script/pack/appmesh.initd.sh"
        "${SRC}/script/pack/setup.sh"
        DESTINATION script
        COMPONENT scripts)
    install(PROGRAMS "${SRC}/script/pack/post_install.sh" DESTINATION "${CMAKE_BINARY_DIR}/pkg_scripts" RENAME postinstall COMPONENT scripts)
    install(PROGRAMS "${SRC}/script/pack/pre_uninstall.sh" DESTINATION "${CMAKE_BINARY_DIR}/pkg_scripts" RENAME preuninstall COMPONENT scripts)
    install(PROGRAMS "${SRC}/script/pack/post_uninstall.sh" DESTINATION "${CMAKE_BINARY_DIR}/pkg_scripts" RENAME postuninstall COMPONENT scripts)
elseif(UNIX)
    install(PROGRAMS
        "${SRC}/script/pack/appmesh.systemd.service"
        "${SRC}/script/pack/appmesh.initd.sh"
        "${SRC}/script/pack/setup.sh"
        DESTINATION script
        COMPONENT scripts)
else()
    install(PROGRAMS
        "${SRC}/script/pack/setup.ps1"
        DESTINATION script
        COMPONENT scripts)
endif()

# Prometheus/monitoring configs; the compose stacks themselves stay in the
# repository (they drive host-side docker compose, never the packaged runtime).
if(UNIX)
    install(DIRECTORY "${SRC}/script/docker/"
        DESTINATION script
        COMPONENT scripts
        FILES_MATCHING PATTERN "*.yml" PATTERN "*.yaml"
        PATTERN "docker-compose*" EXCLUDE
    )
endif()

# SSL Scripts and Binaries (ssl/)
if(WIN32)
    install(FILES "${SRC}/script/ssl/generate_ssl_cert.ps1" DESTINATION ssl COMPONENT scripts)
    # Package the OpenSSL the daemon links, not whatever `openssl` is first on
    # PATH: the runtime dependency pass installs the linked libcrypto/libssl
    # into bin, so an unrelated openssl.exe would fail to load against them.
    # Dependencies.cmake runs after this file, hence the early find_package.
    find_package(OpenSSL REQUIRED)
    get_filename_component(OPENSSL_PREFIX "${OPENSSL_INCLUDE_DIR}" DIRECTORY)
    set(OPENSSL_EXECUTABLE "")
    foreach(_dir "${OPENSSL_PREFIX}/bin" "${OPENSSL_PREFIX}/tools/openssl")
        if(EXISTS "${_dir}/openssl.exe")
            set(OPENSSL_EXECUTABLE "${_dir}/openssl.exe")
            break()
        endif()
    endforeach()
    if(NOT OPENSSL_EXECUTABLE)
        message(FATAL_ERROR "openssl.exe not found under ${OPENSSL_PREFIX}; install the vcpkg openssl[tools] feature")
    endif()
    install(PROGRAMS "${OPENSSL_EXECUTABLE}" DESTINATION bin COMPONENT runtime)
    file(GLOB OPENSSL_RUNTIME_DLLS
        "${OPENSSL_PREFIX}/bin/libssl*.dll"
        "${OPENSSL_PREFIX}/bin/libcrypto*.dll"
    )
    if(OPENSSL_RUNTIME_DLLS)
        install(FILES ${OPENSSL_RUNTIME_DLLS} DESTINATION bin COMPONENT runtime)
    endif()
else()
    # PROGRAMS, not FILES: docker-entrypoint.sh requires the executable bit.
    install(PROGRAMS "${SRC}/script/ssl/generate_ssl_cert.sh" DESTINATION ssl COMPONENT scripts)
    # TODO: macOS ssl can not work with pure openssl 
    if(APPLE)
        foreach(bin cfssl cfssljson)
            # cfssl lives at /usr/local/bin by bootstrap contract (install_build_deps.sh pins GOBIN)
            install(PROGRAMS "/usr/local/bin/${bin}" DESTINATION ssl COMPONENT scripts)
        endforeach()
    endif()
endif()

# Windows: NSSM Service Manager
if(WIN32)
    file(TO_CMAKE_PATH "$ENV{ChocolateyInstall}/lib/nssm/tools/nssm.exe" NSSM_EXE)
    install(PROGRAMS "${NSSM_EXE}" DESTINATION bin COMPONENT binaries)
endif()
