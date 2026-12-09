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

# Scripts (script/)
install(FILES
    "${SRC}/script/pack/grafana_infinity.html"
    "${SRC}/src/daemon/rest/openapi.yaml"
    "${SRC}/src/daemon/rest/index.html"
    $<$<BOOL:${UNIX}>:${SRC}/src/cli/bash_completion.sh>
    $<$<BOOL:${UNIX}>:${SRC}/src/cli/container_monitor.py>
    $<$<BOOL:${UNIX}>:${SRC}/src/cli/appmesh_agent.py>
    DESTINATION script
    PERMISSIONS OWNER_EXECUTE OWNER_WRITE OWNER_READ GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
    COMPONENT scripts
)

# Service Files
install(PROGRAMS
    "${SRC}/script/pack/appmesh.systemd.service"
    "${SRC}/script/pack/appmesh.initd.sh"
    "${SRC}/script/pack/setup.sh"
    DESTINATION script
    COMPONENT scripts)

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

# SSL Scripts (ssl/)
# PROGRAMS, not FILES: docker-entrypoint.sh requires the executable bit.
install(PROGRAMS "${SRC}/script/ssl/generate_ssl_cert.sh" DESTINATION ssl COMPONENT scripts)
