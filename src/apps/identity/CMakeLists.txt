

set(PASSHASH_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/passhash")
set(PASSHASH_BIN "${RUST_TARGET_DIR}/release/passhash${CMAKE_EXECUTABLE_SUFFIX}")

add_custom_target(passhash ALL
    COMMAND cargo build --release --target-dir "${RUST_TARGET_DIR}"
    WORKING_DIRECTORY "${PASSHASH_SRC_DIR}"
    COMMENT "Building passhash helper"
    VERBATIM
)

install(PROGRAMS "${PASSHASH_BIN}"
    DESTINATION ${CMAKE_INSTALL_BINDIR}
    COMPONENT Runtime
)

if(APPMESH_INSTALL_AUTH_CONFIG)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/identity.yaml"
        DESTINATION "apps"
        COMPONENT configs
    )
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/dex.yaml"
        DESTINATION "config"
        COMPONENT configs
    )
endif()

if(WIN32)
    install(PROGRAMS "${CMAKE_CURRENT_SOURCE_DIR}/appmesh-auth.ps1"
        DESTINATION "script"
        COMPONENT scripts
    )
else()
    install(PROGRAMS "${CMAKE_CURRENT_SOURCE_DIR}/appmesh-auth.sh"
        DESTINATION "script"
        COMPONENT scripts
    )
endif()

install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/logo.svg"
    "${CMAKE_CURRENT_SOURCE_DIR}/logo-glyph.svg"
    "${CMAKE_CURRENT_SOURCE_DIR}/favicon.png"
    DESTINATION "script"
    COMPONENT scripts
)
