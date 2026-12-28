
if(APPMESH_INSTALL_AUTH_CONFIG)
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/dexuser.yaml"
        DESTINATION "apps"
        COMPONENT configs
    )
endif()
