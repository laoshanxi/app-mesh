project(test_security)

add_executable(${PROJECT_NAME} main.cpp access_token_store.cpp auth_replication_tokens.cpp authorization_store.cpp
                               cluster_nodes.cpp configuration.cpp replication_snapshot.cpp request_hardening.cpp
                               tenancy_acl.cpp)
target_sources(${PROJECT_NAME} PRIVATE ../../src/daemon/Configuration.cpp ../../src/daemon/Label.cpp
                                       ../../src/daemon/ResourceCollection.cpp ../../src/daemon/DaemonContext.cpp
                                       ../../src/daemon/PersistManager.cpp)

add_catch_test(${PROJECT_NAME})

target_compile_definitions(${PROJECT_NAME} PRIVATE
  APPMESH_SOURCE_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/../../"
)

target_link_libraries(${PROJECT_NAME}
  PRIVATE
    Threads::Threads
    application
    security
    process
    prometheus
    common
    yaml-cpp::yaml-cpp
    ${OPENSSL_LIBRARIES}
)
