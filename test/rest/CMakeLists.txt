project(test_rest)

add_executable(${PROJECT_NAME} main.cpp rest_router.cpp rest_params.cpp handler_utils.cpp config_handler.cpp)

target_sources(${PROJECT_NAME} PRIVATE ../../src/daemon/Configuration.cpp ../../src/daemon/Label.cpp
                                       ../../src/daemon/ResourceCollection.cpp ../../src/daemon/DailyLimitation.cpp
                                       ../../src/daemon/ResourceLimitation.cpp ../../src/daemon/DaemonContext.cpp
                                       ../../src/daemon/PersistManager.cpp)

add_catch_test(${PROJECT_NAME})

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
