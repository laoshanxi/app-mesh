project(test_process)

add_executable(${PROJECT_NAME} main.cpp sandbox.cpp run_sync_routing.cpp request_body.cpp)

target_sources(${PROJECT_NAME} PRIVATE ../../src/daemon/Configuration.cpp ../../src/daemon/Label.cpp
                                       ../../src/daemon/ResourceCollection.cpp ../../src/daemon/DailyLimitation.cpp
                                       ../../src/daemon/ResourceLimitation.cpp ../../src/daemon/DaemonContext.cpp ../../src/daemon/PersistManager.cpp)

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
