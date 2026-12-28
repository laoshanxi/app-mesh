
file(GLOB SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp)
if (WIN32)
    list(REMOVE_ITEM SRC_LIST ${CMAKE_CURRENT_SOURCE_DIR}/DockerApiProcess.cpp)
endif()

add_library(process STATIC ${SRC_LIST})
add_library(${PROJECT_NAME}::process ALIAS process)

target_link_libraries(process PRIVATE Boost::process spdlog::spdlog)
