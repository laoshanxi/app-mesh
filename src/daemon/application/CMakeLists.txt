
file(GLOB SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp)
add_library(application STATIC ${SRC_LIST})
add_library(${PROJECT_NAME}::application ALIAS application)

target_link_libraries(application PRIVATE spdlog::spdlog)
target_link_libraries(application PUBLIC rest)
