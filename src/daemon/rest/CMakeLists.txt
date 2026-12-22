# src/daemon/rest/CMakeLists.txt

# --- Subdirectories ---
add_subdirectory(prometheus)

# --- Define library ---
file(GLOB SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp)
file(GLOB DROGON_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/drogon/*.cpp)
file(GLOB TCP_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tcp/*.cpp)
file(GLOB HANDLER_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/handler/*.cpp)
list(APPEND SRC_LIST ${DROGON_SRC_LIST} ${TCP_SRC_LIST} ${HANDLER_SRC_LIST})
add_library(rest STATIC ${SRC_LIST})
add_library(${PROJECT_NAME}::rest ALIAS rest)

# --- Linking ---
# spdlog: these sources include spdlog headers directly; without the
# spdlog::spdlog usage requirements (SPDLOG_COMPILED_LIB/SHARED_LIB) the inline
# registry in these objects splits from the shared library's, and runtime
# level changes (DEBUG) never reach the LOG_* macros compiled here.
target_link_libraries(rest
  PRIVATE
    spdlog::spdlog
)
target_link_libraries(rest PUBLIC Drogon::Drogon)
