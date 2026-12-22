# src/daemon/rest/CMakeLists.txt

# --- Subdirectories ---
add_subdirectory(metrics/prometheus)

# --- Define library ---
file(GLOB SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp)
file(GLOB HTTP_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/http/*.cpp)
file(GLOB DROGON_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/http/drogon/*.cpp)
file(GLOB TCP_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/http/tcp/*.cpp)
file(GLOB EVENT_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/event/*.cpp)
file(GLOB METRICS_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/metrics/*.cpp)
file(GLOB HANDLER_SRC_LIST CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/handler/*.cpp)
list(APPEND SRC_LIST ${HTTP_SRC_LIST} ${DROGON_SRC_LIST} ${TCP_SRC_LIST} ${EVENT_SRC_LIST} ${METRICS_SRC_LIST} ${HANDLER_SRC_LIST})
add_library(rest STATIC ${SRC_LIST})
add_library(${PROJECT_NAME}::rest ALIAS rest)

# --- Linking ---
# spdlog: these sources include spdlog headers; without the spdlog::spdlog
# usage requirements they compile against the inline registry, which splits
# from the compiled lib's registry and breaks runtime log-level changes.
target_link_libraries(rest
  PRIVATE
    spdlog::spdlog
)
# security/prometheus: keeps static link order correct for transitive consumers.
target_link_libraries(rest PUBLIC Drogon::Drogon security prometheus)
