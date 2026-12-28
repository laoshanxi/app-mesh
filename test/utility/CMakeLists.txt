project(test_utility)

add_executable(${PROJECT_NAME} main.cpp)

add_catch_test(${PROJECT_NAME})

target_link_libraries(${PROJECT_NAME}
  PRIVATE
    Threads::Threads
    Boost::regex
    common
)

target_compile_definitions(${PROJECT_NAME} PRIVATE
  APPMESH_SOURCE_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/../../"
)
