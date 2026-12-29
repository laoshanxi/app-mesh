project(test_timer)

add_executable(${PROJECT_NAME} main.cpp)

add_catch_test(${PROJECT_NAME})

target_link_libraries(${PROJECT_NAME}
  PRIVATE
    Threads::Threads
    common
)
