
find_package(Python3 REQUIRED COMPONENTS Interpreter)
file(REMOVE_RECURSE "${CMAKE_CURRENT_BINARY_DIR}/*.whl")
add_custom_target(wheel
    COMMENT "python package build ${CMAKE_CURRENT_SOURCE_DIR}"
    COMMAND ${Python3_EXECUTABLE} -m build --wheel --outdir ${CMAKE_CURRENT_BINARY_DIR}
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)
