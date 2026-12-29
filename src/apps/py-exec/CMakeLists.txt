
install(PROGRAMS "${CMAKE_CURRENT_SOURCE_DIR}/py_exec.py"
    DESTINATION "bin"
    COMPONENT binaries
)

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/py-exec.yaml"
    DESTINATION "apps"
    COMPONENT configs
)
