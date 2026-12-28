
install(PROGRAMS "${CMAKE_CURRENT_SOURCE_DIR}/py_task.py"
    DESTINATION "bin"
    COMPONENT binaries
)

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/py-task.yaml"
    DESTINATION "apps"
    COMPONENT configs
)
