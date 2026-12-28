
set(LLMAGENT_SRC "${CMAKE_CURRENT_SOURCE_DIR}")

install(
    DIRECTORY "${LLMAGENT_SRC}/llm_agent"
    DESTINATION "lib/llm-agent"
    COMPONENT configs
    FILES_MATCHING PATTERN "*.py"
    PATTERN "__pycache__" EXCLUDE
)

install(FILES "${LLMAGENT_SRC}/requirements.txt"
    DESTINATION "lib/llm-agent"
    COMPONENT configs
)

install(FILES "${LLMAGENT_SRC}/config/llm-agent.yaml"
    DESTINATION "apps"
    COMPONENT configs
)
