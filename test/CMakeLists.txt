# test/CMakeLists.txt
add_subdirectory(datetime)
add_subdirectory(process)
add_subdirectory(rest)
add_subdirectory(security)
add_subdirectory(timer)
add_subdirectory(utility)

# Packaged guest-principal seeding: pure shell, no daemon or network.
if(NOT WIN32)
    add_test(NAME test_seed_principals
             COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/identity/test_seed_principals.sh)
    add_test(NAME test_admin_ui_gate
             COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/identity/test_admin_ui_gate.sh)
    add_test(NAME test_service_clients
             COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/identity/test_service_clients.sh)
    add_test(NAME test_setup_service_user
             COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/pack/test_setup_service_user.sh)
endif()
