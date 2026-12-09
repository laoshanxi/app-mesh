# cmake/InstallRuntime.cmake

# Windows Implementation
function(_install_runtime_win32 target)
    install(TARGETS ${target}
        RUNTIME_DEPENDENCIES
            # Directories for search libraries (vcpkg already involve from toolchain file)
            DIRECTORIES
                "C:/local/bin"

            # Exclude Windows System DLLs (Kernel32, User32, etc.)
            PRE_EXCLUDE_REGEXES
                "api-ms-.*"
                "ext-ms-.*"
            POST_EXCLUDE_REGEXES
                ".*[Ww]indows[/\\\\][Ss]ystem32.*"
                ".*[Ww]indows[/\\\\][Ss]y[Ss][Ww]o[Ww]64.*"
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT Runtime
    )
endfunction()

# macOS Implementation
function(_install_runtime_apple target allowed_prefixes)
    # TODO: macOS packed extra OS libraries
    # Default whitelist: only collect from Homebrew, not system libraries
    if(NOT allowed_prefixes)
        set(allowed_prefixes
            "/opt/homebrew/"
            "/usr/local/"
            "${CMAKE_BINARY_DIR}/"
        )
    endif()

    # Set RPATH for the target
    set_target_properties(${target} PROPERTIES
        INSTALL_RPATH "@executable_path/../${CMAKE_INSTALL_LIBDIR}"
        BUILD_WITH_INSTALL_RPATH FALSE
        INSTALL_RPATH_USE_LINK_PATH FALSE
    )

    # Install executable
    install(TARGETS ${target}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        COMPONENT Runtime
    )

    # Values used by the install-time fixup script below.
    install(CODE "
        set(_target_name \"${target}\")
        set(_target_file \"$<TARGET_FILE:${target}>\")
        set(_target_file_name \"$<TARGET_FILE_NAME:${target}>\")
        set(_allowed_prefixes \"${allowed_prefixes}\")
        set(_install_bindir \"${CMAKE_INSTALL_BINDIR}\")
        set(_install_libdir \"${CMAKE_INSTALL_LIBDIR}\")
        set(_cmake_binary_dir \"${CMAKE_BINARY_DIR}\")
    " COMPONENT Runtime)

    # Collect dependencies, copy libraries, fix install names/RPATHs, and ad-hoc sign.
    install(CODE [=[
        set(_install_root "$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}")
        set(_executable_path "${_install_root}/${_install_bindir}/${_target_file_name}")
        set(_lib_dest "${_install_root}/${_install_libdir}")

        set(_files_to_fix "${_executable_path}")

        message(STATUS "[install_runtime] Processing: ${_executable_path}")

        file(GET_RUNTIME_DEPENDENCIES
            EXECUTABLES "${_target_file}"
            RESOLVED_DEPENDENCIES_VAR _r_deps
            UNRESOLVED_DEPENDENCIES_VAR _u_deps

            # Exclude system pseudo-libs
            PRE_EXCLUDE_REGEXES
                "^/usr/lib/.*"
                "^/System/.*"
                "^/Library/.*"
                "libSystem\\..*"
                "libc\\+\\+\\..*"
                "libobjc\\..*"

            POST_EXCLUDE_REGEXES
                "^/usr/lib/.*"
                "^/System/.*"
                "^/Library/.*"
        )

        # Deduplicate copied libs; parallel lists map symlink or realpath basename -> copied name.
        set(_processed_libs "")
        set(_lookup_keys "")
        set(_lookup_vals "")

        # Filter and copy only libraries matching the whitelist
        foreach(_file IN LISTS _r_deps)
            set(_should_copy FALSE)

            foreach(_prefix IN LISTS _allowed_prefixes)
                string(FIND "${_file}" "${_prefix}" _pos)
                if(_pos EQUAL 0)
                    set(_should_copy TRUE)
                    break()
                endif()
            endforeach()

            if(_should_copy)
                get_filename_component(_dep_name "${_file}" NAME)

                if("${_dep_name}" IN_LIST _processed_libs)
                    continue()
                endif()
                list(APPEND _processed_libs "${_dep_name}")

                get_filename_component(_real_file "${_file}" REALPATH)
                get_filename_component(_real_name "${_real_file}" NAME)

                message(STATUS "[install_runtime] Copying: ${_dep_name} (from ${_real_file})")

                file(INSTALL
                    DESTINATION "${_lib_dest}"
                    TYPE FILE
                    RENAME "${_dep_name}"
                    FILES "${_real_file}"
                )
                # Homebrew dylibs are often read-only; make writable before install_name_tool.
                file(CHMOD "${_lib_dest}/${_dep_name}"
                    PERMISSIONS
                        OWNER_READ OWNER_WRITE OWNER_EXECUTE
                        GROUP_READ GROUP_EXECUTE
                        WORLD_READ WORLD_EXECUTE
                )

                execute_process(
                    COMMAND install_name_tool -id "@rpath/${_dep_name}" "${_lib_dest}/${_dep_name}"
                    ERROR_QUIET
                )

                list(APPEND _files_to_fix "${_lib_dest}/${_dep_name}")

                if(NOT "${_dep_name}" IN_LIST _lookup_keys)
                    list(APPEND _lookup_keys "${_dep_name}")
                    list(APPEND _lookup_vals "${_dep_name}")
                endif()
                if(NOT "${_real_name}" IN_LIST _lookup_keys)
                    list(APPEND _lookup_keys "${_real_name}")
                    list(APPEND _lookup_vals "${_dep_name}")
                endif()
            endif()
        endforeach()

        set(_rpath_delete_prefixes "/opt/homebrew" "/usr/local")
        if(_cmake_binary_dir)
            list(APPEND _rpath_delete_prefixes "${_cmake_binary_dir}")
        endif()
        foreach(_prefix IN LISTS _allowed_prefixes)
            if(_prefix)
                list(APPEND _rpath_delete_prefixes "${_prefix}")
            endif()
        endforeach()

        # Strip host RPATHs, rewrite bundled deps to @rpath, and add relocatable RPATHs.
        foreach(_file_to_fix IN LISTS _files_to_fix)
            execute_process(
                COMMAND otool -l "${_file_to_fix}"
                OUTPUT_VARIABLE _otool_l_out
                ERROR_QUIET
            )
            string(REPLACE ";" "\\;" _otool_l_safe "${_otool_l_out}")
            string(REPLACE "\n" ";" _otool_l_lines "${_otool_l_safe}")
            set(_in_rpath FALSE)
            foreach(_line IN LISTS _otool_l_lines)
                string(STRIP "${_line}" _trimmed)
                if(_trimmed STREQUAL "cmd LC_RPATH")
                    set(_in_rpath TRUE)
                elseif(_in_rpath)
                    string(FIND "${_trimmed}" "path " _path_pos)
                    if(_path_pos EQUAL 0)
                        string(SUBSTRING "${_trimmed}" 5 -1 _rest)
                        string(FIND "${_rest}" " (offset " _off_pos REVERSE)
                        if(_off_pos GREATER_EQUAL 0)
                            string(SUBSTRING "${_rest}" 0 ${_off_pos} _rpath_dir)
                        else()
                            set(_rpath_dir "${_rest}")
                        endif()
                        set(_should_delete FALSE)
                        foreach(_del_prefix IN LISTS _rpath_delete_prefixes)
                            string(FIND "${_rpath_dir}" "${_del_prefix}" _dpos)
                            if(_dpos EQUAL 0)
                                set(_should_delete TRUE)
                                break()
                            endif()
                        endforeach()
                        if(_should_delete)
                            message(STATUS "[install_runtime] Deleting RPATH from ${_file_to_fix}: ${_rpath_dir}")
                            execute_process(
                                COMMAND install_name_tool -delete_rpath "${_rpath_dir}" "${_file_to_fix}"
                                ERROR_QUIET
                            )
                        endif()
                        set(_in_rpath FALSE)
                    else()
                        string(FIND "${_trimmed}" "cmd " _cmd_pos)
                        string(FIND "${_trimmed}" "Load command " _lc_pos)
                        if(_cmd_pos EQUAL 0 OR _lc_pos EQUAL 0)
                            set(_in_rpath FALSE)
                        endif()
                    endif()
                endif()
            endforeach()

            execute_process(
                COMMAND otool -L "${_file_to_fix}"
                OUTPUT_VARIABLE _otool_out
                ERROR_QUIET
            )
            string(REPLACE ";" "\\;" _otool_safe "${_otool_out}")
            string(REPLACE "\n" ";" _otool_lines "${_otool_safe}")
            foreach(_line IN LISTS _otool_lines)
                string(LENGTH "${_line}" _line_len)
                if(_line_len EQUAL 0)
                    continue()
                endif()
                string(SUBSTRING "${_line}" 0 1 _lead_char)
                if(NOT _lead_char STREQUAL "\t" AND NOT _lead_char STREQUAL " ")
                    continue()
                endif()
                string(FIND "${_line}" " (compatibility version " _paren_pos REVERSE)
                if(_paren_pos LESS 0)
                    string(FIND "${_line}" " (" _paren_pos REVERSE)
                endif()
                if(_paren_pos LESS 0)
                    continue()
                endif()
                string(SUBSTRING "${_line}" 0 ${_paren_pos} _dep_path)
                string(STRIP "${_dep_path}" _dep_path)
                if(NOT _dep_path)
                    continue()
                endif()
                string(SUBSTRING "${_dep_path}" 0 1 _first_char)
                if(_first_char STREQUAL "@")
                    continue()
                endif()
                string(FIND "${_dep_path}" "/usr/lib/" _sys_usr)
                string(FIND "${_dep_path}" "/System/" _sys_sys)
                string(FIND "${_dep_path}" "/Library/" _sys_lib)
                if(_sys_usr EQUAL 0 OR _sys_sys EQUAL 0 OR _sys_lib EQUAL 0)
                    continue()
                endif()

                get_filename_component(_cand_name "${_dep_path}" NAME)
                list(FIND _lookup_keys "${_cand_name}" _lookup_idx)
                if(_lookup_idx EQUAL -1 AND EXISTS "${_dep_path}")
                    get_filename_component(_cand_real "${_dep_path}" REALPATH)
                    get_filename_component(_cand_real_name "${_cand_real}" NAME)
                    list(FIND _lookup_keys "${_cand_real_name}" _lookup_idx)
                endif()

                if(NOT _lookup_idx EQUAL -1)
                    list(GET _lookup_vals ${_lookup_idx} _mapped_name)
                    message(STATUS "[install_runtime] Fixing ${_file_to_fix}: ${_dep_path} -> @rpath/${_mapped_name}")
                    execute_process(
                        COMMAND install_name_tool -change "${_dep_path}" "@rpath/${_mapped_name}" "${_file_to_fix}"
                        ERROR_QUIET
                    )
                endif()
            endforeach()

            execute_process(
                COMMAND install_name_tool -add_rpath "@loader_path/" "${_file_to_fix}"
                ERROR_QUIET
            )
        endforeach()

        execute_process(
            COMMAND install_name_tool -add_rpath "@executable_path/../${_install_libdir}" "${_executable_path}"
            ERROR_QUIET
        )

        # Re-sign every modified Mach-O binary and library with an ad-hoc signature.
        foreach(_file_to_sign IN LISTS _files_to_fix)
            execute_process(
                COMMAND codesign --force --sign - "${_file_to_sign}"
                RESULT_VARIABLE _cs_rc
                ERROR_VARIABLE _cs_err
            )
            if(NOT _cs_rc EQUAL 0)
                message(FATAL_ERROR "[install_runtime] codesign failed (${_cs_rc}) for ${_file_to_sign}: ${_cs_err}")
            endif()
        endforeach()

        if(_u_deps)
            message(STATUS "[install_runtime] Unresolved dependencies (expected): ${_u_deps}")
        endif()

        message(STATUS "[install_runtime] Completed: ${_target_name}")
    ]=] COMPONENT Runtime)
endfunction()

# Linux Implementation
function(_install_runtime_linux target)
    # Set RPATH for the target - $ORIGIN allows relocation.
    set_target_properties(${target} PROPERTIES
        INSTALL_RPATH "\$ORIGIN/../${CMAKE_INSTALL_LIBDIR}"
        BUILD_WITH_INSTALL_RPATH FALSE
        INSTALL_RPATH_USE_LINK_PATH FALSE
    )

    # Bundle every dependency the platform does not ship. Distro packages
    # (apt/dpkg) install into system paths, so no prefix filter applies here.
    # LIBRARY also sets the destination and component of the bundled libraries.
    install(TARGETS ${target}
        RUNTIME_DEPENDENCIES
            # Source builds install their dependencies here; bundled libraries
            # have no RUNPATH, so transitive dependencies need this search path.
            DIRECTORIES
                "/usr/local/lib"
                "/usr/local/ssl/lib"
            # Exclude the loader and the glibc / C++ / zlib runtimes
            PRE_EXCLUDE_REGEXES
                "ld-linux.*"
                "linux-vdso.*"
            POST_EXCLUDE_REGEXES
                ".*/lib(c|m|dl|pthread|rt|resolv|nsl|util|anl|mvec)[.]so.*"
                ".*/lib(gcc_s|stdc[+][+]|atomic|z)[.]so.*"
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT Runtime
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT Runtime
    )

    # Rewrite bundled shared libraries to $ORIGIN so direct cmake --install stays relocatable.
    install(CODE "set(_install_libdir \"${CMAKE_INSTALL_LIBDIR}\")" COMPONENT Runtime)
    install(CODE [=[
        set(_lib_dest "$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/${_install_libdir}")
        find_program(_patchelf patchelf)
        if(_patchelf AND EXISTS "${_lib_dest}")
            file(GLOB _so_files "${_lib_dest}/*.so*")
            foreach(_so IN LISTS _so_files)
                if(IS_SYMLINK "${_so}" OR IS_DIRECTORY "${_so}")
                    continue()
                endif()
                execute_process(
                    COMMAND "${_patchelf}" --set-rpath "$ORIGIN" "${_so}"
                    RESULT_VARIABLE _rc
                    ERROR_VARIABLE _err
                )
                if(NOT _rc EQUAL 0)
                    message(STATUS "[install_runtime] patchelf failed on ${_so}: ${_err}")
                    message(FATAL_ERROR "[install_runtime] patchelf --set-rpath failed (${_rc}) for ${_so}")
                endif()
            endforeach()
        endif()
    ]=] COMPONENT Runtime)
endfunction()

# ==============================================================================
# install_runtime Function
# ==============================================================================
function(install_runtime)
    set(options)
    set(oneValueArgs TARGET)
    set(multiValueArgs ALLOWED_PREFIXES)
    cmake_parse_arguments(IR "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

    if(NOT IR_TARGET)
        message(FATAL_ERROR "install_runtime(): TARGET is required")
    endif()

    if(NOT TARGET ${IR_TARGET})
        message(FATAL_ERROR "install_runtime(): target '${IR_TARGET}' not found")
    endif()

    if(WIN32)
        _install_runtime_win32(${IR_TARGET})
    elseif(APPLE)
        _install_runtime_apple(${IR_TARGET} "${IR_ALLOWED_PREFIXES}")
    else()
        _install_runtime_linux(${IR_TARGET})
    endif()
endfunction()
