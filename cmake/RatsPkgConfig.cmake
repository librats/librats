# rats.pc: the link line of an installed librats, for builds that do not use CMake.
#
# A static librats is not one archive: it needs libdegitx's archives and the
# system libraries that both link. CMake consumers get all of that from the
# exported targets; everyone else (node-gyp, Cargo, a Makefile, an Xcode project)
# reads it from this file, either through pkg-config or by parsing the Libs line.
#
# The list is not written by hand. rats_write_pkg_config() walks the link graph of
# the `rats` target, so a component that librats starts to use, or a system library
# libdegitx adds, shows up here without anyone editing this file.

include_guard(GLOBAL)

# Depth-first over `item`'s link dependencies. Each static library is appended to
# _RATS_PC_ARCHIVES after everything it depends on (post-order); reversed, that is
# the order a single-pass linker (GNU ld) needs: every archive before the archives
# it uses. Non-target items are system libraries or linker flags, kept in first-seen
# order.
function(_rats_pc_visit item)
    if(item MATCHES "^\\$<LINK_ONLY:(.+)>$")
        set(item "${CMAKE_MATCH_1}")
    endif()
    if(NOT TARGET "${item}")
        get_property(system GLOBAL PROPERTY _RATS_PC_SYSTEM)
        if(NOT item IN_LIST system)
            set_property(GLOBAL APPEND PROPERTY _RATS_PC_SYSTEM "${item}")
        endif()
        return()
    endif()

    get_target_property(aliased "${item}" ALIASED_TARGET)
    if(aliased)
        set(item "${aliased}")
    endif()
    get_property(visited GLOBAL PROPERTY _RATS_PC_VISITED)
    if(item IN_LIST visited)
        return()
    endif()
    set_property(GLOBAL APPEND PROPERTY _RATS_PC_VISITED "${item}")

    get_target_property(type "${item}" TYPE)
    get_target_property(imported "${item}" IMPORTED)
    if(type STREQUAL "INTERFACE_LIBRARY")
        get_target_property(deps "${item}" INTERFACE_LINK_LIBRARIES)
    elseif(type STREQUAL "STATIC_LIBRARY" AND NOT imported)
        # All of it, PRIVATE included: an archive's private dependencies still have
        # to be on the final link line.
        get_target_property(deps "${item}" LINK_LIBRARIES)
    else()
        # An imported library (libdegitx found with find_package, for one) has a file
        # this project knows nothing about. Such a build is a CMake consumer anyway.
        set_property(GLOBAL PROPERTY _RATS_PC_UNSUPPORTED "${item}")
        return()
    endif()
    foreach(dep IN LISTS deps)
        if(dep)
            _rats_pc_visit("${dep}")
        endif()
    endforeach()
    if(type STREQUAL "STATIC_LIBRARY")
        set_property(GLOBAL APPEND PROPERTY _RATS_PC_ARCHIVES "${item}")
    endif()
endfunction()

# Generates rats.pc for `target` (the `rats` library) and installs it into
# <libdir>/pkgconfig.
function(rats_write_pkg_config target)
    set_property(GLOBAL PROPERTY _RATS_PC_VISITED "")
    set_property(GLOBAL PROPERTY _RATS_PC_ARCHIVES "")
    set_property(GLOBAL PROPERTY _RATS_PC_SYSTEM "")
    set_property(GLOBAL PROPERTY _RATS_PC_UNSUPPORTED "")

    get_target_property(type "${target}" TYPE)
    if(type STREQUAL "SHARED_LIBRARY")
        # The shared library already contains libdegitx and is linked against the
        # system libraries; a consumer links it alone.
        set(libs "-l$<TARGET_FILE_BASE_NAME:${target}>")
    else()
        get_target_property(deps "${target}" LINK_LIBRARIES)
        foreach(dep IN LISTS deps)
            if(dep)
                _rats_pc_visit("${dep}")
            endif()
        endforeach()
        get_property(unsupported GLOBAL PROPERTY _RATS_PC_UNSUPPORTED)
        if(unsupported)
            message(STATUS "librats: rats.pc is not installed: `${target}` links the imported "
                           "library ${unsupported}, whose file only its own package knows")
            return()
        endif()

        set(libs "-l$<TARGET_FILE_BASE_NAME:${target}>")
        get_property(archives GLOBAL PROPERTY _RATS_PC_ARCHIVES)
        list(REVERSE archives)
        foreach(archive IN LISTS archives)
            string(APPEND libs " -l$<TARGET_FILE_BASE_NAME:${archive}>")
        endforeach()
        get_property(system GLOBAL PROPERTY _RATS_PC_SYSTEM)
        foreach(item IN LISTS system)
            if(item MATCHES "^-" OR IS_ABSOLUTE "${item}")
                string(APPEND libs " ${item}")   # a flag (-pthread) or a full path
            else()
                string(APPEND libs " -l${item}")
            endif()
        endforeach()
    endif()

    # prefix relative to the .pc file, so the installed tree can be moved.
    file(RELATIVE_PATH pc_to_prefix
         "${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "${CMAKE_INSTALL_PREFIX}")
    string(REGEX REPLACE "/$" "" pc_to_prefix "${pc_to_prefix}")
    set(RATS_PC_PREFIX "\${pcfiledir}/${pc_to_prefix}")
    set(RATS_PC_LIBS "${libs}")
    configure_file("${PROJECT_SOURCE_DIR}/cmake/rats.pc.in"
                   "${PROJECT_BINARY_DIR}/pkgconfig/rats.pc.in" @ONLY)
    file(GENERATE OUTPUT "${PROJECT_BINARY_DIR}/pkgconfig/rats.pc"
                  INPUT "${PROJECT_BINARY_DIR}/pkgconfig/rats.pc.in")
    install(FILES "${PROJECT_BINARY_DIR}/pkgconfig/rats.pc"
            DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
endfunction()
