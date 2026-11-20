# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

add_subdirectory(${CMAKE_SOURCE_DIR}/engine lib)
add_subdirectory(so)

if (BUILD_KOMPLI_CLI OR BUILD_KOMPLID)
    add_subdirectory(${CMAKE_SOURCE_DIR}/benchmarkio benchmarkio)
    add_subdirectory(${CMAKE_SOURCE_DIR}/kompli kompli)
    if(BUILD_KOMPLID OR BUILD_KOMPLI_DAEMON_CLIENT)
        add_subdirectory(${CMAKE_SOURCE_DIR}/komplid komplid)
    endif()
    if(BUILD_TESTS AND BUILD_KOMPLI_CLI)
        add_subdirectory(${CMAKE_SOURCE_DIR}/tools/lua-evaluator lua-evaluator)
    endif()
endif()
