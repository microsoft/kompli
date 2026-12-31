# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

set(pqc_definitions)
foreach(profile transition readiness)
    foreach(platform ubuntu-24.04 rhel-9)
        list(APPEND pqc_definitions "${pqc_dir}/pqc-${profile}-${platform}.benchmark.json")
    endforeach()
endforeach()
add_custom_command(
    OUTPUT ${pqc_definitions}
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/generate.py" "${pqc_dir}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/generate.py"
    VERBATIM)
add_custom_target(kompli-pqc-definitions DEPENDS ${pqc_definitions})
install(FILES ${pqc_definitions} DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/kompli/definitions")
install(DIRECTORY DESTINATION "${CMAKE_INSTALL_SYSCONFDIR}/kompli/plans" DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
