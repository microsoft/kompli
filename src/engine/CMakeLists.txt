# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

project(kompli-engine)
if (CMAKE_COMPILER_IS_GNUCC AND CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 7.0)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wshadow=local")
endif()

# Find Lua via vcpkg
find_package(Lua REQUIRED)
if(TARGET lua-cpp)
    set(LUA_CPP_TARGET lua-cpp)
elseif(TARGET unofficial::lua::lua-cpp)
    set(LUA_CPP_TARGET unofficial::lua::lua-cpp)
else()
    message(FATAL_ERROR "Lua C++ runtime is required")
endif()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)

set(PROCEDURES
    procedures/AideAttributes.cpp
    procedures/AksCommand.cpp
    procedures/NoShellAccountsLocked.cpp
    procedures/AuditdRules.cpp
    procedures/AuditdWatch.cpp
    procedures/PasswdGroupsExist.cpp
    procedures/ApparmorProfileState.cpp
    procedures/CryptoPolicy.cpp
    procedures/DconfValue.cpp
    procedures/ShellTimeout.cpp
    procedures/DefaultUmask.cpp
    procedures/FileExists.cpp
    procedures/FileSymlinkTarget.cpp
    procedures/FilePermissions.cpp
    procedures/FilesystemMountOption.cpp
    procedures/FirewalldZoneTargets.cpp
    procedures/FirewallOpenPorts.cpp
    procedures/UniqueGroupId.cpp
    procedures/GsettingsValue.cpp
    procedures/IkeProposal.cpp
    procedures/UserDotFilePermissions.cpp
    procedures/UserHomeDirectoryPermissions.cpp
    procedures/KernelModule.cpp
    procedures/LogFilePermissions.cpp
    procedures/LoginDefsOption.cpp
    procedures/MountPointExists.cpp
    procedures/NetworkInterfaceFlag.cpp
    procedures/MtaLocalOnly.cpp
    procedures/NameserverCount.cpp
    procedures/NoDuplicateEntries.cpp
    procedures/NoShadowPrimaryGroup.cpp
    procedures/NoUnownedFiles.cpp
    procedures/NoWorldWritableFiles.cpp
    procedures/PasswordChangeDate.cpp
    procedures/PasswordPolicyOption.cpp
    procedures/ReviewEvidence.cpp
    procedures/RootPathSecurity.cpp
    procedures/SshdAlgorithm.cpp
    procedures/SshdOption.cpp
    procedures/SysctlValue.cpp
    procedures/SystemAccountShell.cpp
    procedures/UniqueUserId.cpp
    procedures/WirelessDisabled.cpp
    procedures/XdmcpDisabled.cpp
    procedures/CommandOutputMatch.cpp
    procedures/FileRegexMatch.cpp
    procedures/PackageInstalled.cpp
    procedures/BenchmarkSettings.cpp
    procedures/SCE.cpp
    procedures/SystemdConfig.cpp
    procedures/SystemdUnitState.cpp
    procedures/TlsAlgorithm.cpp
    procedures/TestingProcedures.cpp
    procedures/UfwStatus.cpp
    procedures/ShadowField.cpp
    procedures/SshKeyPermissions.cpp
)
set(SCHEMAS
    procedures/AideAttributes.schema.json
    procedures/AksCommand.schema.json
    procedures/NoShellAccountsLocked.schema.json
    procedures/AuditdRules.schema.json
    procedures/AuditdWatch.schema.json
    procedures/PasswdGroupsExist.schema.json
    procedures/ApparmorProfileState.schema.json
    procedures/CryptoPolicy.schema.json
    procedures/DconfValue.schema.json
    procedures/ShellTimeout.schema.json
    procedures/DefaultUmask.schema.json
    procedures/FileExists.schema.json
    procedures/FileSymlinkTarget.schema.json
    procedures/FilePermissions.schema.json
    procedures/FilesystemMountOption.schema.json
    procedures/FirewalldZoneTargets.schema.json
    procedures/FirewallOpenPorts.schema.json
    procedures/UniqueGroupId.schema.json
    procedures/GsettingsValue.schema.json
    procedures/IkeProposal.schema.json
    procedures/UserDotFilePermissions.schema.json
    procedures/UserHomeDirectoryPermissions.schema.json
    procedures/KernelModule.schema.json
    procedures/LogFilePermissions.schema.json
    procedures/LoginDefsOption.schema.json
    procedures/MountPointExists.schema.json
    procedures/NetworkInterfaceFlag.schema.json
    procedures/MtaLocalOnly.schema.json
    procedures/NameserverCount.schema.json
    procedures/NoDuplicateEntries.schema.json
    procedures/NoShadowPrimaryGroup.schema.json
    procedures/NoUnownedFiles.schema.json
    procedures/NoWorldWritableFiles.schema.json
    procedures/PasswordChangeDate.schema.json
    procedures/PasswordPolicyOption.schema.json
    procedures/ReviewEvidence.schema.json
    procedures/RootPathSecurity.schema.json
    procedures/SshdAlgorithm.schema.json
    procedures/SshdOption.schema.json
    procedures/SysctlValue.schema.json
    procedures/SystemAccountShell.schema.json
    procedures/UniqueUserId.schema.json
    procedures/WirelessDisabled.schema.json
    procedures/XdmcpDisabled.schema.json
    procedures/CommandOutputMatch.schema.json
    procedures/FileRegexMatch.schema.json
    procedures/PackageInstalled.schema.json
    procedures/BenchmarkSettings.schema.json
    procedures/SCE.schema.json
    procedures/SystemdConfig.schema.json
    procedures/SystemdUnitState.schema.json
    procedures/TlsAlgorithm.schema.json
    procedures/TestingProcedures.schema.json
    procedures/UfwStatus.schema.json
    procedures/ShadowField.schema.json
    procedures/SshKeyPermissions.schema.json
)

# Check that all globbed procedures are in the PROCEDURES list
file(GLOB GLOBBED_PROCEDURES RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} procedures/*.cpp)
foreach(proc ${GLOBBED_PROCEDURES})
    if (NOT proc IN_LIST PROCEDURES)
        message(SEND_ERROR "Globbed procedure ${proc} is not in the PROCEDURES list.")
    endif()
endforeach()

# Check that every procedure has a corresponding schema
foreach(proc ${PROCEDURES})
    get_filename_component(proc_name ${proc} NAME_WE)
    set(schema_name "procedures/${proc_name}.schema.json")
    if(NOT schema_name IN_LIST SCHEMAS)
        message(SEND_ERROR "Procedure ${proc} does not have a corresponding schema file: ${schema_name}")
    endif()
endforeach()

# Gather procedure headers as inputs for the interface generator
file(GLOB PROCEDURE_HEADERS CONFIGURE_DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/procedures/*.h)

# Generate ProcedureMap.h and ProcedureMap.cpp from procedure headers
add_custom_command(
    OUTPUT
        ${CMAKE_CURRENT_SOURCE_DIR}/ProcedureMap.h
        ${CMAKE_CURRENT_SOURCE_DIR}/ProcedureMap.cpp
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/GenInterface.py
    DEPENDS
        ${CMAKE_CURRENT_SOURCE_DIR}/GenInterface.py
        ${PROCEDURE_HEADERS}
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMENT "Generating compliance engine interface (ProcedureMap.h/cpp)"
    VERBATIM)

add_custom_target(kompli-engine-schema-prep
    SOURCES ${SCHEMAS}
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_BINARY_DIR}/schema
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_BINARY_DIR}/schema/procedures
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${CMAKE_CURRENT_SOURCE_DIR}/payload.schema.json ${CMAKE_CURRENT_BINARY_DIR}/schema
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${CMAKE_CURRENT_SOURCE_DIR}/benchmark.schema.json ${CMAKE_CURRENT_BINARY_DIR}/schema
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${SCHEMAS} ${CMAKE_CURRENT_BINARY_DIR}/schema/procedures)

add_custom_target(kompli-engine-schema
    BYPRODUCTS ${CMAKE_CURRENT_BINARY_DIR}/ComplianceEngineSchema.zip
    COMMAND ${CMAKE_COMMAND} -E tar "cvf" ${CMAKE_CURRENT_BINARY_DIR}/ComplianceEngineSchema.zip . --format=zip
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/schema
    DEPENDS kompli-engine-schema-prep)
set_property(TARGET kompli-engine-schema PROPERTY OUTPUT ComplianceEngineSchema.zip)

add_library(kompli-engine STATIC
    AlgorithmList.cpp
    AtomicFile.cpp
    Base64.cpp
    BenchmarkInfo.cpp
    BindingParsers.cpp
    CommonContext.cpp
    MCInterface.cpp
    ContextInterface.cpp
    DirTools.cpp
    DistributionInfo.cpp
    DlTools.cpp
    Engine.cpp
    Evaluator.cpp
    FileObjectCollector.cpp
    FileTreeWalk.cpp
    GuestConfigurationContext.cpp
    FilesystemScanner.cpp
    GroupsIterator.cpp
    Indicators.cpp
    JsonWrapper.cpp
    KernelModuleTools.cpp
    ListValidShells.cpp
    LuaEvaluator.cpp
    LuaProcedures.cpp
    NetworkTools.cpp
    PasswordEntriesIterator.cpp
    parsers/CertificateAlgorithms.cpp
    parsers/LoginDefs.cpp
    PasswordCreditUnionEvidence.cpp
    parsers/NameserverSelection.cpp
    parsers/NginxTls.cpp
    parsers/Swanctl.cpp
    Pattern.cpp
    Procedure.cpp
    ProcedureMap.cpp
    Result.cpp
    ResultEvidence.cpp
    SshdConfig.cpp
    StringTools.cpp
    SystemdCatConfig.cpp
    Telemetry.cpp
    TemporaryDirectory.cpp
    Users.cpp
    UsersIterator.cpp
    ${PROCEDURES}
    )

set_property(TARGET kompli-engine PROPERTY POSITION_INDEPENDENT_CODE ON)

target_link_libraries(kompli-engine PRIVATE
    logging
    commonutils
    parsonlib
    OpenSSL::Crypto
    ${LUA_CPP_TARGET}
    )

target_include_directories(kompli-engine PUBLIC
    ${MODULES_INC_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${LUA_INCLUDE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/procedures
)
