# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

add_compile_options("-Wno-unused-const-variable")

project(kompli-engine-tests)

include(GoogleTest)
find_package(GTest CONFIG REQUIRED)

# Independently check each class's copy operations and unsupported payloads
# against its own valid C++11 translation unit before accepting failures.
set(wrapper_compile_flags
    "-DCMAKE_CXX_STANDARD:STRING=11"
    "-DCMAKE_CXX_STANDARD_REQUIRED:BOOL=ON"
    "-DCMAKE_CXX_EXTENSIONS:BOOL=OFF"
)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
set(variant_compile_case_source "${CMAKE_CURRENT_SOURCE_DIR}/VariantCompileCase.cpp")
set(optional_compile_case_dir "${CMAKE_CURRENT_SOURCE_DIR}/compile")
set(optional_control_source "${optional_compile_case_dir}/OptionalControl.cpp")
set(optional_rejects_copy_of_move_only_source "${optional_compile_case_dir}/OptionalRejectsCopyOfMoveOnly.cpp")
set(optional_rejects_assignment_of_move_only_source "${optional_compile_case_dir}/OptionalRejectsAssignmentOfMoveOnly.cpp")
set(optional_rejects_const_mutation_source "${optional_compile_case_dir}/OptionalRejectsConstMutation.cpp")
set(optional_rejects_void_source "${optional_compile_case_dir}/OptionalRejectsVoid.cpp")
set(optional_rejects_reference_source "${optional_compile_case_dir}/OptionalRejectsReference.cpp")
set(optional_rejects_throwing_move_source "${optional_compile_case_dir}/OptionalRejectsThrowingMove.cpp")
set(optional_rejects_throwing_destructor_source "${optional_compile_case_dir}/OptionalRejectsThrowingDestructor.cpp")
set(optional_rejects_const_rvalue_value_access_source "${optional_compile_case_dir}/OptionalRejectsConstRvalueValueAccess.cpp")
set(optional_rejects_const_rvalue_arrow_access_source "${optional_compile_case_dir}/OptionalRejectsConstRvalueArrowAccess.cpp")

# Result's cases live one per file under compile/, named for what each one
# checks, so a missing/renamed case is a path that doesn't exist rather than
# a silently-skipped preprocessor branch.
set(result_compile_case_dir "${CMAKE_CURRENT_SOURCE_DIR}/compile")
set(result_void_control_source "${result_compile_case_dir}/ResultVoidControl.cpp")
set(result_void_rejects_value_access_source "${result_compile_case_dir}/ResultVoidRejectsValueAccess.cpp")
set(result_void_rejects_default_construction_source "${result_compile_case_dir}/ResultVoidRejectsDefaultConstruction.cpp")
set(result_void_rejects_empty_brace_return_source "${result_compile_case_dir}/ResultVoidRejectsEmptyBraceReturn.cpp")
set(result_void_rejects_const_rvalue_error_access_source "${result_compile_case_dir}/ResultVoidRejectsConstRvalueErrorAccess.cpp")
set(result_control_source "${result_compile_case_dir}/ResultControl.cpp")
set(result_rejects_copy_of_move_only_source "${result_compile_case_dir}/ResultRejectsCopyOfMoveOnly.cpp")
set(result_rejects_assignment_of_move_only_source "${result_compile_case_dir}/ResultRejectsAssignmentOfMoveOnly.cpp")
set(result_rejects_const_mutation_source "${result_compile_case_dir}/ResultRejectsConstMutation.cpp")
set(result_rejects_reference_source "${result_compile_case_dir}/ResultRejectsReference.cpp")
set(result_rejects_error_as_value_source "${result_compile_case_dir}/ResultRejectsErrorAsValue.cpp")
set(result_rejects_implicit_integer_error_source "${result_compile_case_dir}/ResultRejectsImplicitIntegerError.cpp")
set(result_rejects_throwing_move_source "${result_compile_case_dir}/ResultRejectsThrowingMove.cpp")
set(result_rejects_throwing_destructor_source "${result_compile_case_dir}/ResultRejectsThrowingDestructor.cpp")
set(result_rejects_const_rvalue_value_access_source "${result_compile_case_dir}/ResultRejectsConstRvalueValueAccess.cpp")
set(result_rejects_const_rvalue_error_access_source "${result_compile_case_dir}/ResultRejectsConstRvalueErrorAccess.cpp")
set(result_rejects_const_rvalue_arrow_access_source "${result_compile_case_dir}/ResultRejectsConstRvalueArrowAccess.cpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${variant_compile_case_source}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../Variant.hpp"
    "${result_void_control_source}"
    "${result_void_rejects_value_access_source}"
    "${result_void_rejects_default_construction_source}"
    "${result_void_rejects_empty_brace_return_source}"
    "${result_void_rejects_const_rvalue_error_access_source}"
    "${optional_control_source}"
    "${optional_rejects_copy_of_move_only_source}"
    "${optional_rejects_assignment_of_move_only_source}"
    "${optional_rejects_const_mutation_source}"
    "${optional_rejects_void_source}"
    "${optional_rejects_reference_source}"
    "${optional_rejects_throwing_move_source}"
    "${optional_rejects_throwing_destructor_source}"
    "${optional_rejects_const_rvalue_value_access_source}"
    "${optional_rejects_const_rvalue_arrow_access_source}"
    "${result_control_source}"
    "${result_rejects_copy_of_move_only_source}"
    "${result_rejects_assignment_of_move_only_source}"
    "${result_rejects_const_mutation_source}"
    "${result_rejects_reference_source}"
    "${result_rejects_error_as_value_source}"
    "${result_rejects_implicit_integer_error_source}"
    "${result_rejects_throwing_move_source}"
    "${result_rejects_throwing_destructor_source}"
    "${result_rejects_const_rvalue_value_access_source}"
    "${result_rejects_const_rvalue_error_access_source}"
    "${result_rejects_const_rvalue_arrow_access_source}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../Optional.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/../Result.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/../TypeTraits.h"
)

# The diagnostic argument accepts literal alternatives separated by |.
# Require a specific compiler diagnostic after the negative case fails.
function(require_compile_diagnostic subject case_name diagnostic)
    string(REPLACE "|" ";" diagnostic_alternatives "${diagnostic}")
    foreach(expected IN LISTS diagnostic_alternatives)
        string(FIND "${compile_output}" "${expected}" diagnostic_position)
        if(NOT diagnostic_position EQUAL -1)
            return()
        endif()
    endforeach()
    message(FATAL_ERROR "${subject} ${case_name} failed for the wrong reason:\n${compile_output}")
endfunction()

function(check_wrapper_compile_case subject source case_number case_name diagnostic)
    string(TOLOWER "${subject}" subject_lower)
    string(TOUPPER "${subject}" subject_upper)
    if(case_number EQUAL 0)
        set(result_var "${subject_lower}_compile_control")
        set(case_dir "control")
    else()
        set(result_var "${subject_lower}_compile_case_${case_number}")
        set(case_dir "${case_number}")
    endif()
    try_compile(${result_var}
        "${CMAKE_CURRENT_BINARY_DIR}/${subject_lower}-compile/${case_dir}"
        "${source}"
        CMAKE_FLAGS ${wrapper_compile_flags}
        COMPILE_DEFINITIONS "-D${subject_upper}_COMPILE_CASE=${case_number}"
        OUTPUT_VARIABLE compile_output
    )
    if(case_number EQUAL 0)
        if(NOT ${result_var})
            message(FATAL_ERROR "${subject} compile control failed:\n${compile_output}")
        endif()
        message(STATUS "${subject} C++11 compile control: passed")
        return()
    endif()
    if(${result_var})
        message(FATAL_ERROR "${subject} ${case_name} unexpectedly compiled")
    endif()
    require_compile_diagnostic("${subject}" "${case_name}" "${diagnostic}")
    message(STATUS "${subject} C++11 negative compile ${case_name}: rejected as expected")
endfunction()

check_wrapper_compile_case(Variant "${variant_compile_case_source}" 0 "control" "")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 1 "empty list" "Variant requires at least one alternative")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 2 "cv duplicate" "Variant alternatives must be distinct, ignoring cv")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 3 "rvalue reference" "Variant cannot hold rvalue references")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 4 "void" "Variant cannot hold void")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 5 "throwing move" "Variant requires nonthrowing move constructors")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 6 "deleted move assignment" "Variant requires nonthrowing move assignment")
# In C++11, is_nothrow_move_constructible is already false for a throwing
# destructor, even when its move constructor is explicitly noexcept.
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 7 "throwing destructor" "Variant requires nonthrowing move constructors")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 8 "unlisted Is" "Variant query requires a listed alternative")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 9 "cv-mismatched Is" "Variant query requires the exact listed cv-qualified type")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 10 "unlisted As" "Variant query requires a listed alternative")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 11 "cv-mismatched As" "Variant query requires the exact listed cv-qualified type")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 12 "temporary reference binding" "Variant rejects temporary reference binding")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 13 "const rvalue reference binding" "Variant rejects const rvalue reference binding")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 14 "const to mutable reference binding" "Variant rejects const to mutable reference binding")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 15 "numeric reference conversion" "Variant rejects numeric reference conversion")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 16 "derived reference conversion" "Variant rejects derived reference conversion")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 17 "unlisted reference Get" "Variant query requires a listed alternative")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 18 "cv-mismatched reference Get" "Variant query requires the exact listed cv-qualified type")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 19 "unlisted reference Is" "Variant query requires a listed alternative")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 20 "unlisted reference As" "Variant query requires a listed alternative")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 21 "cv-mismatched reference Is" "Variant query requires the exact listed cv-qualified type")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 22 "cv-mismatched reference As" "Variant query requires the exact listed cv-qualified type")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 23 "unlisted value Get" "Variant query requires a listed alternative")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 24 "cv-mismatched value Get" "Variant query requires the exact listed cv-qualified type")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 25 "non-exhaustive Visit" "Variant visitor must handle every alternative with the declared return type")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 26 "inconsistent Visit result" "Variant visitor must handle every alternative with the declared return type")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 27 "throwing move assignment" "Variant requires nonthrowing move assignment")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 28 "const rvalue Get" "call to deleted member function|use of deleted function")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 29 "const rvalue As" "call to deleted function|use of deleted function")
check_wrapper_compile_case(Variant "${variant_compile_case_source}" 30 "temporary reference Visit" "call to deleted member function|use of deleted function")

check_wrapper_compile_case(ResultVoid "${result_void_control_source}" 0 "control" "")
check_wrapper_compile_case(ResultVoid "${result_void_rejects_value_access_source}" 4 "void Value access" "no member named 'Value'|no member named ‘Value’")
check_wrapper_compile_case(ResultVoid "${result_void_rejects_default_construction_source}" 7 "void default construction" "calling a private constructor|is private within this context")
check_wrapper_compile_case(ResultVoid "${result_void_rejects_empty_brace_return_source}" 8 "void empty-brace return" "calling a private constructor|is private within this context")
check_wrapper_compile_case(ResultVoid "${result_void_rejects_const_rvalue_error_access_source}" 15 "const rvalue Error access" "call to deleted member function|use of deleted function")

check_wrapper_compile_case(Optional "${optional_control_source}" 0 "control" "")
check_wrapper_compile_case(Optional "${optional_rejects_copy_of_move_only_source}" 1 "move-only copy construction" "call to implicitly-deleted copy constructor of 'Optional<|Kompli::Optional<T>::Optional(const Kompli::Optional<T>&)")
check_wrapper_compile_case(Optional "${optional_rejects_assignment_of_move_only_source}" 2 "move-only copy assignment" "copy assignment operator of 'Optional<|Kompli::Optional<T>& Kompli::Optional<T>::operator=(const Kompli::Optional<T>&)")
check_wrapper_compile_case(Optional "${optional_rejects_const_mutation_source}" 3 "const mutation" "cannot assign to return value|assignment of read-only location")
check_wrapper_compile_case(Optional "${optional_rejects_void_source}" 4 "void" "Optional cannot hold void")
check_wrapper_compile_case(Optional "${optional_rejects_reference_source}" 5 "reference" "Optional cannot hold references")
check_wrapper_compile_case(Optional "${optional_rejects_throwing_move_source}" 6 "throwing move" "Optional requires a nonthrowing move constructor")
check_wrapper_compile_case(Optional "${optional_rejects_throwing_destructor_source}" 7 "throwing destructor" "Optional requires a nonthrowing destructor")
check_wrapper_compile_case(Optional "${optional_rejects_const_rvalue_value_access_source}" 8 "const rvalue Value access" "call to deleted member function|use of deleted function")
check_wrapper_compile_case(Optional "${optional_rejects_const_rvalue_arrow_access_source}" 9 "const rvalue arrow access" "call to deleted member function|use of deleted function")

check_wrapper_compile_case(Result "${result_control_source}" 0 "control" "")
check_wrapper_compile_case(Result "${result_rejects_copy_of_move_only_source}" 1 "move-only copy construction" "call to implicitly-deleted copy constructor of 'Result<|Kompli::Result<T>::Result(const Kompli::Result<T>&)")
check_wrapper_compile_case(Result "${result_rejects_assignment_of_move_only_source}" 2 "move-only copy assignment" "cannot be assigned because its copy assignment operator is implicitly deleted|Kompli::Result<T>& Kompli::Result<T>::operator=(const Kompli::Result<T>&)")
check_wrapper_compile_case(Result "${result_rejects_const_mutation_source}" 3 "const mutation" "cannot assign to return value|assignment of read-only location")
check_wrapper_compile_case(Result "${result_rejects_reference_source}" 5 "reference" "Result cannot hold references")
check_wrapper_compile_case(Result "${result_rejects_error_as_value_source}" 6 "Error value" "Result cannot hold Error as its value type")
check_wrapper_compile_case(Result "${result_rejects_implicit_integer_error_source}" 9 "implicit integer Error" "no viable conversion|to non-scalar type")
check_wrapper_compile_case(Result "${result_rejects_throwing_move_source}" 10 "throwing move" "Result requires a nonthrowing move constructor")
check_wrapper_compile_case(Result "${result_rejects_throwing_destructor_source}" 11 "throwing destructor" "Result requires a nonthrowing destructor")
check_wrapper_compile_case(Result "${result_rejects_const_rvalue_value_access_source}" 12 "const rvalue Value access" "call to deleted member function|use of deleted function")
check_wrapper_compile_case(Result "${result_rejects_const_rvalue_error_access_source}" 13 "const rvalue Error access" "call to deleted member function|use of deleted function")
check_wrapper_compile_case(Result "${result_rejects_const_rvalue_arrow_access_source}" 14 "const rvalue arrow access" "call to deleted member function|use of deleted function")

set(PROCEDURES
    procedures/AideAttributesTest.cpp
    procedures/AksCommandTest.cpp
    procedures/AuditdRulesTest.cpp
    procedures/AuditdWatchTest.cpp
    procedures/NoShellAccountsLockedTest.cpp
    procedures/ApparmorProfileStateTest.cpp
    procedures/DconfValueTest.cpp
    procedures/ShellTimeoutTest.cpp
    procedures/DefaultUmaskTest.cpp
    procedures/FileExistsTest.cpp
    procedures/FileSymlinkTargetTest.cpp
    procedures/FilePermissionsTest.cpp
    procedures/FilesystemMountOptionTest.cpp
    procedures/FirewalldZoneTargetsTest.cpp
    procedures/FirewallOpenPortsTest.cpp
    procedures/KernelModuleTest.cpp
    procedures/LogFilePermissionsTest.cpp
    procedures/LoginDefsOptionTest.cpp
    procedures/UniqueGroupIdTest.cpp
    procedures/GsettingsValueTest.cpp
    procedures/MountPointExistsTest.cpp
    procedures/NetworkInterfaceFlagTest.cpp
    procedures/MtaLocalOnlyTest.cpp
    procedures/NameserverCountTest.cpp
    procedures/NoDuplicateEntriesTest.cpp
    procedures/NoWorldWritableFilesTest.cpp
    procedures/PasswordChangeDateTest.cpp
    procedures/PasswordPolicyOptionTest.cpp
    procedures/NoUnownedFilesTest.cpp
    procedures/RootPathSecurityTest.cpp
    procedures/SshKeyPermissionsTest.cpp
    procedures/SshdOptionTest.cpp
    procedures/SshdOptionRemediationTest.cpp
    procedures/SysctlValueTest.cpp
    procedures/SystemAccountShellTest.cpp
    procedures/UniqueUserIdTest.cpp
    procedures/WirelessDisabledTest.cpp
    procedures/XdmcpDisabledTest.cpp
    procedures/CommandOutputMatchTest.cpp
    procedures/FileRegexMatchTest.cpp
    procedures/PackageInstalledTest.cpp
    procedures/SystemdConfigTest.cpp
    procedures/SystemdUnitStateTest.cpp
    procedures/ufwStatusTest.cpp
    procedures/ShadowFieldTest.cpp
)

# Check that all globbed procedures are in the PROCEDURES list
file(GLOB GLOBBED_PROCEDURES RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} procedures/*.cpp)
foreach(proc ${GLOBBED_PROCEDURES})
    if (NOT proc IN_LIST PROCEDURES)
        message(SEND_ERROR "Globbed procedure ${proc} is not in the PROCEDURES list.")
    endif()
endforeach()

add_executable(kompli-engine-tests
    CliContextTest.cpp
    Base64Test.cpp
    BenchmarkInfoTest.cpp
    BindingsTest.cpp
    CommonContextTest.cpp
    ComplianceEngineLoadUnloadTest.cpp
    ComplianceEngineTest.cpp
    DirToolsTest.cpp
    EngineTelemetryTest.cpp
    DistributionInfoTest.cpp
    EngineTest.cpp
    EvaluatorTest.cpp
    FileObjectCollectorTest.cpp
    FilesystemScannerTest.cpp
    JsonWrapperTest.cpp
    LuaEvaluatorTest.cpp
    LuaProceduresTest.cpp
    NetworkToolsTest.cpp
    NumericFileGroupTest.cpp
    OptionalTest.cpp
    RangesTest.cpp
    VariableResolverTest.cpp
    parsers/LoginDefsTest.cpp
    parsers/NameserverSelectionTest.cpp
    RegexTest.cpp
    ResultTest.cpp
    ResultEvidenceTest.cpp
    StringToolsTest.cpp
    TemporaryDirectoryTest.cpp
    UsersIteratorTest.cpp
    VariantTest.cpp
    ${PROCEDURES}
)
# for ProcedureMap.h
include_directories(${CMAKE_CURRENT_BINARY_DIR}/../src/lib)
include_directories(${CMAKE_CURRENT_BINARY_DIR}/../src/lib/procedures)
include_directories(${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(kompli-engine-tests
    GTest::gtest
    GTest::gtest_main
    GTest::gmock
    GTest::gmock_main
    pthread
    kompli-engine
    logging
    commonutils
    parsonlib
)

# Allocation-fault tests replace the global operator new, so they get their own
# executable; CTest runs it together with the other tests.
add_executable(result-allocation-test ResultAllocationTest.cpp)
target_link_libraries(result-allocation-test PRIVATE GTest::gtest_main)
gtest_discover_tests(result-allocation-test XML_OUTPUT_DIR ${GTEST_OUTPUT_DIR})

# Exercise distribution PAM modules (including chrooted libcrypt) in a native
# process without ASan interposition. Engine code stays in kompli-engine-tests.
add_executable(pam-integration-test PamIntegrationTest.cpp ../TemporaryDirectory.cpp)
target_include_directories(pam-integration-test PRIVATE .. ../../common/commonutils)
target_compile_options(pam-integration-test PRIVATE -fno-sanitize=address)
target_link_options(pam-integration-test PRIVATE -fno-sanitize=address)
target_link_libraries(pam-integration-test PRIVATE GTest::gtest_main ${CMAKE_DL_LIBS})
gtest_discover_tests(pam-integration-test XML_OUTPUT_DIR ${GTEST_OUTPUT_DIR})

gtest_discover_tests(kompli-engine-tests
    XML_OUTPUT_DIR ${GTEST_OUTPUT_DIR}
    TEST_LIST kompli_engine_tests
)
set_property(DIRECTORY APPEND PROPERTY TEST_INCLUDE_FILES ${CMAKE_CURRENT_SOURCE_DIR}/CTestProperties.cmake)
