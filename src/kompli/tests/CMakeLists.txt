# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the MIT License.

include(GoogleTest)
find_package(GTest CONFIG REQUIRED)

add_executable(kompli-cli-tests
    KompliResultSchemaTest.cpp
    BenchmarkFormatterTest.cpp
    CliOptionsTest.cpp
    JUnitRendererTest.cpp
    TextRenderersTest.cpp
    PlanTest.cpp
    PqcBenchmarkTest.cpp
)
add_dependencies(kompli-cli-tests kompli-pqc-definitions)

target_include_directories(kompli-cli-tests PRIVATE
    ${CMAKE_SOURCE_DIR}/engine/tests
)

# The schema conformance test reads the shipped schema from the source tree.
target_compile_definitions(kompli-cli-tests PRIVATE
    KOMPLI_RESULT_SCHEMA_PATH="${CMAKE_CURRENT_SOURCE_DIR}/../kompli-result.schema.json"
    KOMPLI_PQC_DIR="${pqc_dir}"
)

target_link_libraries(kompli-cli-tests
    GTest::gtest
    GTest::gtest_main
    GTest::gmock
    pthread
    kompli-cli-lib
    pugixml::pugixml
)

gtest_discover_tests(kompli-cli-tests XML_OUTPUT_DIR ${GTEST_OUTPUT_DIR})
add_test(NAME PqcCliTest COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/PqcCliTest.py" $<TARGET_FILE:kompli> "${pqc_dir}")
set_tests_properties(PqcCliTest PROPERTIES SKIP_RETURN_CODE 77)
