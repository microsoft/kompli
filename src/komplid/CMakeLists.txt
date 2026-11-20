# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
include(GNUInstallDirs)
find_package(Protobuf CONFIG REQUIRED)
find_package(gRPC CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

set(proto ${CMAKE_CURRENT_SOURCE_DIR}/kompli.proto)
set(bindings ${CMAKE_CURRENT_BINARY_DIR}/generated)
file(MAKE_DIRECTORY ${bindings})
add_custom_command(
    OUTPUT ${bindings}/kompli.pb.cc ${bindings}/kompli.grpc.pb.cc
           ${bindings}/kompli.pb.h ${bindings}/kompli.grpc.pb.h
    COMMAND protobuf::protoc --proto_path=${CMAKE_CURRENT_SOURCE_DIR}
        --cpp_out=${bindings} --grpc_out=${bindings}
        --plugin=protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin> ${proto}
    DEPENDS ${proto} protobuf::protoc gRPC::grpc_cpp_plugin
    VERBATIM)
add_library(kompli-rpc STATIC ${bindings}/kompli.pb.cc ${bindings}/kompli.grpc.pb.cc)
target_compile_options(kompli-rpc PRIVATE $<$<CXX_COMPILER_ID:GNU>:-Wno-unused-const-variable>)
target_compile_features(kompli-rpc PUBLIC cxx_std_17)
target_include_directories(kompli-rpc SYSTEM PUBLIC ${bindings})
target_link_libraries(kompli-rpc PUBLIC gRPC::grpc++ protobuf::libprotobuf)

if(BUILD_KOMPLI_CLI AND BUILD_KOMPLI_DAEMON_CLIENT)
    add_library(kompli-rpc-client STATIC Client.cpp)
    target_link_libraries(kompli-rpc-client PRIVATE kompli-rpc nlohmann_json::nlohmann_json)
    target_compile_definitions(kompli PRIVATE KOMPLI_DAEMON_CLIENT)
    target_link_libraries(kompli PRIVATE kompli-rpc-client)
endif()

if(BUILD_KOMPLID)
    find_package(OpenSSL REQUIRED)
    find_package(Threads REQUIRED)
    add_executable(komplid-worker Worker.cpp)
    target_link_libraries(komplid-worker PRIVATE kompli-runner)
    target_compile_features(komplid-worker PRIVATE cxx_std_17)
    add_library(komplid-store STATIC Catalog.cpp Jobs.cpp)
    target_compile_features(komplid-store PUBLIC cxx_std_17)
    target_link_libraries(komplid-store PUBLIC nlohmann_json::nlohmann_json
        PRIVATE kompli-runner OpenSSL::Crypto Threads::Threads)
    target_compile_definitions(komplid-store PRIVATE
        KOMPLI_WORKER_PATH="${CMAKE_INSTALL_FULL_LIBEXECDIR}/komplid-worker")
    target_link_libraries(komplid-worker PRIVATE komplid-store)
    add_executable(komplid Server.cpp)
    target_link_libraries(komplid PRIVATE komplid-store kompli-rpc OpenSSL::Crypto)
    add_dependencies(komplid komplid-worker)
    install(TARGETS komplid RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(TARGETS komplid-worker RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})
    install(FILES komplid.service DESTINATION lib/systemd/system)
    install(FILES komplid.sysusers DESTINATION lib/sysusers.d RENAME komplid.conf)
    install(FILES komplid.conf DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/kompli)
    install(DIRECTORY DESTINATION ${CMAKE_INSTALL_DATADIR}/kompli/benchmarks)
    if(BUILD_TESTS)
        include(GoogleTest)
        find_package(GTest CONFIG REQUIRED)
        add_executable(komplid-tests CatalogTest.cpp JobsTest.cpp)
        target_link_libraries(komplid-tests PRIVATE komplid-store GTest::gtest_main)
        gtest_discover_tests(komplid-tests XML_OUTPUT_DIR ${GTEST_OUTPUT_DIR})
    endif()
endif()
