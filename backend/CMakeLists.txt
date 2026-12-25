cmake_minimum_required(VERSION 3.20)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION")
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" MASS_VERSION_RAW)
string(STRIP "${MASS_VERSION_RAW}" MASS_VERSION_STR)
project(mass_backend VERSION ${MASS_VERSION_STR} LANGUAGES CXX)
add_compile_definitions(
    MASS_VERSION="${PROJECT_VERSION}"
    MASS_VERSION_SHORT="v${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}"
    MASS_VERSION_TAG="V${PROJECT_VERSION}"
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(MASS_BUILD_TESTS "Build unit tests" ON)
option(MASS_ENABLE_SANITIZERS "Enable ASan + UBSan instrumentation" OFF)
option(MASS_WERROR "Treat compiler warnings as errors" OFF)
option(MASS_BUILD_FUZZERS "Build libFuzzer fuzzing harnesses (Clang)" OFF)
option(MASS_REPRODUCIBLE_BUILD "Enable deterministic/reproducible build flags" OFF)

if(WIN32)
    add_compile_definitions(_WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN NOMINMAX)
endif()

function(mass_apply_compiler_flags target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /permissive- /EHsc /utf-8)
        if(MASS_WERROR)
            target_compile_options(${target_name} PRIVATE /WX)
        endif()
        if(MASS_REPRODUCIBLE_BUILD)
            target_compile_options(${target_name} PRIVATE /experimental:deterministic)
            target_link_options(${target_name} PRIVATE /BREPRO)
        endif()
        if(MASS_ENABLE_SANITIZERS)
            target_compile_options(${target_name} PRIVATE /fsanitize=address)
        endif()
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic)
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            target_compile_options(${target_name} PRIVATE -Wno-maybe-uninitialized)
        endif()
        if(MASS_REPRODUCIBLE_BUILD)
            target_compile_options(${target_name} PRIVATE
                "-ffile-prefix-map=${CMAKE_SOURCE_DIR}=."
                "-fdebug-prefix-map=${CMAKE_SOURCE_DIR}=.")
        endif()
        if(MASS_WERROR)
            target_compile_options(${target_name} PRIVATE -Werror)
        endif()
        if(MASS_ENABLE_SANITIZERS)
            target_compile_options(${target_name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -g)
            target_link_options(${target_name} PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
endfunction()

find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)
find_package(SQLite3 REQUIRED)

if(TARGET SQLite3::SQLite3)
    set(MASS_SQLITE_TARGET SQLite3::SQLite3)
else()
    set(MASS_SQLITE_TARGET SQLite::SQLite3)
endif()

find_package(nlohmann_json 3.11 QUIET)
if(NOT nlohmann_json_FOUND)
    include(FetchContent)
    FetchContent_Declare(
        nlohmann_json
        URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(nlohmann_json)
endif()

find_package(httplib QUIET)
if(NOT httplib_FOUND)
    include(FetchContent)
    set(HTTPLIB_REQUIRE_OPENSSL ON CACHE BOOL "" FORCE)
    FetchContent_Declare(
        httplib
        GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
        GIT_TAG 5c1a34e766817cf0865ca8bc5af5edeb0f9b2df4 # v0.18.1 exact commit
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(httplib)
endif()

function(mass_mark_target_system target_name)
    if(NOT TARGET ${target_name})
        return()
    endif()
    get_target_property(_aliased ${target_name} ALIASED_TARGET)
    if(_aliased)
        set(_real_target ${_aliased})
    else()
        set(_real_target ${target_name})
    endif()
    get_target_property(_inc ${_real_target} INTERFACE_INCLUDE_DIRECTORIES)
    if(_inc)
        set_target_properties(${_real_target} PROPERTIES
            INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_inc}")
    endif()
endfunction()

foreach(_ext_target IN ITEMS httplib::httplib httplib nlohmann_json::nlohmann_json)
    mass_mark_target_system(${_ext_target})
endforeach()

add_library(mass_core STATIC
    src/common/crypto.cpp
    src/common/machine_id.cpp
    src/common/auth.cpp
    src/common/rmm.cpp
    src/common/config_schema.cpp
    src/common/tunnel_protocol.cpp
    src/common/oidc.cpp
)

target_include_directories(mass_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(mass_core
    PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
        nlohmann_json::nlohmann_json
        Threads::Threads
    PRIVATE
        httplib::httplib
)
mass_apply_compiler_flags(mass_core)

if(WIN32)
    target_link_libraries(mass_core PUBLIC advapi32 ws2_32 crypt32)
endif()

add_library(mass_storage STATIC
    src/common/db.cpp
    src/common/rmm_store.cpp
)

target_include_directories(mass_storage
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(mass_storage
    PUBLIC
        mass_core
        ${MASS_SQLITE_TARGET}
)
mass_apply_compiler_flags(mass_storage)

add_executable(mass_master
    src/master/main.cpp
    src/master/master_server.cpp
    src/master/ssa_client.cpp
    src/master/webui_server.cpp
    src/master/file_transfer.cpp
    src/master/discovery.cpp
    src/master/tunnel_manager.cpp
)

add_custom_command(TARGET mass_master POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${CMAKE_CURRENT_SOURCE_DIR}/webui"
        "$<TARGET_FILE_DIR:mass_master>/webui"
    COMMENT "Copying Master WebUI assets"
)

target_link_libraries(mass_master
    PRIVATE
        mass_core
        mass_storage
        httplib::httplib
)
mass_apply_compiler_flags(mass_master)

if(WIN32)
    target_link_libraries(mass_master PRIVATE ws2_32 crypt32 iphlpapi)
endif()

add_executable(mass_node
    src/node/main.cpp
    src/node/telemetry.cpp
    src/node/shell_session.cpp
    src/node/remote_desktop.cpp
    src/node/pc_control.cpp
    src/node/rmm_tools.cpp
    src/node/node_agent.cpp
    src/common/tunnel_client.cpp
    src/master/ssa_client.cpp
)

target_link_libraries(mass_node
    PRIVATE
        mass_core
        httplib::httplib
)
mass_apply_compiler_flags(mass_node)

if(WIN32)
    target_link_libraries(mass_node PRIVATE ws2_32 crypt32 iphlpapi user32 gdi32 gdiplus ole32 advapi32 dwmapi psapi shell32)
endif()

add_executable(mass_cli
    src/cli/main.cpp
)

set_target_properties(mass_cli PROPERTIES OUTPUT_NAME "mass-cli")

target_link_libraries(mass_cli
    PRIVATE
        mass_core
        mass_storage
)
mass_apply_compiler_flags(mass_cli)

add_executable(mass_relay
    src/relay/main.cpp
)
target_link_libraries(mass_relay PRIVATE mass_core)
mass_apply_compiler_flags(mass_relay)
if(WIN32)
    target_link_libraries(mass_relay PRIVATE ws2_32)
endif()

if(MASS_BUILD_TESTS)
    enable_testing()
    find_package(GTest QUIET)
    if(NOT GTest_FOUND)
        include(FetchContent)
        FetchContent_Declare(
            googletest
            URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        )
        set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
        FetchContent_MakeAvailable(googletest)
    endif()

    foreach(_gt_target IN ITEMS GTest::gtest GTest::gtest_main gtest gtest_main)
        mass_mark_target_system(${_gt_target})
    endforeach()

    add_executable(mass_tests
        tests/test_open_source_no_license.cpp
        tests/test_replay_auth.cpp
        tests/test_device_lock.cpp
        tests/test_v2_features.cpp
        tests/test_pc_control.cpp
        tests/test_security_hardening.cpp
        tests/test_rmm_v7.cpp
        tests/test_stage6_0_enrollment.cpp
        tests/test_tunnel_protocol.cpp
        src/common/tunnel_client.cpp
        src/master/tunnel_manager.cpp
        src/node/shell_session.cpp
        src/node/remote_desktop.cpp
        src/node/pc_control.cpp
        src/node/rmm_tools.cpp
        src/master/ssa_client.cpp
        src/master/file_transfer.cpp
    )

    target_link_libraries(mass_tests
        PRIVATE
            mass_core
            mass_storage
            httplib::httplib
            GTest::gtest_main
    )
    mass_apply_compiler_flags(mass_tests)

    if(WIN32)
        target_link_libraries(mass_tests PRIVATE ws2_32 crypt32 iphlpapi user32 gdi32 gdiplus ole32 advapi32 dwmapi psapi shell32)
    endif()

    include(GoogleTest)
    gtest_discover_tests(mass_tests)
endif()

if(MASS_BUILD_FUZZERS)
    foreach(fuzz_name IN ITEMS fuzz_auth_parser fuzz_action_json fuzz_tunnel_frame fuzz_enrollment_csr)
        add_executable(${fuzz_name} fuzz/${fuzz_name}.cpp)
        target_link_libraries(${fuzz_name} PRIVATE mass_core)
        if(NOT MSVC)
            target_compile_options(${fuzz_name} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
            target_link_options(${fuzz_name} PRIVATE -fsanitize=fuzzer,address,undefined)
        endif()
    endforeach()

    add_executable(fuzz_desktop_frame fuzz/fuzz_desktop_frame.cpp src/node/remote_desktop.cpp)
    target_link_libraries(fuzz_desktop_frame PRIVATE mass_core)
    if(WIN32)
        target_link_libraries(fuzz_desktop_frame PRIVATE user32 gdi32 gdiplus ole32)
    endif()
    if(NOT MSVC)
        target_compile_options(fuzz_desktop_frame PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
        target_link_options(fuzz_desktop_frame PRIVATE -fsanitize=fuzzer,address,undefined)
    endif()

    add_executable(fuzz_ssa_tool_parser fuzz/fuzz_ssa_tool_parser.cpp src/master/ssa_client.cpp)
    target_link_libraries(fuzz_ssa_tool_parser PRIVATE mass_core httplib::httplib)
    if(NOT MSVC)
        target_compile_options(fuzz_ssa_tool_parser PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)
        target_link_options(fuzz_ssa_tool_parser PRIVATE -fsanitize=fuzzer,address,undefined)
    endif()
endif()
