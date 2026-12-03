cmake_minimum_required(VERSION 3.21)

project(des
    VERSION 0.1.0
    DESCRIPTION "Readable DES / Triple-DES library for learning and legacy interop"
    LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(DES_BUILD_SHARED "Build the des library as a shared library" OFF)
option(DES_BUILD_CLI    "Build the descli command-line tool"          ON)
option(DES_ENABLE_TRACE "Compile in the per-round trace hook"         OFF)
option(DES_SANITIZE     "Build with AddressSanitizer + UBSan (gcc/clang)" OFF)
option(DES_BUILD_ATTACK "Build the cryptanalysis demo tools"              ON)

if(PROJECT_IS_TOP_LEVEL)
    option(DES_BUILD_TESTS "Build the test suite" ON)
    # One output folder for executables and DLLs, so tests find des.dll.
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
else()
    option(DES_BUILD_TESTS "Build the test suite" OFF)
endif()

# ---------------------------------------------------------------------------
# Warnings (SPEC §9.1): warnings are errors on every supported compiler.
# ---------------------------------------------------------------------------
add_library(des_warnings INTERFACE)
if(MSVC)
    target_compile_options(des_warnings INTERFACE /W4 /WX)
    target_compile_definitions(des_warnings INTERFACE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(des_warnings INTERFACE
        -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror)
endif()

if(DES_SANITIZE)
    if(MSVC)
        message(FATAL_ERROR "DES_SANITIZE is for gcc and clang")
    endif()
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

# ---------------------------------------------------------------------------
# Library
# ---------------------------------------------------------------------------
if(DES_BUILD_SHARED)
    set(_des_libtype SHARED)
else()
    set(_des_libtype STATIC)
endif()

add_library(des ${_des_libtype}
    src/des_core.c
    src/tdes.c
    src/modes.c
    src/padding.c
    src/util.c)
add_library(des::des ALIAS des)

target_include_directories(des
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>)
target_link_libraries(des PRIVATE des_warnings)
set_target_properties(des PROPERTIES C_VISIBILITY_PRESET hidden)

if(DES_BUILD_SHARED)
    target_compile_definitions(des PUBLIC DES_SHARED PRIVATE DES_BUILDING)
endif()
if(DES_ENABLE_TRACE)
    target_compile_definitions(des PUBLIC DES_ENABLE_TRACE)
endif()

# ---------------------------------------------------------------------------
# Command-line tool
# ---------------------------------------------------------------------------
if(DES_BUILD_CLI)
    add_executable(descli
        cli/descli.c
        cli/hex.c
        cli/rng.c)
    target_link_libraries(descli PRIVATE des des_warnings)
    target_compile_definitions(descli PRIVATE DESCLI_VERSION="${PROJECT_VERSION}")
    if(WIN32)
        target_link_libraries(descli PRIVATE bcrypt)
    endif()
endif()

# ---------------------------------------------------------------------------
# Cryptanalysis demo tools (educational)
# ---------------------------------------------------------------------------
if(DES_BUILD_ATTACK)
    find_package(Threads REQUIRED)

    add_executable(desattack attack/desattack.c cli/hex.c)
    target_include_directories(desattack PRIVATE cli)
    target_link_libraries(desattack PRIVATE des des_warnings Threads::Threads)

    add_executable(linattack attack/linattack.c attack/lin_des.c)
    target_include_directories(linattack PRIVATE src)
    target_link_libraries(linattack PRIVATE des des_warnings)
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(DES_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
