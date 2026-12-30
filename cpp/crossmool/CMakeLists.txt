cmake_minimum_required(VERSION 3.20)

# ---------------------------------------------------------------------------
# Version single source of truth: the repository-root VERSION file.
# Nothing below may hardcode "x.y.z" again -- project(VERSION) is derived from
# this file, and both the string macro and the MAJOR/MINOR/PATCH macros are
# checked against it at configure time (see the version gate right after
# project()).
# ---------------------------------------------------------------------------
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../../VERSION" CROSSMOOL_ROOT_VERSION LIMIT_COUNT 1)
string(STRIP "${CROSSMOOL_ROOT_VERSION}" CROSSMOOL_ROOT_VERSION)
if(NOT CROSSMOOL_ROOT_VERSION)
    message(FATAL_ERROR
        "Could not read the release version from "
        "\"${CMAKE_CURRENT_SOURCE_DIR}/../../VERSION\" (repository root VERSION file is "
        "missing, empty, or unreadable). The C++ build derives its version from that file only.")
endif()

project(crossmool-cpp VERSION ${CROSSMOOL_ROOT_VERSION} LANGUAGES CXX)

# ---------------------------------------------------------------------------
# Version gate (fail the build, not the post-hoc checker).
#
# 1.9.2 shipped no drift warning: CROSSMOOL_CPP_VERSION said "1.9.2" while
# CROSSMOOL_CPP_VERSION_PATCH was still 1, and the unit test's expectation had
# been written against the stale macro, so the suite stayed green. Checking the
# string alone would not have caught it either -- the string is the part that
# gets edited. So this gate compares BOTH:
#   * CROSSMOOL_CPP_VERSION          == root VERSION
#   * "MAJOR.MINOR.PATCH" rebuilt from the three integer macros == root VERSION
# ---------------------------------------------------------------------------
set(CROSSMOOL_CPP_CONFIG_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/include/crossmool_config.h")

foreach(_cmp_version_macro CROSSMOOL_CPP_VERSION CROSSMOOL_CPP_VERSION_MAJOR
        CROSSMOOL_CPP_VERSION_MINOR CROSSMOOL_CPP_VERSION_PATCH)
    file(STRINGS "${CROSSMOOL_CPP_CONFIG_HEADER}" CROSSMOOL_CPP_DEF_${_cmp_version_macro}
        REGEX "^[ \t]*#[ \t]*define[ \t]+${_cmp_version_macro}[ \t]")
    if(NOT CROSSMOOL_CPP_DEF_${_cmp_version_macro})
        message(FATAL_ERROR
            "Version gate: no `#define ${_cmp_version_macro} ...` line found in "
            "${CROSSMOOL_CPP_CONFIG_HEADER}. The four version macros (string plus "
            "MAJOR/MINOR/PATCH) must all be present and agree with the root VERSION file.")
    endif()
endforeach()

string(REGEX MATCH "\"([0-9]+\\.[0-9]+\\.[0-9]+)\"" _cmp_version_string_match
    "${CROSSMOOL_CPP_DEF_CROSSMOOL_CPP_VERSION}")
if(NOT _cmp_version_string_match)
    message(FATAL_ERROR
        "Version gate: could not parse a \"x.y.z\" literal out of the line "
        "'${CROSSMOOL_CPP_DEF_CROSSMOOL_CPP_VERSION}' in ${CROSSMOOL_CPP_CONFIG_HEADER}.")
endif()
set(CROSSMOOL_CPP_HEADER_VERSION "${CMAKE_MATCH_1}")

set(CROSSMOOL_CPP_HEADER_TRIPLE "")
foreach(_cmp_part MAJOR MINOR PATCH)
    string(REGEX MATCH "[0-9]+" _cmp_digits "${CROSSMOOL_CPP_DEF_CROSSMOOL_CPP_VERSION_${_cmp_part}}")
    if("${_cmp_digits}" STREQUAL "")
        message(FATAL_ERROR
            "Version gate: ${CROSSMOOL_CPP_CONFIG_HEADER} defines "
            "CROSSMOOL_CPP_VERSION_${_cmp_part} without an integer value "
            "('${CROSSMOOL_CPP_DEF_CROSSMOOL_CPP_VERSION_${_cmp_part}}').")
    endif()
    if(CROSSMOOL_CPP_HEADER_TRIPLE STREQUAL "")
        set(CROSSMOOL_CPP_HEADER_TRIPLE "${_cmp_digits}")
    else()
        set(CROSSMOOL_CPP_HEADER_TRIPLE "${CROSSMOOL_CPP_HEADER_TRIPLE}.${_cmp_digits}")
    endif()
endforeach()

if(NOT CROSSMOOL_CPP_HEADER_VERSION STREQUAL CROSSMOOL_ROOT_VERSION)
    message(FATAL_ERROR
        "Version mismatch: the repository root VERSION file says ${CROSSMOOL_ROOT_VERSION}, "
        "but ${CROSSMOOL_CPP_CONFIG_HEADER} defines CROSSMOOL_CPP_VERSION "
        "\"${CROSSMOOL_CPP_HEADER_VERSION}\".\n"
        "The root VERSION file is the single source of truth. After bumping VERSION you must "
        "also sync this header -- run the bump script `.qa/bump-version.mjs` (it rewrites every "
        "language's manifest plus this header in one shot), or edit the header by hand. "
        "This check runs at configure time so drift can never reach a build.")
endif()
if(NOT CROSSMOOL_CPP_HEADER_TRIPLE STREQUAL CROSSMOOL_ROOT_VERSION)
    message(FATAL_ERROR
        "Version mismatch inside ${CROSSMOOL_CPP_CONFIG_HEADER}: CROSSMOOL_CPP_VERSION is "
        "\"${CROSSMOOL_CPP_HEADER_VERSION}\" but CROSSMOOL_CPP_VERSION_MAJOR/MINOR/PATCH spell "
        "out \"${CROSSMOOL_CPP_HEADER_TRIPLE}\", while the repository root VERSION file says "
        "${CROSSMOOL_ROOT_VERSION}.\n"
        "This is exactly the 1.9.2 failure mode: the string was bumped and the PATCH macro was "
        "left behind, so the version the library reported lied about what it contained. "
        "Sync all four macros (MAJOR/MINOR/PATCH and the string) with VERSION -- run "
        "`.qa/bump-version.mjs`, or edit the header by hand. "
        "This check runs at configure time so drift can never reach a build.")
endif()
message(STATUS "crossmool-cpp version gate: VERSION=${CROSSMOOL_ROOT_VERSION}, "
    "header string=${CROSSMOOL_CPP_HEADER_VERSION}, macros=${CROSSMOOL_CPP_HEADER_TRIPLE} (OK)")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Force MSVC to use UTF-8 source/execution charset so Chinese comments compile correctly
if(MSVC)
    add_compile_options(/utf-8)
endif()

# Set output directories
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/lib)

# Option to use system GmSSL or build with bundled implementation
option(USE_SYSTEM_GMSSL "Use system-installed GmSSL library" ON)
option(BUILD_SAMPLES "Build sample programs" ON)
option(BUILD_SHARED_LIBS "Build shared libraries (DLL) instead of static" ON)

# Sibling GmSSL install path (relative to this project - used when GmSSL is not in system path)
set(GMSSL_SIBLING_DIR "${PROJECT_SOURCE_DIR}/../../c/crossmool/gmssl_install")

# GmSSL root resolution priority:
#   1. -DGMSSL_ROOT=<prefix> (vcpkg / CI / custom install, contains include/ and lib/)
#   2. default CMake search paths (CMAKE_PREFIX_PATH, e.g. vcpkg installed tree)
#   3. sibling gmssl_install directory (local development)
set(GMSSL_ROOT "" CACHE PATH "GmSSL installation prefix (contains include/ and lib/)")

# Resolve GmSSL paths (command-line variable takes priority)
if(NOT GMSSL_LIBRARIES)
    find_library(GMSSL_LIBRARIES NAMES gmssl
        HINTS
            "${GMSSL_ROOT}/lib"
            "${GMSSL_SIBLING_DIR}/lib"
    )
endif()
if(NOT GMSSL_INCLUDE_DIRS)
    find_path(GMSSL_INCLUDE_DIRS NAMES gmssl/sm2.h
        HINTS
            "${GMSSL_ROOT}/include"
            "${GMSSL_SIBLING_DIR}/include"
    )
endif()

if(USE_SYSTEM_GMSSL AND GMSSL_LIBRARIES AND GMSSL_INCLUDE_DIRS)
    set(GMSSL_FOUND TRUE)
    message(STATUS "GmSSL found: lib=${GMSSL_LIBRARIES}, include=${GMSSL_INCLUDE_DIRS}")
else()
    # A stub build used to be allowed here: it produced runnable binaries whose
    # "SM2/SM3/SM4" were XOR, fake digests and mt19937-derived keys, with the
    # real branch still compiled under USE_GMSSL, so nothing warned at runtime.
    # A crypto library must never silently degrade to non-crypto: fail the
    # configure step instead.
    message(FATAL_ERROR "GmSSL not found (GMSSL_LIBRARIES=${GMSSL_LIBRARIES}, GMSSL_INCLUDE_DIRS=${GMSSL_INCLUDE_DIRS}). "
                        "crossmool-cpp requires a real GmSSL build; set GMSSL_ROOT_DIR or USE_SYSTEM_GMSSL with GMSSL_ROOT_DIR pointing at a GmSSL install.")
endif()

# Define library target
add_library(crossmool
    utils/Base64Util.cpp
    utils/HexUtil.cpp
    utils/StringUtil.cpp
    src/SecureZero.cpp
    src/SM2Util.cpp
    src/SM3Util.cpp
    src/SM4Util.cpp
    src/seal.cpp
)

target_include_directories(crossmool PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/utils>
    $<INSTALL_INTERFACE:include>
)

# DLL export / import wiring: the library itself exports symbols, while
# consumers (tests, samples linking the target) get dllimport automatically
if(BUILD_SHARED_LIBS AND MSVC)
    target_compile_definitions(crossmool PRIVATE CROSSMOOL_BUILD_DLL PUBLIC CROSSMOOL_USE_DLL)
endif()

if(USE_SYSTEM_GMSSL AND GMSSL_FOUND)
    # PRIVATE on purpose (1.5.1): no public header includes a GmSSL header, so a
    # PUBLIC include entry only leaked an absolute build-machine path into the
    # exported target and made the installed package non-relocatable.
    target_include_directories(crossmool PRIVATE ${GMSSL_INCLUDE_DIRS})
    target_link_libraries(crossmool PRIVATE ${GMSSL_LIBRARIES})
    target_compile_definitions(crossmool PRIVATE USE_GMSSL=1)
    message(STATUS "crossmool will be compiled with USE_GMSSL=1")
else()
    # Unreachable: the FATAL_ERROR above already stopped configuration.
    message(FATAL_ERROR "Refusing to build crossmool-cpp without GmSSL.")
endif()

# Create executables for testing
option(BUILD_TESTS "Build test executables" ON)
if(BUILD_TESTS)
    add_executable(crossmool_test tests/test_all.cpp)
    target_link_libraries(crossmool_test PRIVATE crossmool)
    # SecureZero.h lives with the implementation; expose it for the unit tests
    target_include_directories(crossmool_test PRIVATE "${PROJECT_SOURCE_DIR}/src")
    # Copy gmssl.dll next to the test executable so ctest can locate it at runtime
    set(GMSSL_DLL_PATH "${GMSSL_SIBLING_DIR}/bin/gmssl.dll")
    if(EXISTS "${GMSSL_DLL_PATH}")
        add_custom_command(TARGET crossmool_test POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${GMSSL_DLL_PATH}"
                "$<TARGET_FILE_DIR:crossmool_test>"
            COMMENT "Copy gmssl.dll for crossmool_test")
    endif()

    # 1.10.0 Seal 傻瓜门面（userdoc/1.10.0-seal-facade-contract.md）单列一个
    # 可执行文件 + 一条 ctest，既有 test_all 的计数与断言一个都不动。
    add_executable(crossmool_test_seal tests/test_seal.cpp)
    target_link_libraries(crossmool_test_seal PRIVATE crossmool)
    set(GMSSL_DLL_PATH_SEAL "${GMSSL_SIBLING_DIR}/bin/gmssl.dll")
    if(EXISTS "${GMSSL_DLL_PATH_SEAL}")
        add_custom_command(TARGET crossmool_test_seal POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${GMSSL_DLL_PATH_SEAL}"
                "$<TARGET_FILE_DIR:crossmool_test_seal>"
            COMMENT "Copy gmssl.dll for crossmool_test_seal")
    endif()
endif()

# Cross-language interop probe (1.5.0 deliverable: testcase/interop-150/probe_cpp.cpp)
set(INTEROP_PROBE_DIR "${PROJECT_SOURCE_DIR}/../../testcase/interop-150")
if(EXISTS "${INTEROP_PROBE_DIR}/probe_cpp.cpp")
    add_executable(probe_cpp "${INTEROP_PROBE_DIR}/probe_cpp.cpp")
    target_link_libraries(probe_cpp PRIVATE crossmool)
    target_compile_options(probe_cpp PRIVATE /utf-8)
    set(PROBE_GMSSL_DLL "${GMSSL_SIBLING_DIR}/bin/gmssl.dll")
    if(EXISTS "${PROBE_GMSSL_DLL}")
        add_custom_command(TARGET probe_cpp POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${PROBE_GMSSL_DLL}"
                "$<TARGET_FILE_DIR:probe_cpp>"
            COMMENT "Copy gmssl.dll for probe_cpp")
    endif()
    message(STATUS "Interop probe enabled: probe_cpp")
endif()

# User quick-start sample programs
if(BUILD_SAMPLES)
    add_subdirectory(samples)
endif()

# Install targets (standard GNU layout + CMake package export)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS crossmool
    EXPORT crossmool-cpp-targets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(DIRECTORY include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/crossmool-cpp-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/crossmool-cpp-config.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/crossmool-cpp
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/crossmool-cpp-config-version.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/crossmool-cpp-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/crossmool-cpp-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/crossmool-cpp
)
install(EXPORT crossmool-cpp-targets
    FILE crossmool-cpp-targets.cmake
    NAMESPACE crossmoolcpp::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/crossmool-cpp
)

# Bundle the GmSSL install this build linked against into <prefix>/gmssl_install,
# so a downstream `find_package(crossmool-cpp CONFIG REQUIRED)` resolves its
# dependency without extra flags (see cmake/crossmool-cpp-config.cmake.in).
option(CROSSMOOL_INSTALL_GMSSL "Install the GmSSL dependency tree into <prefix>/gmssl_install" ON)
if(CROSSMOOL_INSTALL_GMSSL)
    set(GMSSL_BUNDLE_ROOT "")
    if(GMSSL_INCLUDE_DIRS)
        get_filename_component(GMSSL_BUNDLE_ROOT "${GMSSL_INCLUDE_DIRS}" DIRECTORY)
    elseif(GMSSL_ROOT)
        set(GMSSL_BUNDLE_ROOT "${GMSSL_ROOT}")
    elseif(EXISTS "${GMSSL_SIBLING_DIR}/include/gmssl/sm2.h")
        set(GMSSL_BUNDLE_ROOT "${GMSSL_SIBLING_DIR}")
    endif()
    if(GMSSL_BUNDLE_ROOT AND EXISTS "${GMSSL_BUNDLE_ROOT}/include/gmssl/sm2.h")
        install(DIRECTORY "${GMSSL_BUNDLE_ROOT}/"
            DESTINATION gmssl_install
            USE_SOURCE_PERMISSIONS
            PATTERN "*.pdb" EXCLUDE
        )
        message(STATUS "GmSSL will be installed to <prefix>/gmssl_install (from ${GMSSL_BUNDLE_ROOT})")
        # Also drop the runtime next to crossmool.dll so one directory is enough.
        if(EXISTS "${GMSSL_BUNDLE_ROOT}/bin/gmssl.dll")
            install(FILES "${GMSSL_BUNDLE_ROOT}/bin/gmssl.dll" DESTINATION ${CMAKE_INSTALL_BINDIR})
        endif()
    else()
        message(STATUS "CROSSMOOL_INSTALL_GMSSL is ON but no GmSSL install tree was resolved; consumers must pass -DGMSSL_ROOT")
    endif()
endif()

# Enable testing
if(BUILD_TESTS)
    enable_testing()
    add_test(NAME crossmool_test COMMAND crossmool_test)
    add_test(NAME crossmool_test_seal COMMAND crossmool_test_seal)
endif()

# ---------------------------------------------------------------------------
# Perf / stress smoke (1.10.0): order-of-magnitude regression gate.
# Deliberately NOT registered with add_test(): it runs 20k-100k crypto rounds,
# which would slow every ordinary `ctest` run. Build it explicitly:
#   cmake --build <build-dir> --config Release --target perf_smoke
# Output lands in <build-dir>/bin/<Config>/ (CMAKE_RUNTIME_OUTPUT_DIRECTORY).
# ---------------------------------------------------------------------------
add_executable(perf_smoke tests/perf_smoke.cpp)
target_link_libraries(perf_smoke PRIVATE crossmool psapi)
set(GMSSL_DLL_PATH_PERF "${GMSSL_SIBLING_DIR}/bin/gmssl.dll")
if(EXISTS "${GMSSL_DLL_PATH_PERF}")
    add_custom_command(TARGET perf_smoke POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${GMSSL_DLL_PATH_PERF}"
            "$<TARGET_FILE_DIR:perf_smoke>"
        COMMENT "Copy gmssl.dll for perf_smoke")
endif()
