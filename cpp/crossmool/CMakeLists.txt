cmake_minimum_required(VERSION 3.20)

project(crossmool-cpp VERSION 1.8.0 LANGUAGES CXX)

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
endif()
