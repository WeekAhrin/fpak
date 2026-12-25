cmake_minimum_required(VERSION 3.16)
project(fpak VERSION 1.0.0 LANGUAGES CXX)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(FPAK_IS_TOP_LEVEL ON)
else()
  set(FPAK_IS_TOP_LEVEL OFF)
endif()

option(FPAK_BUILD_TESTS "Build fpak unit tests" ${FPAK_IS_TOP_LEVEL})
option(FPAK_INSTALL "Enable install rules for fpak" ${FPAK_IS_TOP_LEVEL})

find_package(OpenSSL REQUIRED)
find_package(LibLZMA REQUIRED)

set(_FPAK_ZSTD_TARGET "")
find_package(zstd CONFIG QUIET)
if(TARGET zstd::libzstd_shared)
  set(_FPAK_ZSTD_TARGET zstd::libzstd_shared)
elseif(TARGET zstd::libzstd_static)
  set(_FPAK_ZSTD_TARGET zstd::libzstd_static)
elseif(TARGET zstd::libzstd)
  set(_FPAK_ZSTD_TARGET zstd::libzstd)
else()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(ZSTD REQUIRED IMPORTED_TARGET libzstd)
  set(_FPAK_ZSTD_TARGET PkgConfig::ZSTD)
endif()

add_library(fpak INTERFACE)
add_library(fpak::fpak ALIAS fpak)

target_include_directories(fpak
  INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(fpak
  INTERFACE
    OpenSSL::Crypto
    LibLZMA::LibLZMA
    ${_FPAK_ZSTD_TARGET}
)
target_compile_features(fpak INTERFACE cxx_std_20)

if(FPAK_BUILD_TESTS)
  enable_testing()

  add_executable(fpak_tests tests/test_fpak.cpp)
  target_link_libraries(fpak_tests PRIVATE fpak::fpak)
  if(MSVC)
    target_compile_options(fpak_tests PRIVATE /W4 /WX)
  else()
    target_compile_options(fpak_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME fpak_tests COMMAND fpak_tests)

  if(NOT MSVC)
    add_executable(fpak_tests_noexc tests/test_fpak.cpp)
    target_link_libraries(fpak_tests_noexc PRIVATE fpak::fpak)
    target_compile_options(fpak_tests_noexc PRIVATE -fno-exceptions -fno-rtti -Wall -Wextra -Wpedantic -Werror)
    add_test(NAME fpak_tests_noexc COMMAND fpak_tests_noexc)
  endif()
endif()

if(FPAK_INSTALL)
  include(GNUInstallDirs)
  include(CMakePackageConfigHelpers)

  install(TARGETS fpak EXPORT fpakTargets)
  install(DIRECTORY include/fpak DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

  install(EXPORT fpakTargets
    FILE fpakTargets.cmake
    NAMESPACE fpak::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fpak
  )

  configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/fpakConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/fpakConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fpak
  )

  write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/fpakConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
    ARCH_INDEPENDENT
  )

  install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/fpakConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/fpakConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fpak
  )
endif()
