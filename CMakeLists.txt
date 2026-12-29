cmake_minimum_required(VERSION 3.16)
project(fpak VERSION 1.0.0 LANGUAGES CXX)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(FPAK_IS_TOP_LEVEL ON)
else()
  set(FPAK_IS_TOP_LEVEL OFF)
endif()

option(FPAK_BUILD_TESTS "Build fpak unit tests" ${FPAK_IS_TOP_LEVEL})
option(FPAK_INSTALL "Enable install rules for fpak" ${FPAK_IS_TOP_LEVEL})
option(FPAK_ENABLE_ZSTD "Enable Zstd codec in fpak" ON)
option(FPAK_ENABLE_LZMA "Enable LZMA/XZ codec in fpak" ON)
option(FPAK_ALLOW_FETCHCONTENT
  "Fetch aws-lc/xz/zstd via FetchContent when system libraries are not found (e.g. Android/Emscripten)" ON)

set(_FPAK_CRYPTO_TARGET "")
find_package(OpenSSL QUIET)
if(OpenSSL_FOUND AND TARGET OpenSSL::Crypto)
  set(_FPAK_CRYPTO_TARGET OpenSSL::Crypto)
endif()

set(_FPAK_LZMA_TARGET "")
if(FPAK_ENABLE_LZMA)
  find_package(LibLZMA QUIET)
  if(LibLZMA_FOUND AND TARGET LibLZMA::LibLZMA)
    set(_FPAK_LZMA_TARGET LibLZMA::LibLZMA)
  endif()
endif()

set(_FPAK_ZSTD_TARGET "")
if(FPAK_ENABLE_ZSTD)
  find_package(zstd CONFIG QUIET)
  if(TARGET zstd::libzstd_shared)
    set(_FPAK_ZSTD_TARGET zstd::libzstd_shared)
  elseif(TARGET zstd::libzstd_static)
    set(_FPAK_ZSTD_TARGET zstd::libzstd_static)
  elseif(TARGET zstd::libzstd)
    set(_FPAK_ZSTD_TARGET zstd::libzstd)
  else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND AND (NOT CMAKE_CROSSCOMPILING OR DEFINED ENV{PKG_CONFIG_SYSROOT_DIR}))
      pkg_check_modules(ZSTD QUIET IMPORTED_TARGET libzstd)
      if(TARGET PkgConfig::ZSTD)
        set(_FPAK_ZSTD_TARGET PkgConfig::ZSTD)
      endif()
    endif()
  endif()
endif()

set(_FPAK_EXTRA_INCLUDES "")
if((NOT _FPAK_CRYPTO_TARGET OR (FPAK_ENABLE_LZMA AND NOT _FPAK_LZMA_TARGET) OR
    (FPAK_ENABLE_ZSTD AND NOT _FPAK_ZSTD_TARGET)) AND FPAK_ALLOW_FETCHCONTENT)
  include(FetchContent)
  set(_fpak_had_build_testing OFF)
  if(DEFINED BUILD_TESTING)
    set(_fpak_had_build_testing ON)
    set(_fpak_saved_build_testing "${BUILD_TESTING}")
  endif()
  set(_fpak_had_build_shared OFF)
  if(DEFINED BUILD_SHARED_LIBS)
    set(_fpak_had_build_shared ON)
    set(_fpak_saved_build_shared "${BUILD_SHARED_LIBS}")
  endif()
  set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
  set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

  if(NOT _FPAK_CRYPTO_TARGET)
    message(STATUS "fpak: OpenSSL not found; fetching aws-lc v5.19.0 (OpenSSL EVP compatible)")
    set(DISABLE_PERL ON CACHE BOOL "" FORCE)
    set(DISABLE_GO ON CACHE BOOL "" FORCE)
    set(BUILD_TOOL OFF CACHE BOOL "" FORCE)
    set(BUILD_LIBSSL OFF CACHE BOOL "" FORCE)
    if(EMSCRIPTEN)
      set(OPENSSL_NO_ASM ON CACHE BOOL "" FORCE)
    endif()
    FetchContent_Declare(aws_lc
      URL "https://github.com/aws/aws-lc/archive/refs/tags/v5.19.0.tar.gz"
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(aws_lc)
    set(_FPAK_CRYPTO_TARGET crypto)
    if(DEFINED aws_lc_SOURCE_DIR)
      list(APPEND _FPAK_EXTRA_INCLUDES "$<BUILD_INTERFACE:${aws_lc_SOURCE_DIR}/include>")
    endif()
  endif()

  if(FPAK_ENABLE_LZMA AND NOT _FPAK_LZMA_TARGET)
    message(STATUS "fpak: LibLZMA not found; fetching xz v5.8.2")
    set(XZ_TOOL_XZ OFF CACHE BOOL "" FORCE)
    set(XZ_TOOL_XZDEC OFF CACHE BOOL "" FORCE)
    set(XZ_TOOL_LZMADEC OFF CACHE BOOL "" FORCE)
    set(XZ_TOOL_LZMAINFO OFF CACHE BOOL "" FORCE)
    set(XZ_DOC OFF CACHE BOOL "" FORCE)
    set(XZ_NLS OFF CACHE BOOL "" FORCE)
    if(EMSCRIPTEN)
      set(XZ_THREADS "no" CACHE STRING "" FORCE)
    endif()
    FetchContent_Declare(xz
      URL "https://github.com/tukaani-project/xz/archive/refs/tags/v5.8.2.tar.gz"
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(xz)
    if(TARGET liblzma::liblzma)
      set(_FPAK_LZMA_TARGET liblzma::liblzma)
    else()
      set(_FPAK_LZMA_TARGET liblzma)
    endif()
    if(DEFINED xz_SOURCE_DIR)
      list(APPEND _FPAK_EXTRA_INCLUDES "$<BUILD_INTERFACE:${xz_SOURCE_DIR}/src/liblzma/api>")
    endif()
  endif()

  if(FPAK_ENABLE_ZSTD AND NOT _FPAK_ZSTD_TARGET)
    message(STATUS "fpak: zstd not found; fetching zstd v1.5.7")
    set(ZSTD_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_SHARED OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_STATIC ON CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_CONTRIB OFF CACHE BOOL "" FORCE)
    if(EMSCRIPTEN)
      set(ZSTD_MULTITHREAD_SUPPORT OFF CACHE BOOL "" FORCE)
    endif()
    FetchContent_Declare(zstd
      URL "https://github.com/facebook/zstd/archive/refs/tags/v1.5.7.tar.gz"
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE
      SOURCE_SUBDIR build/cmake
    )
    FetchContent_MakeAvailable(zstd)
    set(_FPAK_ZSTD_TARGET libzstd_static)
    if(DEFINED zstd_SOURCE_DIR)
      list(APPEND _FPAK_EXTRA_INCLUDES "$<BUILD_INTERFACE:${zstd_SOURCE_DIR}/lib>")
    endif()
  endif()

  if(_fpak_had_build_testing)
    set(BUILD_TESTING "${_fpak_saved_build_testing}" CACHE BOOL "" FORCE)
  endif()
  if(_fpak_had_build_shared)
    set(BUILD_SHARED_LIBS "${_fpak_saved_build_shared}" CACHE BOOL "" FORCE)
  endif()
endif()

if(NOT _FPAK_CRYPTO_TARGET)
  message(FATAL_ERROR "fpak: OpenSSL::Crypto not found (enable FPAK_ALLOW_FETCHCONTENT or install OpenSSL)")
endif()
if(FPAK_ENABLE_LZMA AND NOT _FPAK_LZMA_TARGET)
  message(FATAL_ERROR "fpak: LibLZMA not found (enable FPAK_ALLOW_FETCHCONTENT or install liblzma)")
endif()
if(FPAK_ENABLE_ZSTD AND NOT _FPAK_ZSTD_TARGET)
  message(FATAL_ERROR "fpak: libzstd not found (enable FPAK_ALLOW_FETCHCONTENT or install libzstd)")
endif()

add_library(fpak INTERFACE)
add_library(fpak::fpak ALIAS fpak)

target_include_directories(fpak
  INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
    ${_FPAK_EXTRA_INCLUDES}
)
target_link_libraries(fpak
  INTERFACE
    ${_FPAK_CRYPTO_TARGET}
)
if(FPAK_ENABLE_LZMA)
  target_link_libraries(fpak INTERFACE ${_FPAK_LZMA_TARGET})
endif()
if(FPAK_ENABLE_ZSTD)
  target_link_libraries(fpak INTERFACE ${_FPAK_ZSTD_TARGET})
endif()
target_compile_definitions(fpak
  INTERFACE
    FPAK_ENABLE_ZSTD=$<BOOL:${FPAK_ENABLE_ZSTD}>
    FPAK_ENABLE_LZMA=$<BOOL:${FPAK_ENABLE_LZMA}>
)
target_compile_features(fpak INTERFACE cxx_std_20)

if(FPAK_BUILD_TESTS)
  enable_testing()

  set(_FPAK_GTEST_TARGET "")
  set(_FPAK_GTEST_SOURCE_DIR "")
  if(TARGET GTest::gtest_main)
    set(_FPAK_GTEST_TARGET GTest::gtest_main)
  elseif(TARGET gtest_main)
    set(_FPAK_GTEST_TARGET gtest_main)
  else()
    find_package(GTest CONFIG QUIET)
    if(TARGET GTest::gtest_main)
      set(_FPAK_GTEST_TARGET GTest::gtest_main)
    endif()
  endif()

  if(NOT _FPAK_GTEST_SOURCE_DIR AND DEFINED googletest_SOURCE_DIR AND
     EXISTS "${googletest_SOURCE_DIR}/googletest/src/gtest-all.cc")
    set(_FPAK_GTEST_SOURCE_DIR "${googletest_SOURCE_DIR}")
  endif()

  if(NOT _FPAK_GTEST_TARGET)
    set(_fpak_gtest_candidates "${CMAKE_CURRENT_SOURCE_DIR}/../forma/third_party/googletest")
    if(DEFINED ENV{REFLET_CACHE_DIR} AND NOT "$ENV{REFLET_CACHE_DIR}" STREQUAL "")
      list(APPEND _fpak_gtest_candidates "$ENV{REFLET_CACHE_DIR}/deps/googletest-v1.17.0")
    endif()
    if(WIN32 AND DEFINED ENV{LOCALAPPDATA} AND NOT "$ENV{LOCALAPPDATA}" STREQUAL "")
      list(APPEND _fpak_gtest_candidates "$ENV{LOCALAPPDATA}/reflet/deps/googletest-v1.17.0")
    elseif(APPLE AND DEFINED ENV{HOME} AND NOT "$ENV{HOME}" STREQUAL "")
      list(APPEND _fpak_gtest_candidates "$ENV{HOME}/Library/Caches/reflet/deps/googletest-v1.17.0")
    elseif(DEFINED ENV{HOME} AND NOT "$ENV{HOME}" STREQUAL "")
      list(APPEND _fpak_gtest_candidates "$ENV{HOME}/.cache/reflet/deps/googletest-v1.17.0")
    endif()

    foreach(_fpak_gtest_dir IN LISTS _fpak_gtest_candidates)
      if(EXISTS "${_fpak_gtest_dir}/CMakeLists.txt")
        set(_FPAK_GTEST_SOURCE_DIR "${_fpak_gtest_dir}")
        break()
      endif()
    endforeach()

    if(_FPAK_GTEST_SOURCE_DIR)
      set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
      set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
      set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
      add_subdirectory("${_FPAK_GTEST_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/_googletest" EXCLUDE_FROM_ALL)
      set(_FPAK_GTEST_TARGET GTest::gtest_main)
    elseif(FPAK_ALLOW_FETCHCONTENT)
      include(FetchContent)
      set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
      set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
      set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
      FetchContent_Declare(googletest
        URL "https://github.com/google/googletest/archive/refs/tags/v1.17.0.tar.gz"
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
      )
      FetchContent_MakeAvailable(googletest)
      set(_FPAK_GTEST_SOURCE_DIR "${googletest_SOURCE_DIR}")
      set(_FPAK_GTEST_TARGET GTest::gtest_main)
    else()
      message(FATAL_ERROR "fpak: GoogleTest not found (enable FPAK_ALLOW_FETCHCONTENT or install GTest)")
    endif()
  endif()

  set(_FPAK_TEST_SOURCES
    tests/test_fpak_archive.cpp
    tests/test_fpak_crypto_and_compression.cpp
    tests/test_fpak_patch.cpp
  )

  add_executable(fpak_tests ${_FPAK_TEST_SOURCES})
  target_link_libraries(fpak_tests PRIVATE fpak::fpak ${_FPAK_GTEST_TARGET})
  if(MSVC)
    target_compile_options(fpak_tests PRIVATE /W4 /WX)
  else()
    target_compile_options(fpak_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME fpak_tests COMMAND fpak_tests)

  if(NOT MSVC AND _FPAK_GTEST_SOURCE_DIR AND EXISTS "${_FPAK_GTEST_SOURCE_DIR}/googletest/src/gtest-all.cc")
    find_package(Threads QUIET)
    add_library(fpak_gtest_noexc STATIC
      "${_FPAK_GTEST_SOURCE_DIR}/googletest/src/gtest-all.cc"
      "${_FPAK_GTEST_SOURCE_DIR}/googletest/src/gtest_main.cc"
    )
    target_include_directories(fpak_gtest_noexc
      SYSTEM PUBLIC "${_FPAK_GTEST_SOURCE_DIR}/googletest/include"
      PRIVATE "${_FPAK_GTEST_SOURCE_DIR}/googletest"
    )
    target_compile_definitions(fpak_gtest_noexc
      PUBLIC GTEST_HAS_EXCEPTIONS=0 GTEST_HAS_RTTI=0
    )
    target_compile_options(fpak_gtest_noexc PRIVATE -fno-exceptions -fno-rtti)
    target_compile_features(fpak_gtest_noexc PUBLIC cxx_std_20)
    if(Threads_FOUND)
      target_link_libraries(fpak_gtest_noexc PUBLIC Threads::Threads)
    endif()

    add_executable(fpak_tests_noexc ${_FPAK_TEST_SOURCES})
    target_link_libraries(fpak_tests_noexc PRIVATE fpak::fpak fpak_gtest_noexc)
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
