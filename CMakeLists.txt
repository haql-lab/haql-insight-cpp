cmake_minimum_required(VERSION 3.20)
project(haql-insight VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

include(GNUInstallDirs)
if(DEFINED SKBUILD_SCRIPTS_DIR)
  set(HAQL_INSTALL_BINDIR "${SKBUILD_SCRIPTS_DIR}")
else()
  set(HAQL_INSTALL_BINDIR "${CMAKE_INSTALL_BINDIR}")
endif()
if(DEFINED SKBUILD_HEADERS_DIR)
  set(HAQL_INSTALL_INCLUDEDIR "${SKBUILD_HEADERS_DIR}")
else()
  set(HAQL_INSTALL_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
endif()

# ---------------------------------------------------------------------------
# Header-only deps (bundled in vendor/)
# ---------------------------------------------------------------------------
set(VENDOR_DIR ${CMAKE_SOURCE_DIR}/vendor)

# CLI11 — header-only argument parser
if(NOT EXISTS ${VENDOR_DIR}/CLI11.hpp)
  message(STATUS "Downloading CLI11.hpp...")
  file(DOWNLOAD https://github.com/CLIUtils/CLI11/releases/download/v2.4.2/CLI11.hpp
       ${VENDOR_DIR}/CLI11.hpp)
endif()

# nlohmann/json — header-only JSON
if(NOT EXISTS ${VENDOR_DIR}/json.hpp)
  message(STATUS "Downloading json.hpp...")
  file(DOWNLOAD https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp
       ${VENDOR_DIR}/json.hpp)
endif()

# ---------------------------------------------------------------------------
# System dependencies (optional where possible)
# ---------------------------------------------------------------------------
find_package(OpenSSL REQUIRED)
find_package(CURL QUIET)
if(NOT CURL_FOUND)
  message(STATUS "libcurl not found — HTTP features disabled")
  add_definitions(-DHAQL_NO_CURL)
endif()

# fmt — header-only formatting library
if(NOT EXISTS ${VENDOR_DIR}/fmt/fmt/format.h)
  message(FATAL_ERROR "fmt headers not found in ${VENDOR_DIR}/fmt/")
endif()
set(FMT_INCLUDE_DIR ${VENDOR_DIR})
add_definitions(-DFMT_HEADER_ONLY)
message(STATUS "Using bundled fmt headers")

# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------
set(HAQL_INSIGHT_SOURCES
  src/main.cpp
  src/cli.cpp
  src/commands.cpp
  src/data_engine.cpp
  src/vault.cpp
  src/math_util.cpp
  src/security/sanitizer.cpp
  src/security/audit.cpp
  src/security/classifier.cpp
  src/security/sandbox.cpp
  src/security/monitor.cpp
  src/security/egress.cpp
  src/security/redactor.cpp
)

set(HAQL_INSIGHT_HEADERS
  include/haql_insight/types.h
  include/haql_insight/cli.h
  include/haql_insight/commands.h
  include/haql_insight/data_engine.h
  include/haql_insight/vault.h
  include/haql_insight/math_util.h
  include/haql_insight/security/sanitizer.h
  include/haql_insight/security/audit.h
  include/haql_insight/security/classifier.h
  include/haql_insight/security/sandbox.h
  include/haql_insight/security/monitor.h
  include/haql_insight/security/egress.h
  include/haql_insight/security/redactor.h
)

# ---------------------------------------------------------------------------
# CLI executable
# ---------------------------------------------------------------------------
add_executable(haql-insight ${HAQL_INSIGHT_SOURCES} ${HAQL_INSIGHT_HEADERS})
target_include_directories(haql-insight PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${VENDOR_DIR}
  ${VENDOR_DIR}/fmt
)
target_link_libraries(haql-insight PRIVATE
  OpenSSL::SSL
  OpenSSL::Crypto
)
if(CURL_FOUND)
  target_link_libraries(haql-insight PRIVATE CURL::libcurl)
endif()

install(TARGETS haql-insight RUNTIME DESTINATION "${HAQL_INSTALL_BINDIR}")
install(DIRECTORY include/ DESTINATION "${HAQL_INSTALL_INCLUDEDIR}")


# ---------------------------------------------------------------------------
# Tests (optional, disabled by default)
# ---------------------------------------------------------------------------
option(BUILD_TESTS "Build tests" OFF)
if(BUILD_TESTS AND EXISTS "${CMAKE_SOURCE_DIR}/tests/CMakeLists.txt")
  enable_testing()
  add_subdirectory(tests)
endif()
