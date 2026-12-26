# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Verbree

cmake_minimum_required(VERSION 3.16)
project(pcap_iface_mgr VERSION 0.1.0 LANGUAGES CXX)

include(CTest)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PCAP_IFACE_MGR_BUILD_TESTS "Build pcap_iface_mgr tests" ON)
option(PCAP_IFACE_MGR_WERROR "Treat warnings as errors" OFF)
option(PCAP_IFACE_MGR_ENABLE_TSAN "Build with ThreadSanitizer" OFF)
option(PCAP_IFACE_MGR_ENABLE_COVERAGE "Build with code coverage instrumentation" OFF)

find_package(Threads REQUIRED)
find_path(PCAP_INCLUDE_DIR pcap.h)
find_library(PCAP_LIBRARY pcap)
if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
  message(FATAL_ERROR "libpcap development files are required (pcap.h/libpcap)")
endif()

if(PCAP_IFACE_MGR_ENABLE_TSAN)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    message(FATAL_ERROR "PCAP_IFACE_MGR_ENABLE_TSAN requires Clang or GCC")
  endif()
  add_compile_options(-fsanitize=thread -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=thread)
endif()

if(PCAP_IFACE_MGR_ENABLE_COVERAGE)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    message(FATAL_ERROR "PCAP_IFACE_MGR_ENABLE_COVERAGE requires Clang or GCC")
  endif()
  add_compile_options(--coverage -O0 -g)
  add_link_options(--coverage)
endif()

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(WARNING "pcap_iface_mgr targets Linux; build may fail on ${CMAKE_SYSTEM_NAME}")
endif()

add_library(pcap_iface_mgr
  src/interface_manager.cpp
  src/interface_session.cpp
  src/packet_stats.cpp
  src/pcap_writer.cpp
)
add_library(pcap_iface_mgr::pcap_iface_mgr ALIAS pcap_iface_mgr)

target_include_directories(pcap_iface_mgr
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE
    ${PCAP_INCLUDE_DIR}
)

target_compile_options(pcap_iface_mgr PRIVATE
  -Wall -Wextra -Wpedantic
  $<$<BOOL:${PCAP_IFACE_MGR_WERROR}>:-Werror>
)

target_link_libraries(pcap_iface_mgr
  PUBLIC Threads::Threads
  PRIVATE ${PCAP_LIBRARY}
)

if(PCAP_IFACE_MGR_BUILD_TESTS AND BUILD_TESTING)
  add_subdirectory(tests)
endif()

# Install/export (fixes TODO #1)
install(TARGETS pcap_iface_mgr
  EXPORT pcap_iface_mgrTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(FILES
  include/interface_manager.hpp
  include/interface_session.hpp
  include/packet_stats.hpp
  include/pcap_writer.hpp
  include/types.hpp
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT pcap_iface_mgrTargets
  FILE pcap_iface_mgrTargets.cmake
  NAMESPACE pcap_iface_mgr::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pcap_iface_mgr)

configure_package_config_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/pcap_iface_mgrConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/pcap_iface_mgrConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pcap_iface_mgr)

write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/pcap_iface_mgrConfigVersion.cmake
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion)

install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/pcap_iface_mgrConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/pcap_iface_mgrConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pcap_iface_mgr)

configure_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/pcap_iface_mgr.pc.in
  ${CMAKE_CURRENT_BINARY_DIR}/pcap_iface_mgr.pc
  @ONLY)

install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/pcap_iface_mgr.pc
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
