# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Verbree

cmake_minimum_required(VERSION 3.16)
project(pcap_iface_mgr VERSION 0.1.0 LANGUAGES CXX)

include(CTest)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PCAP_IFACE_MGR_BUILD_TESTS "Build pcap_iface_mgr tests" ON)
option(PCAP_IFACE_MGR_WERROR "Treat warnings as errors" OFF)

find_package(Threads REQUIRED)
find_path(PCAP_INCLUDE_DIR pcap.h)
find_library(PCAP_LIBRARY pcap)
if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
  message(FATAL_ERROR "libpcap development files are required (pcap.h/libpcap)")
endif()

add_library(pcap_iface_mgr
  src/interface_manager.cpp
  src/interface_session.cpp
  src/packet_stats.cpp
)

target_include_directories(pcap_iface_mgr
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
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
