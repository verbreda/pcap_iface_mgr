# SPDX-License-Identifier: MIT
# Copyright (c) 2026 David Verbree

add_executable(pcap_iface_mgr_tests
  packet_stats_test.cpp
)

target_include_directories(pcap_iface_mgr_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

target_link_libraries(pcap_iface_mgr_tests PRIVATE pcap_iface_mgr)

target_compile_options(pcap_iface_mgr_tests PRIVATE -Wall -Wextra -Wpedantic)

add_test(NAME pcap_iface_mgr_packet_stats COMMAND pcap_iface_mgr_tests)

add_executable(pcap_iface_mgr_manager_tests
  interface_manager_test.cpp
)

target_include_directories(pcap_iface_mgr_manager_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

target_link_libraries(pcap_iface_mgr_manager_tests PRIVATE pcap_iface_mgr)

target_compile_options(pcap_iface_mgr_manager_tests PRIVATE -Wall -Wextra -Wpedantic)

add_test(NAME pcap_iface_mgr_auto_stats COMMAND pcap_iface_mgr_manager_tests)

add_executable(pcap_iface_mgr_loopback_tests
  loopback_test.cpp
)

target_include_directories(pcap_iface_mgr_loopback_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

target_link_libraries(pcap_iface_mgr_loopback_tests PRIVATE pcap_iface_mgr)

target_compile_options(pcap_iface_mgr_loopback_tests PRIVATE -Wall -Wextra -Wpedantic)

add_test(NAME pcap_iface_mgr_loopback COMMAND pcap_iface_mgr_loopback_tests)
set_tests_properties(pcap_iface_mgr_loopback PROPERTIES SKIP_RETURN_CODE 77)

add_executable(pcap_iface_mgr_types_tests
  types_test.cpp
)

target_include_directories(pcap_iface_mgr_types_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

target_link_libraries(pcap_iface_mgr_types_tests PRIVATE pcap_iface_mgr)

target_compile_options(pcap_iface_mgr_types_tests PRIVATE -Wall -Wextra -Wpedantic)

add_test(NAME pcap_iface_mgr_types COMMAND pcap_iface_mgr_types_tests)

add_executable(pcap_iface_mgr_pcap_writer_tests
  pcap_writer_test.cpp
)

target_include_directories(pcap_iface_mgr_pcap_writer_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

target_link_libraries(pcap_iface_mgr_pcap_writer_tests PRIVATE pcap_iface_mgr)

target_compile_options(pcap_iface_mgr_pcap_writer_tests PRIVATE -Wall -Wextra -Wpedantic)

add_test(NAME pcap_iface_mgr_pcap_writer COMMAND pcap_iface_mgr_pcap_writer_tests)
