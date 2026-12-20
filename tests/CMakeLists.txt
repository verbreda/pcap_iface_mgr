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
