// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#pragma once

#include "packet_stats.hpp"
#include "types.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <pcap/pcap.h>

namespace pcap_iface_mgr {

class PcapWriter;

class InterfaceSession {
 public:
  InterfaceSession(std::string name, MacAddress mac, Ipv4Address ipv4);
  ~InterfaceSession();

  InterfaceSession(const InterfaceSession&) = delete;
  InterfaceSession& operator=(const InterfaceSession&) = delete;

  const std::string& name() const { return name_; }
  MacAddress mac() const;
  Ipv4Address ipv4() const;

  void update_addresses(MacAddress mac, Ipv4Address ipv4);

  Status open();
  Status close();

  // Called by InterfaceManager when refresh() detects the interface is gone.
  // Stops capture/transmit, closes pcap, and records an error/event.
  void mark_interface_removed(const std::string& reason = {});

  Status start_capture(CaptureCallback callback, void* user);
  void stop_capture();

  // Saves captured packets to `path` in classic pcap format. May be called
  // before or after start_capture(); if capture is not yet running, this starts
  // it (without a packet callback). Call start_capture() first when both a
  // packet callback and a capture file are desired. Calling this again replaces
  // (and flushes/closes) the previous capture file.
  // stop_capture_file() closes the active file without stopping capture;
  // stop_capture(), close(), and mark_interface_removed() close it as well.
  Status start_capture_file(const std::string& path);
  Status stop_capture_file();
  bool capture_file_active() const;
  std::string capture_file_path() const;

  // Starts `thread_count` transmit workers. Each worker repeatedly calls
  // `provider` to obtain the next frame. The provider controls pacing via
  // TransmitFrame::period_us. Return false from provider to stop that worker.
  Status start_transmit(uint32_t thread_count,
      TransmitProvider provider,
      void* user,
      TransmitResultCallback result_callback = nullptr);
  void stop_transmit();

  // Sends a single frame on the open pcap handle. Safe to call while capture
  // is active; transmit workers use the same pcap mutex.
  Status send(const uint8_t* data, uint32_t length);

  Status set_filter(const std::string& filter_expression);

  // Optional callback for oversize/drop, pcap, and injection failure events.
  // Pass nullptr to disable. The callback may be invoked from capture or
  // transmit worker threads.
  void set_event_callback(EventCallback callback);

  bool capture_active() const { return capture_active_.load(); }
  bool transmit_active() const { return transmit_active_.load(); }
  bool is_open() const;

  PacketStats& stats() { return stats_; }
  const PacketStats& stats() const { return stats_; }

  std::string last_error() const;

 private:
  void capture_thread_main();
  void transmit_thread_main();
  Status start_capture_locked(CaptureCallback callback, void* user);
  void stop_capture_locked();
  void stop_transmit_locked();
  void set_error(const std::string& message);
  void emit_event(EventKind kind, const std::string& message, uint64_t value = 0);

  void disable_rx_offloads();
  void restore_rx_offloads();
  uint32_t recv_one(uint8_t* buffer, struct timeval* ts);

  std::string name_;
  MacAddress mac_;
  Ipv4Address ipv4_;

  mutable std::mutex state_mutex_;
  mutable std::mutex pcap_mutex_;
  mutable std::mutex error_mutex_;
  mutable std::mutex event_mutex_;

  pcap_t* pcap_ = nullptr;
  bpf_u_int32 pcap_net_ = 0;
  bpf_u_int32 pcap_mask_ = 0xFFFFFFFFu;
  std::string filter_expression_;
  std::string last_error_;
  char pcap_errbuf_[256] = {};

  bool gro_disabled_by_us_ = false;
  bool lro_disabled_by_us_ = false;

  std::atomic<bool> capture_active_ {false};
  std::atomic<bool> transmit_active_ {false};

  CaptureCallback capture_callback_;
  void* capture_user_ = nullptr;
  std::thread capture_thread_;

  mutable std::mutex capture_file_mutex_;
  std::shared_ptr<PcapWriter> capture_file_;

  TransmitProvider transmit_provider_;
  TransmitResultCallback transmit_result_callback_;
  void* transmit_user_ = nullptr;
  uint32_t transmit_thread_count_ = 0;
  std::vector<std::thread> transmit_threads_;
  std::atomic<uint32_t> active_transmit_workers_ {0};

  EventCallback event_callback_;

  PacketStats stats_;
};

} // namespace pcap_iface_mgr
