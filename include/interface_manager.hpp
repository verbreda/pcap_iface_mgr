// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#pragma once

#include "interface_session.hpp"
#include "types.hpp"

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace pcap_iface_mgr {

// Enumerates interfaces via libpcap. On failure returns an empty list and,
// when `error` is non-null, writes a human-readable reason to it.
std::vector<InterfaceInfo> discover_interfaces(std::string* error = nullptr);

class InterfaceManager {
 public:
  InterfaceManager();
  ~InterfaceManager();

  InterfaceManager(const InterfaceManager&) = delete;
  InterfaceManager& operator=(const InterfaceManager&) = delete;

  // Refreshes interface list from the OS/libpcap.
  // Existing sessions are preserved by interface name (stats/filter survive);
  // interfaces no longer present are closed and removed.
  Status refresh();

  // Refreshes sessions from a discovery result obtained earlier from
  // discover_interfaces(), so applications can render the exact same interface
  // list that drives session creation without a second discovery pass.
  Status refresh(const std::vector<InterfaceInfo>& discovered);

  std::vector<InterfaceInfo> interfaces() const;
  bool has_interface(const std::string& name) const;

  // Returns nullptr if unknown. The returned shared_ptr keeps the session alive
  // even if refresh() removes it or the manager is destroyed concurrently.
  std::shared_ptr<InterfaceSession> find(const std::string& name);
  std::shared_ptr<const InterfaceSession> find(const std::string& name) const;

  Status open(const std::string& name);
  Status close(const std::string& name);
  void close_all();

  Status start_capture(const std::string& name, CaptureCallback callback, void* user);
  void stop_capture(const std::string& name);

  // Saves captured packets on `name` to a classic pcap file; see
  // InterfaceSession::start_capture_file() / stop_capture_file().
  Status start_capture_file(const std::string& name, const std::string& path);
  Status stop_capture_file(const std::string& name);

  Status start_transmit(const std::string& name,
      uint32_t thread_count,
      TransmitProvider provider,
      void* user,
      TransmitResultCallback result_callback = nullptr);
  void stop_transmit(const std::string& name);

  Status set_filter(const std::string& name, const std::string& filter_expression);

  // Installs an event callback on all current sessions and on sessions created
  // by future refresh() calls. Pass nullptr to disable.
  void set_event_callback(EventCallback callback);

  // A background stats-update thread starts automatically with a 1000 ms
  // period and a 1000 ms bandwidth window. These calls reconfigure it at any
  // time; calling start after stop restarts it.
  void start_stats_updates(uint32_t period_ms = 1000, uint32_t window_ms = 1000);
  void stop_stats_updates();
  bool stats_updates_active() const;
  uint32_t stats_update_period_ms() const;
  uint32_t stats_update_window_ms() const;

  // One-shot/manual update (still available even when auto updates run).
  void update_stats(uint32_t window_ms = 1000);

  const std::string& last_error() const;

 private:
  void stats_thread_main();
  // Requires mutex_ to be held by the caller.
  std::vector<std::shared_ptr<InterfaceSession>> snapshot_sessions_locked() const;

  mutable std::mutex mutex_;
  mutable std::mutex event_mutex_;
  std::map<std::string, std::shared_ptr<InterfaceSession>> sessions_;
  std::string last_error_;
  EventCallback event_callback_;

  std::atomic<bool> stats_updates_active_ {false};
  std::atomic<uint32_t> stats_update_period_ms_ {1000};
  std::atomic<uint32_t> stats_update_window_ms_ {1000};
  std::thread stats_thread_;
};

} // namespace pcap_iface_mgr
