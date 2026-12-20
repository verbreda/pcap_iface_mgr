// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "interface_manager.hpp"

#include <chrono>
#include <cstdio>
#include <thread>

namespace {

bool Expect(bool condition, const char* message) {
  if (!condition) {
    std::fprintf(stderr, "FAIL: %s\n", message);
    return false;
  }
  return true;
}

bool TestAutomaticStatsUpdates() {
  pcap_iface_mgr::InterfaceManager mgr;

  bool ok = true;
  ok &= Expect(mgr.stats_updates_active(), "stats updates are active by default");
  ok &= Expect(mgr.stats_update_period_ms() == 1000, "default period is 1000 ms");
  ok &= Expect(mgr.stats_update_window_ms() == 1000, "default window is 1000 ms");

  mgr.start_stats_updates(50, 75);
  ok &= Expect(mgr.stats_updates_active(), "stats updates stay active after reconfigure");
  ok &= Expect(mgr.stats_update_period_ms() == 50, "period is reconfigurable");
  ok &= Expect(mgr.stats_update_window_ms() == 75, "window is reconfigurable");

  std::this_thread::sleep_for(std::chrono::milliseconds(120));
  mgr.stop_stats_updates();
  ok &= Expect(!mgr.stats_updates_active(), "stats updates can be stopped");

  mgr.start_stats_updates();
  ok &= Expect(mgr.stats_updates_active(), "stats updates can be restarted");
  ok &= Expect(mgr.stats_update_period_ms() == 1000, "restart uses default period");
  ok &= Expect(mgr.stats_update_window_ms() == 1000, "restart uses default window");

  mgr.stop_stats_updates();
  return ok;
}

} // namespace

int main() {
  if (!TestAutomaticStatsUpdates()) {
    return 1;
  }
  std::printf("interface_manager tests passed\n");
  return 0;
}
