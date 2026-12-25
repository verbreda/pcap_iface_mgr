// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "interface_manager.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <thread>
#include <vector>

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

bool TestConcurrentOpenCloseRefresh() {
  pcap_iface_mgr::InterfaceManager mgr;
  (void)mgr.refresh();
  std::atomic<bool> go{true};
  std::vector<std::thread> threads;
  for (int i = 0; i < 2; ++i) {
    threads.emplace_back([&]() {
      while (go.load()) {
        (void)mgr.open("lo");
        (void)mgr.close("lo");
      }
    });
  }
  threads.emplace_back([&]() {
    while (go.load()) {
      (void)mgr.refresh();
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  go.store(false);
  for (auto& t : threads) t.join();
  mgr.close("lo");
  return true;
}

bool TestEventCallbackPropagation() {
  pcap_iface_mgr::InterfaceManager mgr;
  (void)mgr.refresh();
  pcap_iface_mgr::InterfaceSession* session = mgr.find("lo");
  if (session == nullptr) {
    return true;  // No loopback on this host; nothing to check.
  }

  std::atomic<int> events{0};
  mgr.set_event_callback([&](const pcap_iface_mgr::Event& ev) {
    if (ev.kind == pcap_iface_mgr::EventKind::InjectionFailure) {
      events.fetch_add(1);
    }
  });
  (void)session->send(nullptr, 0);
  bool ok = Expect(events.load() == 1,
      "manager event callback reaches existing session");

  std::atomic<int> replacement_events{0};
  mgr.set_event_callback([&](const pcap_iface_mgr::Event& ev) {
    if (ev.kind == pcap_iface_mgr::EventKind::InjectionFailure) {
      replacement_events.fetch_add(1);
    }
  });
  (void)mgr.refresh();
  session = mgr.find("lo");
  ok &= Expect(session != nullptr, "loopback survives refresh");
  if (session != nullptr) {
    (void)session->send(nullptr, 0);
    ok &= Expect(replacement_events.load() == 1,
        "replacement callback reaches refreshed session");
  }
  return ok;
}

bool TestConcurrentRefreshWhileStatsRun() {
  pcap_iface_mgr::InterfaceManager mgr;
  mgr.start_stats_updates(10, 20);

  std::atomic<bool> go{true};
  std::thread refresher([&]() {
    while (go.load()) {
      (void)mgr.refresh();
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
  });

  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  go.store(false);
  refresher.join();
  mgr.stop_stats_updates();
  return Expect(!mgr.stats_updates_active(), "stats updates stopped after concurrent refresh");
}

} // namespace

int main() {
  bool ok = true;
  ok &= TestAutomaticStatsUpdates();
  ok &= TestConcurrentRefreshWhileStatsRun();
  ok &= TestConcurrentOpenCloseRefresh();
  ok &= TestEventCallbackPropagation();
  if (!ok) {
    return 1;
  }
  std::printf("interface_manager tests passed\n");
  return 0;
}
