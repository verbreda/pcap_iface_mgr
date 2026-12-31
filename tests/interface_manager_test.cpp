// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "interface_manager.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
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
  auto session = mgr.find("lo");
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

bool TestRefreshWithDiscoveredListAndSharedPtrLifetime() {
  pcap_iface_mgr::InterfaceManager mgr;
  mgr.stop_stats_updates();

  pcap_iface_mgr::InterfaceInfo info;
  info.name = "synthetic0";
  const uint8_t mac[6] = {1, 2, 3, 4, 5, 6};
  const uint8_t ipv4[4] = {10, 0, 0, 1};
  std::memcpy(info.mac.bytes, mac, sizeof(mac));
  std::memcpy(info.ipv4.bytes, ipv4, sizeof(ipv4));

  bool ok = Expect(mgr.refresh({info}) == pcap_iface_mgr::Status::Ok,
      "refresh with discovered list succeeded");
  ok &= Expect(mgr.interfaces().size() == 1 &&
      mgr.interfaces()[0].name == "synthetic0",
      "refresh used the supplied discovery result");

  auto held = mgr.find("synthetic0");
  ok &= Expect(held != nullptr && held->name() == "synthetic0",
      "find returned the discovered session");
  if (held == nullptr) return false;

  // Removing the session from the manager must not destroy it while callers
  // still hold a reference, even if capture/stats are active concurrently.
  ok &= Expect(mgr.refresh({}) == pcap_iface_mgr::Status::Ok,
      "empty refresh succeeded");
  ok &= Expect(mgr.find("synthetic0") == nullptr,
      "removed session is no longer discoverable");
  ok &= Expect(held->name() == "synthetic0" &&
      held->stats().total_rx_packets() == 0,
      "shared_ptr session stays valid after refresh removal");
  return ok;
}

bool TestConcurrentRefreshWhileHoldingSession() {
  pcap_iface_mgr::InterfaceManager mgr;
  mgr.start_stats_updates(10, 20);

  pcap_iface_mgr::InterfaceInfo info;
  info.name = "synthetic0";
  std::vector<pcap_iface_mgr::InterfaceInfo> present{info};
  const std::vector<pcap_iface_mgr::InterfaceInfo> empty;

  std::atomic<bool> go{true};
  std::thread refresher([&]() {
    bool add = true;
    while (go.load()) {
      (void)mgr.refresh(add ? present : empty);
      add = !add;
    }
  });
  std::thread reader([&]() {
    while (go.load()) {
      auto session = mgr.find("synthetic0");
      if (session != nullptr) {
        (void)session->name();
        (void)session->stats().total_rx_packets();
      }
      mgr.update_stats(10);
    }
  });

  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  go.store(false);
  refresher.join();
  reader.join();
  mgr.stop_stats_updates();
  return true;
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

// Exercises every public InterfaceManager wrapper for both the failure path
// (unknown interface, or an interface that cannot be opened) and the
// forwarding path (a registered session). This covers the thin wrapper bodies
// without requiring capture privileges; privileged success paths are exercised
// by the loopback integration test.
bool TestManagerPublicWrappers() {
  pcap_iface_mgr::InterfaceManager mgr;
  mgr.stop_stats_updates();

  const std::string missing = "no-such-interface";
  const auto expect_error = [&](const char* what,
                                pcap_iface_mgr::Status status) {
    const bool failed = Expect(status == pcap_iface_mgr::Status::Error, what);
    return failed &&
           Expect(!mgr.last_error().empty(), "last_error is set after failure");
  };
  const auto capture_cb = [](pcap_iface_mgr::InterfaceSession&,
                             const pcap_iface_mgr::CapturedPacket&, void*) {};
  const auto transmit_cb = [](pcap_iface_mgr::InterfaceSession&,
                              pcap_iface_mgr::TransmitFrame&, void*) {
    return false;
  };

  bool ok = true;

  // Unknown-interface error paths for every status-returning wrapper.
  ok &= expect_error("open(unknown) fails", mgr.open(missing));
  ok &= expect_error("close(unknown) fails", mgr.close(missing));
  ok &= expect_error("start_capture(unknown) fails",
      mgr.start_capture(missing, capture_cb, nullptr));
  ok &= expect_error("start_capture_file(unknown) fails",
      mgr.start_capture_file(missing, "/tmp/pcap_iface_mgr_unused.pcap"));
  ok &= expect_error("stop_capture_file(unknown) fails",
      mgr.stop_capture_file(missing));
  ok &= expect_error("start_transmit(unknown) fails",
      mgr.start_transmit(missing, 1, transmit_cb, nullptr));
  ok &= expect_error("set_filter(unknown) fails", mgr.set_filter(missing, "ip"));

  // Void wrappers must tolerate unknown names.
  mgr.stop_capture(missing);
  mgr.stop_transmit(missing);
  mgr.close_all();

  ok &= Expect(mgr.find(missing) == nullptr, "find(unknown) returns nullptr");
  ok &= Expect(!mgr.has_interface(missing), "has_interface(unknown) is false");

  // Register a session from a discovery result so wrappers can forward to it.
  pcap_iface_mgr::InterfaceInfo info;
  info.name = "synthetic0";
  const std::vector<pcap_iface_mgr::InterfaceInfo> present{info};
  ok &= Expect(mgr.refresh(present) == pcap_iface_mgr::Status::Ok,
      "refresh with synthetic interface succeeds");
  ok &= Expect(mgr.has_interface("synthetic0"), "has_interface sees synthetic");
  ok &= Expect(mgr.interfaces().size() == 1 &&
                   mgr.interfaces()[0].name == "synthetic0",
      "interfaces() lists the synthetic session");

  // const find overload returns a const session view.
  const pcap_iface_mgr::InterfaceManager& const_mgr = mgr;
  const std::shared_ptr<const pcap_iface_mgr::InterfaceSession> const_session =
      const_mgr.find("synthetic0");
  ok &= Expect(const_session != nullptr && const_session->name() == "synthetic0",
      "const find returns the synthetic session");
  ok &= Expect(const_mgr.find(missing) == nullptr,
      "const find(unknown) returns nullptr");

  auto session = mgr.find("synthetic0");
  ok &= Expect(session != nullptr, "find returns the synthetic session");
  ok &= Expect(!session->is_open(), "a fresh session reports closed");

  // set_filter validates and caches success/failure without opening.
  ok &= Expect(mgr.set_filter("synthetic0", "ether proto 0x88b5") ==
                   pcap_iface_mgr::Status::Ok,
      "set_filter forwards a valid filter");
  ok &= expect_error("set_filter forwards an invalid filter",
      mgr.set_filter("synthetic0", "this is not a valid filter"));

  // synthetic0 cannot be opened, so the open-dependent wrappers surface the
  // underlying error through the manager.
  ok &= expect_error("open(synthetic) fails", mgr.open("synthetic0"));
  ok &= expect_error("start_capture on closed interface fails",
      mgr.start_capture("synthetic0", capture_cb, nullptr));
  mgr.stop_capture("synthetic0");
  ok &= expect_error("start_capture_file on closed interface fails",
      mgr.start_capture_file("synthetic0", "/tmp/pcap_iface_mgr_unused.pcap"));
  ok &= Expect(mgr.stop_capture_file("synthetic0") == pcap_iface_mgr::Status::Ok,
      "stop_capture_file with no active file succeeds");
  ok &= expect_error("start_transmit on closed interface fails",
      mgr.start_transmit("synthetic0", 2, transmit_cb, nullptr));
  mgr.stop_transmit("synthetic0");

  // close() on a never-opened session succeeds; close_all() forwards to all.
  ok &= Expect(mgr.close("synthetic0") == pcap_iface_mgr::Status::Ok,
      "close on a closed session succeeds");
  mgr.close_all();

  mgr.update_stats(10);
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  ok &= TestAutomaticStatsUpdates();
  ok &= TestRefreshWithDiscoveredListAndSharedPtrLifetime();
  ok &= TestConcurrentRefreshWhileHoldingSession();
  ok &= TestConcurrentRefreshWhileStatsRun();
  ok &= TestConcurrentOpenCloseRefresh();
  ok &= TestEventCallbackPropagation();
  ok &= TestManagerPublicWrappers();
  if (!ok) {
    return 1;
  }
  std::printf("interface_manager tests passed\n");
  return 0;
}
