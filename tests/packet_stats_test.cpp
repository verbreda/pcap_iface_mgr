// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "packet_stats.hpp"

#include <cmath>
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

bool TestBasicCounts() {
  pcap_iface_mgr::PacketStats stats;
  stats.AddRxPacket(100);
  stats.AddRxPacket(200);
  stats.AddTxPacket(50);
  stats.AddOversizePacket();
  stats.AddRxError();
  stats.AddTxError();

  bool ok = true;
  ok &= Expect(stats.total_rx_packets() == 2, "rx packet count");
  ok &= Expect(stats.total_tx_packets() == 1, "tx packet count");
  ok &= Expect(stats.total_rx_bytes() == 300, "rx bytes");
  ok &= Expect(stats.total_tx_bytes() == 50, "tx bytes");
  ok &= Expect(stats.total_rx_wire_bytes() == 300 + 2 * 24, "rx wire bytes includes overhead");
  ok &= Expect(stats.total_tx_wire_bytes() == 50 + 24, "tx wire bytes includes overhead");
  ok &= Expect(stats.rx_oversize_packets() == 1, "oversize count");
  ok &= Expect(stats.rx_errors() == 1, "rx errors");
  ok &= Expect(stats.tx_errors() == 1, "tx errors");
  return ok;
}

bool TestBandwidthDecays() {
  pcap_iface_mgr::PacketStats stats;
  for (int i = 0; i < 100; ++i) {
    stats.AddRxPacket(1000);
  }
  stats.UpdateBandwidth(1000);
  const uint64_t initial = stats.rx_bits_per_second();
  bool ok = Expect(initial > 0, "bandwidth becomes non-zero after packets");

  std::this_thread::sleep_for(std::chrono::milliseconds(1200));
  stats.UpdateBandwidth(1000);
  ok &= Expect(stats.rx_bits_per_second() < initial, "bandwidth decays after idle period");
  ok &= Expect(stats.peak_rx_bits_per_second() >= initial, "peak retained");
  return ok;
}

bool TestSeriesOutput() {
  pcap_iface_mgr::PacketStats stats;
  stats.AddRxPacket(512);
  stats.UpdateBandwidth(1000);
  double points[8] = {0, 0, 0, 0, 0, 0, 0, 0};
  stats.GetRxWireMbps(points, 8, 1000);

  double sum = 0.0;
  for (double p : points) sum += p;
  return Expect(sum >= 0.0, "series returns finite non-negative values") &&
         Expect(std::isfinite(sum), "series sum is finite");
}

} // namespace

int main() {
  bool ok = true;
  ok &= TestBasicCounts();
  ok &= TestBandwidthDecays();
  ok &= TestSeriesOutput();
  if (ok) {
    std::printf("pcap_iface_mgr tests passed\n");
    return 0;
  }
  return 1;
}
