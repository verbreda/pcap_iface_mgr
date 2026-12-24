// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "packet_stats.hpp"

#include <chrono>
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

  const pcap_iface_mgr::DirectionStats rx = stats.rx_stats();
  ok &= Expect(rx.packets == 2, "rx snapshot packets");
  ok &= Expect(rx.data_bytes == 300, "rx snapshot data bytes");
  ok &= Expect(rx.wire_bytes == 300 + 2 * 24, "rx snapshot wire bytes");
  const pcap_iface_mgr::DirectionStats tx = stats.tx_stats();
  ok &= Expect(tx.packets == 1, "tx snapshot packets");
  ok &= Expect(tx.data_bytes == 50, "tx snapshot data bytes");
  ok &= Expect(tx.wire_bytes == 50 + 24, "tx snapshot wire bytes");
  return ok;
}

bool TestDataAndWireBandwidth() {
  pcap_iface_mgr::PacketStats stats;
  stats.AddRxPacket(100);
  stats.AddTxPacket(50);
  stats.UpdateBandwidth(1000);

  bool ok = true;
  ok &= Expect(stats.rx_data_bits_per_second() == 800, "rx data bandwidth excludes overhead");
  ok &= Expect(stats.rx_wire_bits_per_second() == 992, "rx wire bandwidth includes overhead");
  ok &= Expect(stats.peak_rx_data_bits_per_second() == 800, "rx peak data bandwidth");
  ok &= Expect(stats.peak_rx_wire_bits_per_second() == 992, "rx peak wire bandwidth");
  ok &= Expect(stats.tx_data_bits_per_second() == 400, "tx data bandwidth excludes overhead");
  ok &= Expect(stats.tx_wire_bits_per_second() == 592, "tx wire bandwidth includes overhead");
  ok &= Expect(stats.peak_tx_data_bits_per_second() == 400, "tx peak data bandwidth");
  ok &= Expect(stats.peak_tx_wire_bits_per_second() == 592, "tx peak wire bandwidth");
  ok &= Expect(stats.rx_bits_per_second() == 992, "legacy bandwidth alias stays wire bandwidth");
  ok &= Expect(stats.peak_tx_bits_per_second() == 592, "legacy peak alias stays wire bandwidth");

  const pcap_iface_mgr::DirectionStats rx = stats.rx_stats();
  ok &= Expect(rx.data_bits_per_second == 800 && rx.wire_bits_per_second == 992,
      "rx snapshot bandwidths");
  ok &= Expect(rx.peak_data_bits_per_second == 800 &&
               rx.peak_wire_bits_per_second == 992,
      "rx snapshot peak bandwidths");
  const pcap_iface_mgr::DirectionStats tx = stats.tx_stats();
  ok &= Expect(tx.data_bits_per_second == 400 && tx.wire_bits_per_second == 592,
      "tx snapshot bandwidths");
  ok &= Expect(tx.peak_data_bits_per_second == 400 &&
               tx.peak_wire_bits_per_second == 592,
      "tx snapshot peak bandwidths");
  return ok;
}

bool TestBandwidthDecays() {
  pcap_iface_mgr::PacketStats stats;
  for (int i = 0; i < 100; ++i) {
    stats.AddRxPacket(1000);
  }
  stats.UpdateBandwidth(1000);
  const uint64_t initial = stats.rx_bits_per_second();
  const uint64_t initialData = stats.rx_data_bits_per_second();
  bool ok = Expect(initial > 0, "bandwidth becomes non-zero after packets") &&
      Expect(initialData > 0, "data bandwidth becomes non-zero after packets") &&
      Expect(initialData < initial, "wire bandwidth exceeds data bandwidth");

  std::this_thread::sleep_for(std::chrono::milliseconds(1200));
  stats.UpdateBandwidth(1000);
  ok &= Expect(stats.rx_bits_per_second() < initial, "bandwidth decays after idle period");
  ok &= Expect(stats.peak_rx_bits_per_second() >= initial, "peak retained");
  ok &= Expect(stats.rx_data_bits_per_second() < initialData,
      "data bandwidth decays after idle period");
  ok &= Expect(stats.peak_rx_data_bits_per_second() >= initialData,
      "data peak retained");
  return ok;
}

bool TestSeriesOutput() {
  pcap_iface_mgr::PacketStats stats;
  stats.AddRxPacket(512);
  stats.UpdateBandwidth(1000);
  double dataPoints[8] = {0, 0, 0, 0, 0, 0, 0, 0};
  double wirePoints[8] = {0, 0, 0, 0, 0, 0, 0, 0};
  stats.GetRxDataMbps(dataPoints, 8, 1000);
  stats.GetRxWireMbps(wirePoints, 8, 1000);

  double dataSum = 0.0;
  double wireSum = 0.0;
  for (uint32_t i = 0; i < 8; ++i) {
    dataSum += dataPoints[i];
    wireSum += wirePoints[i];
  }
  return Expect(dataSum > 0.0, "data series is non-zero after traffic") &&
         Expect(wireSum > dataSum, "wire series exceeds data series") &&
         Expect(std::isfinite(dataSum) && std::isfinite(wireSum),
             "series sums are finite");
}

} // namespace

int main() {
  bool ok = true;
  ok &= TestBasicCounts();
  ok &= TestDataAndWireBandwidth();
  ok &= TestBandwidthDecays();
  ok &= TestSeriesOutput();
  if (ok) {
    std::printf("pcap_iface_mgr tests passed\n");
    return 0;
  }
  return 1;
}
