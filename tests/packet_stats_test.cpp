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

bool StatsEqual(const pcap_iface_mgr::PacketStats& a,
                const pcap_iface_mgr::PacketStats& b) {
  const pcap_iface_mgr::DirectionStats ar = a.rx_stats();
  const pcap_iface_mgr::DirectionStats br = b.rx_stats();
  const pcap_iface_mgr::DirectionStats at = a.tx_stats();
  const pcap_iface_mgr::DirectionStats bt = b.tx_stats();
  return a.total_rx_packets() == b.total_rx_packets() &&
         a.total_tx_packets() == b.total_tx_packets() &&
         a.total_rx_bytes() == b.total_rx_bytes() &&
         a.total_tx_bytes() == b.total_tx_bytes() &&
         a.total_rx_wire_bytes() == b.total_rx_wire_bytes() &&
         a.total_tx_wire_bytes() == b.total_tx_wire_bytes() &&
         a.rx_oversize_packets() == b.rx_oversize_packets() &&
         a.rx_errors() == b.rx_errors() &&
         a.tx_errors() == b.tx_errors() &&
         a.rx_data_bits_per_second() == b.rx_data_bits_per_second() &&
         a.tx_data_bits_per_second() == b.tx_data_bits_per_second() &&
         a.peak_rx_data_bits_per_second() == b.peak_rx_data_bits_per_second() &&
         a.peak_tx_data_bits_per_second() == b.peak_tx_data_bits_per_second() &&
         a.rx_wire_bits_per_second() == b.rx_wire_bits_per_second() &&
         a.tx_wire_bits_per_second() == b.tx_wire_bits_per_second() &&
         a.peak_rx_wire_bits_per_second() == b.peak_rx_wire_bits_per_second() &&
         a.peak_tx_wire_bits_per_second() == b.peak_tx_wire_bits_per_second() &&
         a.rx_bits_per_second() == b.rx_bits_per_second() &&
         a.tx_bits_per_second() == b.tx_bits_per_second() &&
         a.peak_rx_bits_per_second() == b.peak_rx_bits_per_second() &&
         a.peak_tx_bits_per_second() == b.peak_tx_bits_per_second() &&
         a.age_ms() == b.age_ms() &&
         ar.packets == br.packets && ar.data_bytes == br.data_bytes &&
         ar.wire_bytes == br.wire_bytes &&
         ar.data_bits_per_second == br.data_bits_per_second &&
         ar.wire_bits_per_second == br.wire_bits_per_second &&
         ar.peak_data_bits_per_second == br.peak_data_bits_per_second &&
         ar.peak_wire_bits_per_second == br.peak_wire_bits_per_second &&
         at.packets == bt.packets && at.data_bytes == bt.data_bytes &&
         at.wire_bytes == bt.wire_bytes &&
         at.data_bits_per_second == bt.data_bits_per_second &&
         at.wire_bits_per_second == bt.wire_bits_per_second &&
         at.peak_data_bits_per_second == bt.peak_data_bits_per_second &&
         at.peak_wire_bits_per_second == bt.peak_wire_bits_per_second;
}

bool TestCopyAndAssignment() {
  pcap_iface_mgr::PacketStats stats;
  stats.AddRxPacket(100);
  stats.AddRxPacket(200);
  stats.AddTxPacket(50);
  stats.AddOversizePacket();
  stats.AddRxError();
  stats.AddTxError();
  stats.UpdateBandwidth(1000);

  bool ok = Expect(stats.total_rx_packets() == 2, "copy test sanity rx count");
  ok &= Expect(stats.tx_data_bits_per_second() > 0, "copy test sanity tx bandwidth");

  const pcap_iface_mgr::PacketStats copy(stats);
  ok &= Expect(StatsEqual(stats, copy), "copy construction preserves all state");

  pcap_iface_mgr::PacketStats assigned;
  assigned.AddRxPacket(999);
  assigned.AddTxPacket(999);
  assigned = stats;
  ok &= Expect(StatsEqual(stats, assigned), "copy assignment replaces existing state");

  // Self-assignment must be a harmless no-op. Use an alias to avoid a
  // deliberate self-assignment warning from the compiler.
  pcap_iface_mgr::PacketStats* const alias = &stats;
  stats = *alias;
  ok &= Expect(StatsEqual(stats, copy), "self assignment preserves state");

  // Copies must not share state.
  assigned.AddRxPacket(1);
  ok &= Expect(assigned.total_rx_packets() == stats.total_rx_packets() + 1,
      "copy is independent of the source");
  return ok;
}

bool TestTxAccessorsAndClear() {
  pcap_iface_mgr::PacketStats stats;
  stats.AddTxPacket(100);
  stats.AddTxPacket(100);
  stats.UpdateBandwidth(1000);

  bool ok = true;
  ok &= Expect(stats.tx_bits_per_second() == stats.tx_wire_bits_per_second(),
      "legacy tx bandwidth alias stays wire bandwidth");
  ok &= Expect(stats.peak_tx_bits_per_second() == stats.peak_tx_wire_bits_per_second(),
      "legacy peak tx alias stays wire bandwidth");
  ok &= Expect(stats.tx_bits_per_second() > stats.tx_data_bits_per_second(),
      "tx wire bandwidth exceeds tx data bandwidth");
  ok &= Expect(stats.age_ms() < 60000, "age_ms reports a sane elapsed time");

  double dataPoints[4] = {0, 0, 0, 0};
  double wirePoints[4] = {0, 0, 0, 0};
  stats.GetTxDataMbps(dataPoints, 4, 1000);
  stats.GetTxWireMbps(wirePoints, 4, 1000);
  double dataSum = 0.0;
  double wireSum = 0.0;
  for (int i = 0; i < 4; ++i) {
    dataSum += dataPoints[i];
    wireSum += wirePoints[i];
  }
  ok &= Expect(dataSum > 0.0, "tx data series is non-zero after traffic");
  ok &= Expect(wireSum > dataSum, "tx wire series exceeds tx data series");
  ok &= Expect(std::isfinite(dataSum) && std::isfinite(wireSum),
      "tx series sums are finite");

  // A window longer than the fine ring forces the coarse-bin path.
  stats.GetRxDataMbps(dataPoints, 4, 10000);
  stats.GetTxWireMbps(wirePoints, 4, 10000);

  // Guard branches: null output, zero points, and zero window are tolerated.
  stats.GetTxDataMbps(nullptr, 4, 1000);
  stats.GetTxWireMbps(nullptr, 4, 1000);
  stats.GetTxDataMbps(dataPoints, 0, 1000);
  stats.GetTxWireMbps(wirePoints, 0, 1000);
  stats.GetTxDataMbps(dataPoints, 4, 0);
  stats.GetTxWireMbps(wirePoints, 4, 0);

  stats.Clear();
  ok &= Expect(stats.total_tx_packets() == 0 && stats.total_rx_packets() == 0 &&
                   stats.tx_data_bits_per_second() == 0 &&
                   stats.tx_wire_bits_per_second() == 0 &&
                   stats.rx_oversize_packets() == 0 && stats.rx_errors() == 0 &&
                   stats.tx_errors() == 0 && stats.age_ms() == 0,
      "Clear resets counters, bandwidth, and age");
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  ok &= TestBasicCounts();
  ok &= TestDataAndWireBandwidth();
  ok &= TestBandwidthDecays();
  ok &= TestSeriesOutput();
  ok &= TestCopyAndAssignment();
  ok &= TestTxAccessorsAndClear();
  if (ok) {
    std::printf("pcap_iface_mgr tests passed\n");
    return 0;
  }
  return 1;
}
