// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>

namespace pcap_iface_mgr {

// Per-interface packet counters plus data and wire rate statistics.
// Modeled after babyshark's PktStats: 1 ms bins for recent windows and 10 ms
// bins for longer windows. "Data bytes" are the captured frame bytes;
// "wire bytes" add Ethernet preamble/FCS/IFG overhead.
struct DirectionStats {
  uint64_t packets = 0;
  uint64_t data_bytes = 0;
  uint64_t wire_bytes = 0;
  uint64_t data_bits_per_second = 0;
  uint64_t wire_bits_per_second = 0;
  uint64_t peak_data_bits_per_second = 0;
  uint64_t peak_wire_bits_per_second = 0;
};

class PacketStats {
 public:
  PacketStats();
  PacketStats(const PacketStats& other);
  PacketStats& operator=(const PacketStats& other);

  void AddRxPacket(uint32_t frame_len_bytes);
  void AddTxPacket(uint32_t frame_len_bytes);
  void AddOversizePacket();
  void AddRxError();
  void AddTxError();

  void Clear();
  void UpdateBandwidth(uint32_t window_ms);

  uint64_t total_rx_packets() const;
  uint64_t total_tx_packets() const;
  uint64_t total_rx_bytes() const;
  uint64_t total_tx_bytes() const;
  uint64_t total_rx_wire_bytes() const;
  uint64_t total_tx_wire_bytes() const;
  uint64_t rx_oversize_packets() const;
  uint64_t rx_errors() const;
  uint64_t tx_errors() const;
  uint64_t rx_data_bits_per_second() const;
  uint64_t tx_data_bits_per_second() const;
  uint64_t peak_rx_data_bits_per_second() const;
  uint64_t peak_tx_data_bits_per_second() const;
  uint64_t rx_wire_bits_per_second() const;
  uint64_t tx_wire_bits_per_second() const;
  uint64_t peak_rx_wire_bits_per_second() const;
  uint64_t peak_tx_wire_bits_per_second() const;
  // Backwards-compatible wire-bandwidth aliases.
  uint64_t rx_bits_per_second() const;
  uint64_t tx_bits_per_second() const;
  uint64_t peak_rx_bits_per_second() const;
  uint64_t peak_tx_bits_per_second() const;
  uint64_t age_ms() const;

  // Consistent snapshots of both data and wire counters/rates for one
  // direction under a single lock.
  DirectionStats rx_stats() const;
  DirectionStats tx_stats() const;

  void GetRxDataMbps(double* out_mbps, uint32_t points, uint64_t window_ms) const;
  void GetTxDataMbps(double* out_mbps, uint32_t points, uint64_t window_ms) const;
  void GetRxWireMbps(double* out_mbps, uint32_t points, uint64_t window_ms) const;
  void GetTxWireMbps(double* out_mbps, uint32_t points, uint64_t window_ms) const;

  static uint32_t WireBytesFromFrame(uint32_t frame_len_bytes);

 private:
  struct Ring {
    const uint64_t* sums = nullptr;
    uint32_t bin_ms = 1;
    uint32_t bin_count = 0;
    uint32_t last_idx = 0;
  };

  void update_time_locked(uint64_t now_us);
  void update_bandwidth_locked(uint32_t window_ms, const uint64_t* coarse,
      uint32_t coarse_last_idx, uint64_t& bps_last, uint64_t& bps_peak);
  Ring select_ring_locked(uint64_t window_ms, const uint64_t* fine,
      uint32_t fine_last_idx, const uint64_t* coarse, uint32_t coarse_last_idx) const;
  void get_mbps_locked(double* out_mbps, uint32_t points, uint64_t window_ms,
      const Ring& ring) const;

  static constexpr uint32_t kFineBinMs = 1;
  static constexpr uint32_t kFineBinCount = 1024;
  static constexpr uint32_t kCoarseBinMs = 10;
  static constexpr uint32_t kCoarseBinCount = 1024;
  static constexpr uint32_t kWireOverheadBytes = 8 + 4 + 12; // preamble+FCS+IFG

  mutable std::mutex mutex_;

  uint64_t rx_fine_[kFineBinCount] = {};
  uint64_t rx_coarse_[kCoarseBinCount] = {};
  uint64_t tx_fine_[kFineBinCount] = {};
  uint64_t tx_coarse_[kCoarseBinCount] = {};
  uint64_t rx_data_fine_[kFineBinCount] = {};
  uint64_t rx_data_coarse_[kCoarseBinCount] = {};
  uint64_t tx_data_fine_[kFineBinCount] = {};
  uint64_t tx_data_coarse_[kCoarseBinCount] = {};

  uint64_t rx_fine_bin_number_ = 0;
  uint64_t rx_coarse_bin_number_ = 0;
  uint64_t tx_fine_bin_number_ = 0;
  uint64_t tx_coarse_bin_number_ = 0;
  uint32_t rx_fine_last_idx_ = 0;
  uint32_t rx_coarse_last_idx_ = 0;
  uint32_t tx_fine_last_idx_ = 0;
  uint32_t tx_coarse_last_idx_ = 0;

  uint64_t last_update_ms_ = 0;
  uint64_t last_rx_us_ = 0;
  uint64_t last_tx_us_ = 0;
  uint64_t age_us_ = 0;

  uint64_t total_rx_bytes_ = 0;
  uint64_t total_rx_wire_bytes_ = 0;
  uint64_t total_rx_packets_ = 0;
  uint64_t total_tx_bytes_ = 0;
  uint64_t total_tx_wire_bytes_ = 0;
  uint64_t total_tx_packets_ = 0;

  uint64_t rx_oversize_packets_ = 0;
  uint64_t rx_errors_ = 0;
  uint64_t tx_errors_ = 0;

  uint64_t rx_data_bps_last_ = 0;
  uint64_t rx_data_bps_peak_ = 0;
  uint64_t rx_wire_bps_last_ = 0;
  uint64_t rx_wire_bps_peak_ = 0;
  uint64_t tx_data_bps_last_ = 0;
  uint64_t tx_data_bps_peak_ = 0;
  uint64_t tx_wire_bps_last_ = 0;
  uint64_t tx_wire_bps_peak_ = 0;
};

} // namespace pcap_iface_mgr
