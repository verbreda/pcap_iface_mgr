// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "packet_stats.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace pcap_iface_mgr {
namespace {

uint64_t now_us() {
  using namespace std::chrono;
  return static_cast<uint64_t>(duration_cast<microseconds>(
      steady_clock::now().time_since_epoch()).count());
}

void clear_ring(uint64_t* values, size_t count) {
  std::memset(values, 0, count * sizeof(uint64_t));
}

void advance_ring_pair(uint64_t* wire, uint64_t* data, uint32_t bin_count,
    uint32_t& last_idx, uint64_t bins_advanced, uint32_t new_idx) {
  if (bins_advanced >= bin_count) {
    clear_ring(wire, bin_count);
    clear_ring(data, bin_count);
    last_idx = new_idx;
    return;
  }
  for (uint64_t i = 0; i < bins_advanced; ++i) {
    last_idx = (last_idx + 1) % bin_count;
    wire[last_idx] = 0;
    data[last_idx] = 0;
  }
}

} // namespace

PacketStats::PacketStats() { Clear(); }

PacketStats::PacketStats(const PacketStats& other) {
  std::lock_guard<std::mutex> lock(other.mutex_);
  std::memcpy(rx_fine_, other.rx_fine_, sizeof(rx_fine_));
  std::memcpy(rx_coarse_, other.rx_coarse_, sizeof(rx_coarse_));
  std::memcpy(tx_fine_, other.tx_fine_, sizeof(tx_fine_));
  std::memcpy(tx_coarse_, other.tx_coarse_, sizeof(tx_coarse_));
  std::memcpy(rx_data_fine_, other.rx_data_fine_, sizeof(rx_data_fine_));
  std::memcpy(rx_data_coarse_, other.rx_data_coarse_, sizeof(rx_data_coarse_));
  std::memcpy(tx_data_fine_, other.tx_data_fine_, sizeof(tx_data_fine_));
  std::memcpy(tx_data_coarse_, other.tx_data_coarse_, sizeof(tx_data_coarse_));
  rx_fine_bin_number_ = other.rx_fine_bin_number_;
  rx_coarse_bin_number_ = other.rx_coarse_bin_number_;
  tx_fine_bin_number_ = other.tx_fine_bin_number_;
  tx_coarse_bin_number_ = other.tx_coarse_bin_number_;
  rx_fine_last_idx_ = other.rx_fine_last_idx_;
  rx_coarse_last_idx_ = other.rx_coarse_last_idx_;
  tx_fine_last_idx_ = other.tx_fine_last_idx_;
  tx_coarse_last_idx_ = other.tx_coarse_last_idx_;
  last_update_ms_ = other.last_update_ms_;
  last_rx_us_ = other.last_rx_us_;
  last_tx_us_ = other.last_tx_us_;
  age_us_ = other.age_us_;
  total_rx_bytes_ = other.total_rx_bytes_;
  total_rx_wire_bytes_ = other.total_rx_wire_bytes_;
  total_rx_packets_ = other.total_rx_packets_;
  total_tx_bytes_ = other.total_tx_bytes_;
  total_tx_wire_bytes_ = other.total_tx_wire_bytes_;
  total_tx_packets_ = other.total_tx_packets_;
  rx_oversize_packets_ = other.rx_oversize_packets_;
  rx_errors_ = other.rx_errors_;
  tx_errors_ = other.tx_errors_;
  rx_data_bps_last_ = other.rx_data_bps_last_;
  rx_data_bps_peak_ = other.rx_data_bps_peak_;
  rx_wire_bps_last_ = other.rx_wire_bps_last_;
  rx_wire_bps_peak_ = other.rx_wire_bps_peak_;
  tx_data_bps_last_ = other.tx_data_bps_last_;
  tx_data_bps_peak_ = other.tx_data_bps_peak_;
  tx_wire_bps_last_ = other.tx_wire_bps_last_;
  tx_wire_bps_peak_ = other.tx_wire_bps_peak_;
}

PacketStats& PacketStats::operator=(const PacketStats& other) {
  if (this == &other) return *this;
  std::lock_guard<std::mutex> lock_this(mutex_);
  std::lock_guard<std::mutex> lock_other(other.mutex_);
  std::memcpy(rx_fine_, other.rx_fine_, sizeof(rx_fine_));
  std::memcpy(rx_coarse_, other.rx_coarse_, sizeof(rx_coarse_));
  std::memcpy(tx_fine_, other.tx_fine_, sizeof(tx_fine_));
  std::memcpy(tx_coarse_, other.tx_coarse_, sizeof(tx_coarse_));
  std::memcpy(rx_data_fine_, other.rx_data_fine_, sizeof(rx_data_fine_));
  std::memcpy(rx_data_coarse_, other.rx_data_coarse_, sizeof(rx_data_coarse_));
  std::memcpy(tx_data_fine_, other.tx_data_fine_, sizeof(tx_data_fine_));
  std::memcpy(tx_data_coarse_, other.tx_data_coarse_, sizeof(tx_data_coarse_));
  rx_fine_bin_number_ = other.rx_fine_bin_number_;
  rx_coarse_bin_number_ = other.rx_coarse_bin_number_;
  tx_fine_bin_number_ = other.tx_fine_bin_number_;
  tx_coarse_bin_number_ = other.tx_coarse_bin_number_;
  rx_fine_last_idx_ = other.rx_fine_last_idx_;
  rx_coarse_last_idx_ = other.rx_coarse_last_idx_;
  tx_fine_last_idx_ = other.tx_fine_last_idx_;
  tx_coarse_last_idx_ = other.tx_coarse_last_idx_;
  last_update_ms_ = other.last_update_ms_;
  last_rx_us_ = other.last_rx_us_;
  last_tx_us_ = other.last_tx_us_;
  age_us_ = other.age_us_;
  total_rx_bytes_ = other.total_rx_bytes_;
  total_rx_wire_bytes_ = other.total_rx_wire_bytes_;
  total_rx_packets_ = other.total_rx_packets_;
  total_tx_bytes_ = other.total_tx_bytes_;
  total_tx_wire_bytes_ = other.total_tx_wire_bytes_;
  total_tx_packets_ = other.total_tx_packets_;
  rx_oversize_packets_ = other.rx_oversize_packets_;
  rx_errors_ = other.rx_errors_;
  tx_errors_ = other.tx_errors_;
  rx_data_bps_last_ = other.rx_data_bps_last_;
  rx_data_bps_peak_ = other.rx_data_bps_peak_;
  rx_wire_bps_last_ = other.rx_wire_bps_last_;
  rx_wire_bps_peak_ = other.rx_wire_bps_peak_;
  tx_data_bps_last_ = other.tx_data_bps_last_;
  tx_data_bps_peak_ = other.tx_data_bps_peak_;
  tx_wire_bps_last_ = other.tx_wire_bps_last_;
  tx_wire_bps_peak_ = other.tx_wire_bps_peak_;
  return *this;
}

uint32_t PacketStats::WireBytesFromFrame(uint32_t frame_len_bytes) {
  return frame_len_bytes + kWireOverheadBytes;
}

void PacketStats::Clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  clear_ring(rx_fine_, kFineBinCount);
  clear_ring(rx_coarse_, kCoarseBinCount);
  clear_ring(tx_fine_, kFineBinCount);
  clear_ring(tx_coarse_, kCoarseBinCount);
  clear_ring(rx_data_fine_, kFineBinCount);
  clear_ring(rx_data_coarse_, kCoarseBinCount);
  clear_ring(tx_data_fine_, kFineBinCount);
  clear_ring(tx_data_coarse_, kCoarseBinCount);

  const uint64_t us = now_us();
  const uint64_t ms = us / 1000;
  last_update_ms_ = ms;
  last_rx_us_ = us;
  last_tx_us_ = us;
  age_us_ = 0;

  rx_fine_bin_number_ = ms / kFineBinMs;
  rx_coarse_bin_number_ = ms / kCoarseBinMs;
  tx_fine_bin_number_ = rx_fine_bin_number_;
  tx_coarse_bin_number_ = rx_coarse_bin_number_;
  rx_fine_last_idx_ = static_cast<uint32_t>(rx_fine_bin_number_ % kFineBinCount);
  rx_coarse_last_idx_ = static_cast<uint32_t>(rx_coarse_bin_number_ % kCoarseBinCount);
  tx_fine_last_idx_ = static_cast<uint32_t>(tx_fine_bin_number_ % kFineBinCount);
  tx_coarse_last_idx_ = static_cast<uint32_t>(tx_coarse_bin_number_ % kCoarseBinCount);

  total_rx_bytes_ = 0;
  total_rx_wire_bytes_ = 0;
  total_rx_packets_ = 0;
  total_tx_bytes_ = 0;
  total_tx_wire_bytes_ = 0;
  total_tx_packets_ = 0;
  rx_oversize_packets_ = 0;
  rx_errors_ = 0;
  tx_errors_ = 0;
  rx_data_bps_last_ = 0;
  rx_data_bps_peak_ = 0;
  rx_wire_bps_last_ = 0;
  rx_wire_bps_peak_ = 0;
  tx_data_bps_last_ = 0;
  tx_data_bps_peak_ = 0;
  tx_wire_bps_last_ = 0;
  tx_wire_bps_peak_ = 0;
}

void PacketStats::update_time_locked(uint64_t now_us_value) {
  const uint64_t ms = now_us_value / 1000;
  if (ms > last_update_ms_) {
    const uint64_t rx_fine_bin = ms / kFineBinMs;
    const uint64_t rx_coarse_bin = ms / kCoarseBinMs;
    advance_ring_pair(rx_fine_, rx_data_fine_, kFineBinCount, rx_fine_last_idx_,
        rx_fine_bin - rx_fine_bin_number_, static_cast<uint32_t>(rx_fine_bin % kFineBinCount));
    rx_fine_bin_number_ = rx_fine_bin;
    advance_ring_pair(rx_coarse_, rx_data_coarse_, kCoarseBinCount, rx_coarse_last_idx_,
        rx_coarse_bin - rx_coarse_bin_number_, static_cast<uint32_t>(rx_coarse_bin % kCoarseBinCount));
    rx_coarse_bin_number_ = rx_coarse_bin;

    // TX uses same clock bins; keep in sync.
    advance_ring_pair(tx_fine_, tx_data_fine_, kFineBinCount, tx_fine_last_idx_,
        rx_fine_bin - tx_fine_bin_number_, static_cast<uint32_t>(rx_fine_bin % kFineBinCount));
    tx_fine_bin_number_ = rx_fine_bin;
    advance_ring_pair(tx_coarse_, tx_data_coarse_, kCoarseBinCount, tx_coarse_last_idx_,
        rx_coarse_bin - tx_coarse_bin_number_, static_cast<uint32_t>(rx_coarse_bin % kCoarseBinCount));
    tx_coarse_bin_number_ = rx_coarse_bin;

    last_update_ms_ = ms;
  }

  const uint64_t last_activity = std::max(last_rx_us_, last_tx_us_);
  age_us_ = (now_us_value > last_activity) ? (now_us_value - last_activity) : 0;
}

void PacketStats::AddRxPacket(uint32_t frame_len_bytes) {
  std::lock_guard<std::mutex> lock(mutex_);
  const uint64_t us = now_us();
  update_time_locked(us);
  const uint32_t wire = WireBytesFromFrame(frame_len_bytes);
  rx_fine_[rx_fine_last_idx_] += wire;
  rx_coarse_[rx_coarse_last_idx_] += wire;
  rx_data_fine_[rx_fine_last_idx_] += frame_len_bytes;
  rx_data_coarse_[rx_coarse_last_idx_] += frame_len_bytes;
  total_rx_bytes_ += frame_len_bytes;
  total_rx_wire_bytes_ += wire;
  total_rx_packets_++;
  last_rx_us_ = us;
}

void PacketStats::AddTxPacket(uint32_t frame_len_bytes) {
  std::lock_guard<std::mutex> lock(mutex_);
  const uint64_t us = now_us();
  update_time_locked(us);
  const uint32_t wire = WireBytesFromFrame(frame_len_bytes);
  tx_fine_[tx_fine_last_idx_] += wire;
  tx_coarse_[tx_coarse_last_idx_] += wire;
  tx_data_fine_[tx_fine_last_idx_] += frame_len_bytes;
  tx_data_coarse_[tx_coarse_last_idx_] += frame_len_bytes;
  total_tx_bytes_ += frame_len_bytes;
  total_tx_wire_bytes_ += wire;
  total_tx_packets_++;
  last_tx_us_ = us;
}

void PacketStats::AddOversizePacket() {
  std::lock_guard<std::mutex> lock(mutex_);
  rx_oversize_packets_++;
}

void PacketStats::AddRxError() {
  std::lock_guard<std::mutex> lock(mutex_);
  rx_errors_++;
}

void PacketStats::AddTxError() {
  std::lock_guard<std::mutex> lock(mutex_);
  tx_errors_++;
}

void PacketStats::update_bandwidth_locked(uint32_t window_ms, const uint64_t* coarse,
    uint32_t coarse_last_idx, uint64_t& bps_last, uint64_t& bps_peak) {
  if (window_ms == 0) return;
  uint32_t bins = window_ms / kCoarseBinMs;
  if (bins == 0) bins = 1;
  if (bins > kCoarseBinCount) bins = kCoarseBinCount;

  uint64_t sum = 0;
  for (uint32_t i = 0; i < bins; ++i) {
    const uint32_t idx = (coarse_last_idx + kCoarseBinCount - i) % kCoarseBinCount;
    sum += coarse[idx];
  }
  const uint64_t window_us = static_cast<uint64_t>(bins) * kCoarseBinMs * 1000ULL;
  bps_last = (window_us == 0) ? 0 : (sum * 8ULL * 1000000ULL) / window_us;
  if (bps_last > bps_peak) bps_peak = bps_last;
}

void PacketStats::UpdateBandwidth(uint32_t window_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  const uint64_t us = now_us();
  update_time_locked(us);
  update_bandwidth_locked(window_ms, rx_coarse_, rx_coarse_last_idx_,
      rx_wire_bps_last_, rx_wire_bps_peak_);
  update_bandwidth_locked(window_ms, rx_data_coarse_, rx_coarse_last_idx_,
      rx_data_bps_last_, rx_data_bps_peak_);
  update_bandwidth_locked(window_ms, tx_coarse_, tx_coarse_last_idx_,
      tx_wire_bps_last_, tx_wire_bps_peak_);
  update_bandwidth_locked(window_ms, tx_data_coarse_, tx_coarse_last_idx_,
      tx_data_bps_last_, tx_data_bps_peak_);
}

PacketStats::Ring PacketStats::select_ring_locked(uint64_t window_ms,
    const uint64_t* fine, uint32_t fine_last_idx,
    const uint64_t* coarse, uint32_t coarse_last_idx) const {
  Ring ring;
  const uint64_t fine_window = static_cast<uint64_t>(kFineBinMs) * kFineBinCount;
  if (window_ms <= fine_window) {
    ring.sums = fine;
    ring.bin_ms = kFineBinMs;
    ring.bin_count = kFineBinCount;
    ring.last_idx = fine_last_idx;
  } else {
    ring.sums = coarse;
    ring.bin_ms = kCoarseBinMs;
    ring.bin_count = kCoarseBinCount;
    ring.last_idx = coarse_last_idx;
  }
  return ring;
}

void PacketStats::get_mbps_locked(double* out_mbps, uint32_t points,
    uint64_t window_ms, const Ring& ring) const {
  if (out_mbps == nullptr || points == 0 || window_ms == 0) return;
  for (uint32_t i = 0; i < points; ++i) out_mbps[i] = 0.0;

  uint64_t bins_to_scan = (window_ms + ring.bin_ms - 1) / ring.bin_ms;
  if (bins_to_scan > ring.bin_count) bins_to_scan = ring.bin_count;

  const double bins_per_point = (static_cast<double>(window_ms) / static_cast<double>(ring.bin_ms)) /
      static_cast<double>(points);
  const double points_per_s = 1000.0 * static_cast<double>(points) / static_cast<double>(window_ms);

  for (uint32_t i = 0; i < points; ++i) {
    const double start = static_cast<double>(i) * bins_per_point;
    const double end = static_cast<double>(i + 1) * bins_per_point;
    const uint32_t first_bin = static_cast<uint32_t>(start);
    uint32_t last_bin = (end >= static_cast<double>(bins_to_scan))
        ? static_cast<uint32_t>(bins_to_scan - 1)
        : static_cast<uint32_t>(end);
    if (last_bin < first_bin) last_bin = first_bin;

    double bytes = 0.0;
    for (uint32_t b = first_bin; b <= last_bin && b < bins_to_scan; ++b) {
      const double overlap_start = std::max(start, static_cast<double>(b));
      const double overlap_end = std::min(end, static_cast<double>(b + 1));
      const double overlap = overlap_end - overlap_start;
      if (overlap <= 0.0) continue;
      const uint32_t idx = (ring.last_idx + ring.bin_count - b) % ring.bin_count;
      bytes += static_cast<double>(ring.sums[idx]) * overlap;
    }
    out_mbps[i] = (bytes * 8.0 * points_per_s) / 1000000.0;
  }
}

void PacketStats::GetRxDataMbps(double* out_mbps, uint32_t points, uint64_t window_ms) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const Ring ring = select_ring_locked(window_ms, rx_data_fine_, rx_fine_last_idx_,
      rx_data_coarse_, rx_coarse_last_idx_);
  get_mbps_locked(out_mbps, points, window_ms, ring);
}

void PacketStats::GetTxDataMbps(double* out_mbps, uint32_t points, uint64_t window_ms) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const Ring ring = select_ring_locked(window_ms, tx_data_fine_, tx_fine_last_idx_,
      tx_data_coarse_, tx_coarse_last_idx_);
  get_mbps_locked(out_mbps, points, window_ms, ring);
}

void PacketStats::GetRxWireMbps(double* out_mbps, uint32_t points, uint64_t window_ms) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const Ring ring = select_ring_locked(window_ms, rx_fine_, rx_fine_last_idx_, rx_coarse_, rx_coarse_last_idx_);
  get_mbps_locked(out_mbps, points, window_ms, ring);
}

void PacketStats::GetTxWireMbps(double* out_mbps, uint32_t points, uint64_t window_ms) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const Ring ring = select_ring_locked(window_ms, tx_fine_, tx_fine_last_idx_, tx_coarse_, tx_coarse_last_idx_);
  get_mbps_locked(out_mbps, points, window_ms, ring);
}

uint64_t PacketStats::total_rx_packets() const { std::lock_guard<std::mutex> lock(mutex_); return total_rx_packets_; }
uint64_t PacketStats::total_tx_packets() const { std::lock_guard<std::mutex> lock(mutex_); return total_tx_packets_; }
uint64_t PacketStats::total_rx_bytes() const { std::lock_guard<std::mutex> lock(mutex_); return total_rx_bytes_; }
uint64_t PacketStats::total_tx_bytes() const { std::lock_guard<std::mutex> lock(mutex_); return total_tx_bytes_; }
uint64_t PacketStats::total_rx_wire_bytes() const { std::lock_guard<std::mutex> lock(mutex_); return total_rx_wire_bytes_; }
uint64_t PacketStats::total_tx_wire_bytes() const { std::lock_guard<std::mutex> lock(mutex_); return total_tx_wire_bytes_; }
uint64_t PacketStats::rx_oversize_packets() const { std::lock_guard<std::mutex> lock(mutex_); return rx_oversize_packets_; }
uint64_t PacketStats::rx_errors() const { std::lock_guard<std::mutex> lock(mutex_); return rx_errors_; }
uint64_t PacketStats::tx_errors() const { std::lock_guard<std::mutex> lock(mutex_); return tx_errors_; }
uint64_t PacketStats::rx_data_bits_per_second() const { std::lock_guard<std::mutex> lock(mutex_); return rx_data_bps_last_; }
uint64_t PacketStats::tx_data_bits_per_second() const { std::lock_guard<std::mutex> lock(mutex_); return tx_data_bps_last_; }
uint64_t PacketStats::peak_rx_data_bits_per_second() const { std::lock_guard<std::mutex> lock(mutex_); return rx_data_bps_peak_; }
uint64_t PacketStats::peak_tx_data_bits_per_second() const { std::lock_guard<std::mutex> lock(mutex_); return tx_data_bps_peak_; }
uint64_t PacketStats::rx_wire_bits_per_second() const { std::lock_guard<std::mutex> lock(mutex_); return rx_wire_bps_last_; }
uint64_t PacketStats::tx_wire_bits_per_second() const { std::lock_guard<std::mutex> lock(mutex_); return tx_wire_bps_last_; }
uint64_t PacketStats::peak_rx_wire_bits_per_second() const { std::lock_guard<std::mutex> lock(mutex_); return rx_wire_bps_peak_; }
uint64_t PacketStats::peak_tx_wire_bits_per_second() const { std::lock_guard<std::mutex> lock(mutex_); return tx_wire_bps_peak_; }
uint64_t PacketStats::rx_bits_per_second() const { return rx_wire_bits_per_second(); }
uint64_t PacketStats::tx_bits_per_second() const { return tx_wire_bits_per_second(); }
uint64_t PacketStats::peak_rx_bits_per_second() const { return peak_rx_wire_bits_per_second(); }
uint64_t PacketStats::peak_tx_bits_per_second() const { return peak_tx_wire_bits_per_second(); }
uint64_t PacketStats::age_ms() const { std::lock_guard<std::mutex> lock(mutex_); return age_us_ / 1000; }

DirectionStats PacketStats::rx_stats() const {
  std::lock_guard<std::mutex> lock(mutex_);
  DirectionStats stats;
  stats.packets = total_rx_packets_;
  stats.data_bytes = total_rx_bytes_;
  stats.wire_bytes = total_rx_wire_bytes_;
  stats.data_bits_per_second = rx_data_bps_last_;
  stats.wire_bits_per_second = rx_wire_bps_last_;
  stats.peak_data_bits_per_second = rx_data_bps_peak_;
  stats.peak_wire_bits_per_second = rx_wire_bps_peak_;
  return stats;
}

DirectionStats PacketStats::tx_stats() const {
  std::lock_guard<std::mutex> lock(mutex_);
  DirectionStats stats;
  stats.packets = total_tx_packets_;
  stats.data_bytes = total_tx_bytes_;
  stats.wire_bytes = total_tx_wire_bytes_;
  stats.data_bits_per_second = tx_data_bps_last_;
  stats.wire_bits_per_second = tx_wire_bps_last_;
  stats.peak_data_bits_per_second = tx_data_bps_peak_;
  stats.peak_wire_bits_per_second = tx_wire_bps_peak_;
  return stats;
}

} // namespace pcap_iface_mgr
