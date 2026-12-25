// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#pragma once

#if !defined(__linux__)
#error "pcap_iface_mgr is Linux-only (uses Linux ethtool/ioctl/pcap_inject semantics)."
#endif

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <sys/time.h>
#include <vector>

namespace pcap_iface_mgr {

// Maximum supported Ethernet frame envelope for capture/send (bytes).
// Packets with caplen or original length above this are treated as oversize.
constexpr size_t kMaxCaptureBytes = 2000;

enum class Status {
  Ok = 0,
  Error = -1,
};

struct MacAddress {
  uint8_t bytes[6] = {0, 0, 0, 0, 0, 0};

  bool is_zero() const;
  std::string to_string() const;
};

struct Ipv4Address {
  uint8_t bytes[4] = {0, 0, 0, 0};

  bool is_zero() const;
  std::string to_string() const;
};

struct InterfaceInfo {
  std::string name;
  MacAddress mac;
  Ipv4Address ipv4;
};

struct CapturedPacket {
  const uint8_t* data = nullptr;
  uint32_t length = 0;
  struct timeval timestamp {};
};

struct TransmitFrame {
  std::vector<uint8_t> bytes;
  // Sleep after a successful inject. 0 means no pacing delay.
  uint32_t period_us = 0;
};

class InterfaceSession;

using CaptureCallback = std::function<void(InterfaceSession& session,
    const CapturedPacket& packet,
    void* user)>;

// Called repeatedly by each transmit worker while transmit is active.
// Return true when a frame was produced (frame.bytes may be empty to mean
// "nothing to send now"; period_us still applies). Return false to stop the
// calling worker.
using TransmitProvider = std::function<bool(InterfaceSession& session,
    TransmitFrame& frame,
    void* user)>;

using TransmitResultCallback = std::function<void(InterfaceSession& session,
    const uint8_t* data,
    uint32_t length,
    bool injected,
    void* user)>;

enum class EventKind {
  OversizeCapture,
  CaptureError,
  InjectionFailure,
  // Non-fatal libpcap warning (e.g. pcap_activate() returning PCAP_WARNING_*).
  CaptureWarning,
};

struct Event {
  EventKind kind = EventKind::CaptureError;
  std::string interface;
  std::string message;
  uint64_t value = 0;
};

using EventCallback = std::function<void(const Event& event)>;

} // namespace pcap_iface_mgr
