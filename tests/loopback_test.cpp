// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "interface_manager.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <string>
#include <vector>

namespace {

constexpr uint16_t kGoodEtherType = 0x88b5;
constexpr uint16_t kOtherEtherType = 0x88b6;
constexpr int kSkipReturnCode = 77;

bool g_skipped = false;

bool Expect(bool condition, const char* message) {
  if (!condition) {
    std::fprintf(stderr, "FAIL: %s\n", message);
    return false;
  }
  return true;
}

std::string Lower(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(),
      [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
  return value;
}

bool IsPermissionError(const std::string& error) {
  const std::string lower = Lower(error);
  return lower.find("permission") != std::string::npos ||
         lower.find("operation not permitted") != std::string::npos;
}

std::vector<uint8_t> MakeFrame(
    uint16_t etherType, uint8_t marker, size_t payload_length = 32) {
  std::vector<uint8_t> frame(14 + payload_length, 0);
  frame[0] = 0x02;
  frame[1] = 0x00;
  frame[2] = 0x00;
  frame[3] = 0x00;
  frame[4] = 0x00;
  frame[5] = 0x02;
  frame[6] = 0x02;
  frame[7] = 0x00;
  frame[8] = 0x00;
  frame[9] = 0x00;
  frame[10] = 0x00;
  frame[11] = 0x01;
  frame[12] = static_cast<uint8_t>((etherType >> 8) & 0xFF);
  frame[13] = static_cast<uint8_t>(etherType & 0xFF);
  for (size_t i = 0; i < payload_length; ++i) {
    frame[14 + i] = (i == 0) ? marker : static_cast<uint8_t>(marker + i);
  }
  return frame;
}

uint16_t FrameEtherType(const std::vector<uint8_t>& frame) {
  if (frame.size() < 14) {
    return 0;
  }
  return static_cast<uint16_t>((frame[12] << 8) | frame[13]);
}

struct CaptureState {
  std::mutex mutex;
  std::condition_variable cv;
  std::vector<std::vector<uint8_t>> packets;

  void OnPacket(const pcap_iface_mgr::CapturedPacket& packet) {
    if (packet.data == nullptr || packet.length == 0) {
      return;
    }
    {
      std::lock_guard<std::mutex> lock(mutex);
      packets.emplace_back(packet.data, packet.data + packet.length);
    }
    cv.notify_all();
  }

  bool WaitForPacketCount(size_t count, std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(mutex);
    return cv.wait_for(lock, timeout,
        [&]() { return packets.size() >= count; });
  }

  bool WaitForPayloadMarkers(
      const std::vector<uint8_t>& markers, std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(mutex);
    return cv.wait_for(lock, timeout, [&]() {
      for (uint8_t marker : markers) {
        bool found = false;
        for (const auto& packet : packets) {
          if (packet.size() > 14 && packet[14] == marker) {
            found = true;
            break;
          }
        }
        if (!found) {
          return false;
        }
      }
      return true;
    });
  }

  std::vector<std::vector<uint8_t>> Snapshot() {
    std::lock_guard<std::mutex> lock(mutex);
    return packets;
  }
};

void CaptureCallback(pcap_iface_mgr::InterfaceSession&,
    const pcap_iface_mgr::CapturedPacket& packet,
    void* user) {
  auto* state = static_cast<CaptureState*>(user);
  if (state != nullptr) {
    state->OnPacket(packet);
  }
}

struct TransmitState {
  std::mutex mutex;
  std::condition_variable cv;
  std::vector<std::vector<uint8_t>> frames;
  size_t next = 0;
  std::atomic<int> injected{0};

  bool Provide(pcap_iface_mgr::TransmitFrame& frame) {
    std::lock_guard<std::mutex> lock(mutex);
    if (next >= frames.size()) {
      return false;
    }
    frame.bytes = frames[next++];
    frame.period_us = 0;
    return true;
  }

  bool WaitForInjected(int count, std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(mutex);
    return cv.wait_for(lock, timeout,
        [&]() { return injected.load() >= count; });
  }
};

bool TransmitProvider(pcap_iface_mgr::InterfaceSession&,
    pcap_iface_mgr::TransmitFrame& frame,
    void* user) {
  auto* state = static_cast<TransmitState*>(user);
  return (state != nullptr) && state->Provide(frame);
}

void TransmitResultCallback(pcap_iface_mgr::InterfaceSession&,
    const uint8_t*,
    uint32_t,
    bool injected,
    void* user) {
  auto* state = static_cast<TransmitState*>(user);
  if (state == nullptr) {
    return;
  }
  if (injected) {
    state->injected.fetch_add(1);
  }
  state->cv.notify_all();
}

bool TestSessionSendReceive() {
  CaptureState capture;
  pcap_iface_mgr::InterfaceSession session("lo",
      pcap_iface_mgr::MacAddress(),
      pcap_iface_mgr::Ipv4Address());

  bool ok = Expect(session.set_filter("ether proto 0x88b5") ==
                       pcap_iface_mgr::Status::Ok,
      "loopback capture filter was rejected");
  if (!ok) {
    return false;
  }

  if (session.open() != pcap_iface_mgr::Status::Ok) {
    if (IsPermissionError(session.last_error())) {
      std::fprintf(stderr, "SKIP: loopback capture requires privileges: %s\n",
          session.last_error().c_str());
      g_skipped = true;
      return true;
    }
    std::fprintf(stderr, "FAIL: open loopback failed: %s\n",
        session.last_error().c_str());
    return false;
  }

  if (!Expect(session.start_capture(CaptureCallback, &capture) ==
                  pcap_iface_mgr::Status::Ok,
          "start loopback capture failed")) {
    session.close();
    return false;
  }

  const std::vector<uint8_t> sent = MakeFrame(kGoodEtherType, 0x42);
  ok &= Expect(session.send(sent.data(),
                  static_cast<uint32_t>(sent.size())) ==
                  pcap_iface_mgr::Status::Ok,
      "send loopback frame failed");
  const bool received = capture.WaitForPacketCount(1,
      std::chrono::milliseconds(2000));
  session.stop_capture();

  ok &= Expect(received, "loopback capture did not receive the sent frame");
  const std::vector<std::vector<uint8_t>> packets = capture.Snapshot();
  bool matched = false;
  for (const auto& packet : packets) {
    if (packet == sent) {
      matched = true;
      break;
    }
  }
  ok &= Expect(matched, "captured loopback frame did not match sent bytes");
  ok &= Expect(session.stats().total_tx_packets() == 1,
      "loopback TX packet count mismatch");
  ok &= Expect(session.stats().total_tx_bytes() == sent.size(),
      "loopback TX byte count mismatch");
  ok &= Expect(session.stats().total_rx_packets() >= 1,
      "loopback RX packet count was not updated");
  ok &= Expect(session.stats().total_rx_bytes() >= sent.size(),
      "loopback RX byte count was not updated");

  session.close();
  return ok;
}

bool TestManagerTransmitAndFilter() {
  CaptureState capture;
  TransmitState transmit;
  pcap_iface_mgr::InterfaceManager manager;

  if (!Expect(manager.refresh() == pcap_iface_mgr::Status::Ok,
          "interface discovery failed")) {
    return false;
  }
  if (!manager.has_interface("lo")) {
    std::fprintf(stderr, "SKIP: loopback interface lo is not available\n");
    g_skipped = true;
    return true;
  }
  if (!Expect(manager.set_filter("lo", "ether proto 0x88b5") ==
                  pcap_iface_mgr::Status::Ok,
          "manager rejected loopback capture filter")) {
    return false;
  }
  if (manager.open("lo") != pcap_iface_mgr::Status::Ok) {
    if (IsPermissionError(manager.last_error())) {
      std::fprintf(stderr, "SKIP: loopback capture requires privileges: %s\n",
          manager.last_error().c_str());
      g_skipped = true;
      return true;
    }
    std::fprintf(stderr, "FAIL: manager open loopback failed: %s\n",
        manager.last_error().c_str());
    return false;
  }

  pcap_iface_mgr::InterfaceSession* session = manager.find("lo");
  bool ok = Expect(session != nullptr, "manager did not return loopback session");
  if (!ok) {
    manager.close("lo");
    return false;
  }

  if (!Expect(manager.start_capture("lo", CaptureCallback, &capture) ==
                  pcap_iface_mgr::Status::Ok,
          "manager start loopback capture failed")) {
    manager.close("lo");
    return false;
  }

  // Frames with another EtherType must be filtered out of capture while still
  // counting as transmitted packets.
  const std::vector<uint8_t> filteredA = MakeFrame(kOtherEtherType, 0xa0);
  const std::vector<uint8_t> filteredB = MakeFrame(kOtherEtherType, 0xa1);
  ok &= Expect(session->send(filteredA.data(),
                  static_cast<uint32_t>(filteredA.size())) ==
                  pcap_iface_mgr::Status::Ok,
      "send filtered frame A failed");
  ok &= Expect(session->send(filteredB.data(),
                  static_cast<uint32_t>(filteredB.size())) ==
                  pcap_iface_mgr::Status::Ok,
      "send filtered frame B failed");

  const std::vector<uint8_t> markers = {0x10, 0x20, 0x30};
  uint64_t expectedTxBytes = filteredA.size() + filteredB.size();
  uint64_t expectedRxBytes = 0;
  std::vector<uint8_t> expectedMarkers;
  for (size_t i = 0; i < markers.size(); ++i) {
    std::vector<uint8_t> frame =
        MakeFrame(kGoodEtherType, markers[i], 32 + i * 16);
    expectedTxBytes += frame.size();
    expectedRxBytes += frame.size();
    expectedMarkers.push_back(markers[i]);
    transmit.frames.push_back(std::move(frame));
  }

  if (!Expect(manager.start_transmit("lo", 2, TransmitProvider, &transmit,
                  TransmitResultCallback) == pcap_iface_mgr::Status::Ok,
          "manager start loopback transmit failed")) {
    manager.stop_capture("lo");
    manager.close("lo");
    return false;
  }

  ok &= Expect(transmit.WaitForInjected(3, std::chrono::milliseconds(2000)),
      "transmit workers did not inject all frames");
  ok &= Expect(capture.WaitForPayloadMarkers(expectedMarkers,
                  std::chrono::milliseconds(2000)),
      "loopback capture did not receive all transmitted frames");
  manager.stop_transmit("lo");
  manager.stop_capture("lo");

  const std::vector<std::vector<uint8_t>> packets = capture.Snapshot();
  for (const auto& packet : packets) {
    ok &= Expect(FrameEtherType(packet) == kGoodEtherType,
        "capture filter did not reject non-matching EtherType");
    bool isExpected = false;
    for (const auto& frame : transmit.frames) {
      if (packet == frame) {
        isExpected = true;
        break;
      }
    }
    ok &= Expect(isExpected, "captured loopback frame had unexpected bytes");
  }
  for (const auto& frame : transmit.frames) {
    bool found = false;
    for (const auto& packet : packets) {
      if (packet == frame) {
        found = true;
        break;
      }
    }
    ok &= Expect(found, "transmitted loopback frame was not captured");
  }

  ok &= Expect(session->stats().total_tx_packets() == 5,
      "manager TX packet count mismatch");
  ok &= Expect(session->stats().total_tx_bytes() == expectedTxBytes,
      "manager TX byte count mismatch");
  ok &= Expect(session->stats().total_rx_packets() >= markers.size(),
      "manager RX packet count was not updated");
  ok &= Expect(session->stats().total_rx_bytes() >= expectedRxBytes,
      "manager RX byte count was not updated");

  manager.close("lo");
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  ok &= TestSessionSendReceive();
  ok &= TestManagerTransmitAndFilter();
  if (!ok) {
    return 1;
  }
  if (g_skipped) {
    std::printf("loopback tests skipped: capture privileges unavailable\n");
    return kSkipReturnCode;
  }
  std::printf("loopback tests passed\n");
  return 0;
}
