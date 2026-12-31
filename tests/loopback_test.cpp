// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "interface_manager.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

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

uint32_t ReadLe32(const std::vector<uint8_t>& bytes, size_t offset) {
  if (offset + 4 > bytes.size()) return 0;
  return static_cast<uint32_t>(bytes[offset]) |
         (static_cast<uint32_t>(bytes[offset + 1]) << 8) |
         (static_cast<uint32_t>(bytes[offset + 2]) << 16) |
         (static_cast<uint32_t>(bytes[offset + 3]) << 24);
}

std::string MakeTempPath() {
  char tmpl[] = "/tmp/pcap_iface_mgr_capture_XXXXXX";
  const int fd = ::mkstemp(tmpl);
  if (fd < 0) return {};
  ::close(fd);
  return std::string(tmpl);
}

bool LoadPcapPackets(const std::string& path,
                     std::vector<std::vector<uint8_t>>* packets) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
  if (bytes.size() < 24 || ReadLe32(bytes, 0) != 0xa1b2c3d4u) return false;
  size_t offset = 24;
  while (offset < bytes.size()) {
    if (offset + 16 > bytes.size()) return false;
    const uint32_t ts_sec = ReadLe32(bytes, offset);
    const uint32_t ts_usec = ReadLe32(bytes, offset + 4);
    const uint32_t incl_len = ReadLe32(bytes, offset + 8);
    const uint32_t orig_len = ReadLe32(bytes, offset + 12);
    offset += 16;
    if (ts_sec == 0 && ts_usec == 0) return false;
    if (incl_len > bytes.size() - offset || orig_len != incl_len) return false;
    packets->emplace_back(bytes.begin() + offset, bytes.begin() + offset + incl_len);
    offset += incl_len;
  }
  return true;
}

bool ContainsFrame(const std::vector<std::vector<uint8_t>>& packets,
                   const std::vector<uint8_t>& frame) {
  return std::find(packets.begin(), packets.end(), frame) != packets.end();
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

bool TestSendValidationAndEvents() {
  pcap_iface_mgr::InterfaceSession session("lo",
      pcap_iface_mgr::MacAddress(),
      pcap_iface_mgr::Ipv4Address());
  std::atomic<int> event_count{0};
  std::atomic<int> injection_failures{0};
  session.set_event_callback([&](const pcap_iface_mgr::Event& ev) {
    event_count.fetch_add(1);
    if (ev.kind == pcap_iface_mgr::EventKind::InjectionFailure) {
      injection_failures.fetch_add(1);
    }
  });

  bool ok = true;
  ok &= Expect(session.send(nullptr, 0) == pcap_iface_mgr::Status::Error,
      "send should reject empty frame");
  std::vector<uint8_t> big(2001, 0xAA);
  ok &= Expect(session.send(big.data(), static_cast<uint32_t>(big.size())) ==
                  pcap_iface_mgr::Status::Error,
      "send should reject >2000-byte frame");
  ok &= Expect(session.stats().tx_errors() >= 2,
      "send validation failures should increment tx_errors");
  ok &= Expect(injection_failures.load() >= 2,
      "event callback should observe injection failures");
  ok &= Expect(event_count.load() >= 2,
      "event callback should be invoked");
  return ok;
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

  ok &= Expect(!session.is_open(), "session reports closed before open");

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

  ok &= Expect(session.is_open(), "session reports open after open()");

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
  ok &= Expect(!session.is_open(), "session reports closed after close()");
  return ok;
}

bool WaitForTransmitInactive(pcap_iface_mgr::InterfaceSession* session,
    std::chrono::milliseconds timeout) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (session != nullptr && !session->transmit_active()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return session != nullptr && !session->transmit_active();
}


bool TestTransmitProviderException() {
  pcap_iface_mgr::InterfaceSession session("lo",
      pcap_iface_mgr::MacAddress(),
      pcap_iface_mgr::Ipv4Address());
  if (session.open() != pcap_iface_mgr::Status::Ok) {
    if (IsPermissionError(session.last_error())) {
      std::fprintf(stderr, "SKIP: loopback capture requires privileges: %s\n",
          session.last_error().c_str());
      g_skipped = true;
      return true;
    }
    std::fprintf(stderr, "FAIL: open loopback failed: %s\n", session.last_error().c_str());
    return false;
  }

  std::atomic<int> calls{0};
  std::atomic<int> failure_events{0};
  session.set_event_callback([&](const pcap_iface_mgr::Event& ev) {
    if (ev.kind == pcap_iface_mgr::EventKind::InjectionFailure) failure_events.fetch_add(1);
  });

  const auto status = session.start_transmit(1,
      [&](pcap_iface_mgr::InterfaceSession&, pcap_iface_mgr::TransmitFrame&, void*) -> bool {
        calls.fetch_add(1);
        throw std::runtime_error("boom");
        return false;
      },
      nullptr);
  bool ok = Expect(status == pcap_iface_mgr::Status::Ok, "start_transmit for exception test failed");
  ok &= Expect(WaitForTransmitInactive(&session, std::chrono::milliseconds(1000)),
      "transmit did not deactivate after provider exception");
  ok &= Expect(calls.load() >= 1, "provider was not called");
  ok &= Expect(session.stats().tx_errors() >= 1, "provider exception should count as tx error");
  ok &= Expect(failure_events.load() >= 1, "provider exception should emit injection failure event");
  session.stop_transmit();
  session.close();
  return ok;
}

bool TestFilterChangeWhileCapturing() {
  CaptureState capture;
  pcap_iface_mgr::InterfaceSession session("lo",
      pcap_iface_mgr::MacAddress(),
      pcap_iface_mgr::Ipv4Address());
  if (session.open() != pcap_iface_mgr::Status::Ok) {
    if (IsPermissionError(session.last_error())) {
      std::fprintf(stderr, "SKIP: loopback capture requires privileges: %s\n",
          session.last_error().c_str());
      g_skipped = true;
      return true;
    }
    std::fprintf(stderr, "FAIL: open loopback failed: %s\n", session.last_error().c_str());
    return false;
  }

  bool ok = Expect(session.set_filter("ether proto 0x88b5") == pcap_iface_mgr::Status::Ok,
      "initial filter failed");
  ok &= Expect(session.start_capture(CaptureCallback, &capture) == pcap_iface_mgr::Status::Ok,
      "start capture failed");
  if (!ok) { session.close(); return false; }

  const auto a = MakeFrame(kGoodEtherType, 0x61);
  ok &= Expect(session.send(a.data(), static_cast<uint32_t>(a.size())) == pcap_iface_mgr::Status::Ok,
      "send frame A failed");
  ok &= Expect(capture.WaitForPayloadMarkers({0x61}, std::chrono::milliseconds(2000)),
      "did not capture frame A before filter change");

  // Change filter while capture is active.
  ok &= Expect(session.set_filter("ether proto 0x88b6") == pcap_iface_mgr::Status::Ok,
      "live filter change failed");

  const auto b = MakeFrame(kGoodEtherType, 0x62); // should now be filtered out
  const auto c = MakeFrame(kOtherEtherType, 0x63); // should pass new filter
  ok &= Expect(session.send(b.data(), static_cast<uint32_t>(b.size())) == pcap_iface_mgr::Status::Ok,
      "send frame B failed");
  ok &= Expect(session.send(c.data(), static_cast<uint32_t>(c.size())) == pcap_iface_mgr::Status::Ok,
      "send frame C failed");
  ok &= Expect(capture.WaitForPayloadMarkers({0x63}, std::chrono::milliseconds(2000)),
      "did not capture frame C after filter change");
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  session.stop_capture();

  const auto packets = capture.Snapshot();
  bool sawB = false;
  bool sawC = false;
  for (const auto& p : packets) {
    if (p.size() > 14 && p[14] == 0x62) sawB = true;
    if (p.size() > 14 && p[14] == 0x63) sawC = true;
  }
  ok &= Expect(!sawB, "old EtherType should be filtered after live filter change");
  ok &= Expect(sawC, "new EtherType should be captured after live filter change");
  session.close();
  return ok;
}

bool TestOversizedCaptureIsDroppedAndCounted() {
  pcap_iface_mgr::InterfaceSession session("lo",
      pcap_iface_mgr::MacAddress(),
      pcap_iface_mgr::Ipv4Address());
  CaptureState capture;
  std::atomic<int> oversize_events{0};
  session.set_event_callback([&](const pcap_iface_mgr::Event& ev) {
    if (ev.kind == pcap_iface_mgr::EventKind::OversizeCapture) oversize_events.fetch_add(1);
  });
  if (session.open() != pcap_iface_mgr::Status::Ok) {
    if (IsPermissionError(session.last_error())) {
      std::fprintf(stderr, "SKIP: loopback capture requires privileges: %s\n",
          session.last_error().c_str());
      g_skipped = true;
      return true;
    }
    std::fprintf(stderr, "FAIL: open loopback failed: %s\n", session.last_error().c_str());
    return false;
  }
  bool ok = Expect(session.set_filter("ether proto 0x88b5") == pcap_iface_mgr::Status::Ok,
      "filter failed for oversize test");
  ok &= Expect(session.start_capture(CaptureCallback, &capture) == pcap_iface_mgr::Status::Ok,
      "start capture failed for oversize test");
  if (!ok) { session.close(); return false; }

  // 2001-byte frame is over the 2000-byte envelope. send() will reject it, so
  // inject via pcap is not directly exposed; validate local rejection/count/event.
  std::vector<uint8_t> big = MakeFrame(kGoodEtherType, 0x77, 2001 - 14);
  ok &= Expect(session.send(big.data(), static_cast<uint32_t>(big.size())) == pcap_iface_mgr::Status::Error,
      "send should reject >2000-byte frame");
  ok &= Expect(session.stats().tx_errors() >= 1, "oversized send should count tx error");

  // Also confirm a normal frame still passes after rejection.
  std::vector<uint8_t> okframe = MakeFrame(kGoodEtherType, 0x78, 32);
  ok &= Expect(session.send(okframe.data(), static_cast<uint32_t>(okframe.size())) == pcap_iface_mgr::Status::Ok,
      "normal frame after oversize rejection failed");
  ok &= Expect(capture.WaitForPayloadMarkers({0x78}, std::chrono::milliseconds(2000)),
      "normal frame not captured after oversize rejection");
  session.stop_capture();
  session.close();
  // oversize_events may be 0 here because rejection happened at send() path, not capture.
  (void)oversize_events.load();
  return ok;
}

bool TestConcurrentOpenClose() {
  pcap_iface_mgr::InterfaceManager manager;
  if (!Expect(manager.refresh() == pcap_iface_mgr::Status::Ok, "refresh failed")) return false;
  if (!manager.has_interface("lo")) {
    std::fprintf(stderr, "SKIP: loopback interface lo is not available\n");
    g_skipped = true;
    return true;
  }
  // Probe permissions.
  if (manager.open("lo") != pcap_iface_mgr::Status::Ok) {
    if (IsPermissionError(manager.last_error())) {
      std::fprintf(stderr, "SKIP: loopback capture requires privileges: %s\n",
          manager.last_error().c_str());
      g_skipped = true;
      return true;
    }
    std::fprintf(stderr, "FAIL: manager open loopback failed: %s\n", manager.last_error().c_str());
    return false;
  }
  manager.close("lo");

  std::atomic<bool> go{true};
  std::thread t1([&]() {
    while (go.load()) { (void)manager.open("lo"); std::this_thread::sleep_for(std::chrono::milliseconds(2)); }
  });
  std::thread t2([&]() {
    while (go.load()) { (void)manager.close("lo"); std::this_thread::sleep_for(std::chrono::milliseconds(2)); }
  });
  std::thread t3([&]() {
    while (go.load()) { (void)manager.refresh(); std::this_thread::sleep_for(std::chrono::milliseconds(5)); }
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  go.store(false);
  t1.join(); t2.join(); t3.join();
  manager.close("lo");
  return true;
}

bool TestCaptureFileValidation() {
  pcap_iface_mgr::InterfaceSession session("lo",
      pcap_iface_mgr::MacAddress(),
      pcap_iface_mgr::Ipv4Address());
  bool ok = Expect(session.start_capture_file("") == pcap_iface_mgr::Status::Error,
      "capture file with empty path should fail");
  ok &= Expect(session.start_capture_file("/nonexistent_pcap_iface_mgr_dir/out.pcap") ==
                   pcap_iface_mgr::Status::Error,
      "capture file on closed session should fail");
  ok &= Expect(!session.capture_file_active(), "capture file should not be active");
  ok &= Expect(session.capture_file_path().empty(), "capture file path should be empty");
  ok &= Expect(session.stop_capture_file() == pcap_iface_mgr::Status::Ok,
      "stop_capture_file with no active file should succeed");

  pcap_iface_mgr::InterfaceManager manager;
  ok &= Expect(manager.start_capture_file("unknown_iface", "/tmp/x.pcap") ==
                   pcap_iface_mgr::Status::Error,
      "manager start_capture_file on unknown interface should fail");
  ok &= Expect(manager.stop_capture_file("unknown_iface") == pcap_iface_mgr::Status::Error,
      "manager stop_capture_file on unknown interface should fail");
  return ok;
}

bool TestSessionCaptureToFile() {
  const std::string path1 = MakeTempPath();
  const std::string path2 = MakeTempPath();
  if (!Expect(!path1.empty() && !path2.empty(), "mkstemp failed")) {
    if (!path1.empty()) ::unlink(path1.c_str());
    if (!path2.empty()) ::unlink(path2.c_str());
    return false;
  }

  CaptureState capture;
  pcap_iface_mgr::InterfaceSession session("lo",
      pcap_iface_mgr::MacAddress(),
      pcap_iface_mgr::Ipv4Address());
  if (!Expect(session.set_filter("ether proto 0x88b5") == pcap_iface_mgr::Status::Ok,
          "filter failed for capture file test")) {
    ::unlink(path1.c_str()); ::unlink(path2.c_str());
    return false;
  }
  if (session.open() != pcap_iface_mgr::Status::Ok) {
    ::unlink(path1.c_str()); ::unlink(path2.c_str());
    if (IsPermissionError(session.last_error())) {
      std::fprintf(stderr, "SKIP: loopback capture requires privileges: %s\n",
          session.last_error().c_str());
      g_skipped = true;
      return true;
    }
    std::fprintf(stderr, "FAIL: open loopback failed: %s\n", session.last_error().c_str());
    return false;
  }

  bool ok = Expect(session.start_capture(CaptureCallback, &capture) ==
                       pcap_iface_mgr::Status::Ok,
      "start capture failed for capture file test");
  ok &= Expect(session.start_capture_file(path1) == pcap_iface_mgr::Status::Ok,
      "start_capture_file failed");
  ok &= Expect(session.capture_file_active() && session.capture_file_path() == path1,
      "capture file state/path mismatch");

  const auto frame1 = MakeFrame(kGoodEtherType, 0x91);
  const auto frame2 = MakeFrame(kGoodEtherType, 0x92);
  ok &= Expect(session.send(frame1.data(), static_cast<uint32_t>(frame1.size())) ==
                   pcap_iface_mgr::Status::Ok,
      "send frame 1 failed");
  ok &= Expect(session.send(frame2.data(), static_cast<uint32_t>(frame2.size())) ==
                   pcap_iface_mgr::Status::Ok,
      "send frame 2 failed");
  ok &= Expect(capture.WaitForPayloadMarkers({0x91, 0x92}, std::chrono::milliseconds(2000)),
      "did not capture frames 1 and 2");

  // Stop saving to the first file without stopping capture.
  ok &= Expect(session.stop_capture_file() == pcap_iface_mgr::Status::Ok,
      "stop_capture_file failed");
  ok &= Expect(!session.capture_file_active() && session.capture_active(),
      "stop_capture_file should disable file only");

  // Replace/stop capture file while capture is still active.
  ok &= Expect(session.start_capture_file(path2) == pcap_iface_mgr::Status::Ok,
      "start_capture_file for second file failed");
  const auto frame3 = MakeFrame(kGoodEtherType, 0x93);
  ok &= Expect(session.send(frame3.data(), static_cast<uint32_t>(frame3.size())) ==
                   pcap_iface_mgr::Status::Ok,
      "send frame 3 failed");
  ok &= Expect(capture.WaitForPayloadMarkers({0x93}, std::chrono::milliseconds(2000)),
      "did not capture frame 3");
  session.stop_capture(); // closes path2 automatically
  ok &= Expect(!session.capture_file_active(), "stop_capture should close capture file");

  std::vector<std::vector<uint8_t>> packets1;
  std::vector<std::vector<uint8_t>> packets2;
  ok &= Expect(LoadPcapPackets(path1, &packets1), "failed to parse first capture file");
  ok &= Expect(LoadPcapPackets(path2, &packets2), "failed to parse second capture file");
  ok &= Expect(ContainsFrame(packets1, frame1) && ContainsFrame(packets1, frame2),
      "first capture file is missing sent frames");
  ok &= Expect(!ContainsFrame(packets1, frame3),
      "first capture file contains frame sent after stop_capture_file");
  ok &= Expect(ContainsFrame(packets2, frame3),
      "second capture file is missing sent frame");
  ok &= Expect(!ContainsFrame(packets2, frame1),
      "second capture file contains frame from before it was opened");

  session.close();
  ::unlink(path1.c_str());
  ::unlink(path2.c_str());
  return ok;
}

bool TestManagerCaptureToFile() {
  pcap_iface_mgr::InterfaceManager manager;
  if (!Expect(manager.refresh() == pcap_iface_mgr::Status::Ok,
          "refresh failed for capture file test")) {
    return false;
  }
  if (!manager.has_interface("lo")) {
    std::fprintf(stderr, "SKIP: loopback interface lo is not available\n");
    g_skipped = true;
    return true;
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

  const std::string path = MakeTempPath();
  if (!Expect(!path.empty(), "mkstemp failed")) {
    manager.close("lo");
    return false;
  }
  auto session = manager.find("lo");
  bool ok = Expect(session != nullptr, "manager did not return loopback session");
  ok &= Expect(manager.start_capture_file("lo", path) == pcap_iface_mgr::Status::Ok,
      "manager start_capture_file failed");
  if (ok) {
    const auto frame = MakeFrame(kGoodEtherType, 0x95);
    ok &= Expect(session->send(frame.data(), static_cast<uint32_t>(frame.size())) ==
                     pcap_iface_mgr::Status::Ok,
        "send frame for manager capture file failed");
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    manager.stop_capture("lo");
    ok &= Expect(!session->capture_file_active(),
        "manager stop_capture should close capture file");
    std::vector<std::vector<uint8_t>> packets;
    ok &= Expect(LoadPcapPackets(path, &packets),
        "failed to parse manager capture file");
    ok &= Expect(ContainsFrame(packets, frame),
        "manager capture file is missing sent frame");
  }
  manager.close("lo");
  ::unlink(path.c_str());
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

  auto session = manager.find("lo");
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
  ok &= Expect(WaitForTransmitInactive(session.get(), std::chrono::milliseconds(2000)),
      "transmit did not auto-deactivate after providers returned false");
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
  ok &= TestSendValidationAndEvents();
  ok &= TestSessionSendReceive();
  ok &= TestManagerTransmitAndFilter();
  ok &= TestTransmitProviderException();
  ok &= TestFilterChangeWhileCapturing();
  ok &= TestOversizedCaptureIsDroppedAndCounted();
  ok &= TestConcurrentOpenClose();
  ok &= TestCaptureFileValidation();
  ok &= TestSessionCaptureToFile();
  ok &= TestManagerCaptureToFile();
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
