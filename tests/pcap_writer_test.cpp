// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "pcap_writer.hpp"
#include "types.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

namespace {

constexpr uint32_t kGlobalHeaderSize = 24;
constexpr uint32_t kRecordHeaderSize = 16;
constexpr uint32_t kPcapMagic = 0xa1b2c3d4u;

struct PcapRecord {
  uint32_t ts_sec = 0;
  uint32_t ts_usec = 0;
  uint32_t incl_len = 0;
  uint32_t orig_len = 0;
  std::vector<uint8_t> data;
};

struct PcapFile {
  uint32_t linktype = 0;
  uint32_t snaplen = 0;
  std::vector<PcapRecord> records;
  bool valid = false;
};

uint32_t ReadLe32(const std::vector<uint8_t>& bytes, size_t offset) {
  if (offset + 4 > bytes.size()) return 0;
  return static_cast<uint32_t>(bytes[offset]) |
         (static_cast<uint32_t>(bytes[offset + 1]) << 8) |
         (static_cast<uint32_t>(bytes[offset + 2]) << 16) |
         (static_cast<uint32_t>(bytes[offset + 3]) << 24);
}

bool LoadPcapFile(const std::string& path, PcapFile* out) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
  if (bytes.size() < kGlobalHeaderSize) return false;
  if (ReadLe32(bytes, 0) != kPcapMagic) return false;
  if (bytes[4] != 2 || bytes[5] != 0 || bytes[6] != 4 || bytes[7] != 0) return false;
  out->snaplen = ReadLe32(bytes, 16);
  out->linktype = ReadLe32(bytes, 20);

  size_t offset = kGlobalHeaderSize;
  while (offset < bytes.size()) {
    if (offset + kRecordHeaderSize > bytes.size()) return false;
    PcapRecord record;
    record.ts_sec = ReadLe32(bytes, offset);
    record.ts_usec = ReadLe32(bytes, offset + 4);
    record.incl_len = ReadLe32(bytes, offset + 8);
    record.orig_len = ReadLe32(bytes, offset + 12);
    offset += kRecordHeaderSize;
    if (record.incl_len > bytes.size() - offset) return false;
    record.data.assign(bytes.begin() + offset,
                       bytes.begin() + offset + record.incl_len);
    offset += record.incl_len;
    out->records.push_back(std::move(record));
  }
  out->valid = true;
  return true;
}

std::string MakeTempPath() {
  char tmpl[] = "/tmp/pcap_iface_mgr_writer_XXXXXX";
  const int fd = ::mkstemp(tmpl);
  if (fd < 0) return {};
  ::close(fd);
  return std::string(tmpl);
}

bool Expect(bool condition, const char* message) {
  if (!condition) {
    std::fprintf(stderr, "FAIL: %s\n", message);
    return false;
  }
  return true;
}

std::vector<uint8_t> MakePacket(uint8_t marker, size_t length) {
  std::vector<uint8_t> data(length);
  for (size_t i = 0; i < length; ++i) {
    data[i] = static_cast<uint8_t>(marker + i);
  }
  return data;
}

bool TestWriterRoundTrip() {
  const std::string path = MakeTempPath();
  if (!Expect(!path.empty(), "mkstemp failed")) return false;

  pcap_iface_mgr::PcapWriter writer;
  bool ok = Expect(writer.open(path, DLT_EN10MB, 2000) == pcap_iface_mgr::Status::Ok,
      "writer open failed");
  if (!ok) { ::unlink(path.c_str()); return false; }
  ok &= Expect(writer.is_open(), "writer should be open");
  ok &= Expect(writer.path() == path, "writer path mismatch");

  const std::vector<uint8_t> first = MakePacket(0x10, 46);
  const std::vector<uint8_t> second = MakePacket(0x50, 64);
  struct timeval ts1 {1700000000, 123456};
  struct timeval ts2 {1700000001, 654321};

  const pcap_iface_mgr::CapturedPacket packet1{first.data(),
      static_cast<uint32_t>(first.size()), ts1};
  ok &= Expect(writer.write(packet1) == pcap_iface_mgr::Status::Ok,
      "write(CapturedPacket) failed");
  ok &= Expect(writer.write(second.data(), static_cast<uint32_t>(second.size()), ts2) ==
                   pcap_iface_mgr::Status::Ok,
      "write(data, length, timestamp) failed");
  ok &= Expect(writer.flush() == pcap_iface_mgr::Status::Ok, "writer flush failed");
  ok &= Expect(writer.close() == pcap_iface_mgr::Status::Ok, "writer close failed");
  ok &= Expect(!writer.is_open(), "writer should be closed");
  ok &= Expect(writer.close() == pcap_iface_mgr::Status::Ok, "repeated close should succeed");

  PcapFile file;
  ok &= Expect(LoadPcapFile(path, &file), "failed to parse written pcap file");
  if (file.valid) {
    ok &= Expect(file.linktype == DLT_EN10MB, "pcap linktype mismatch");
    ok &= Expect(file.snaplen == 2000, "pcap snaplen mismatch");
    ok &= Expect(file.records.size() == 2, "pcap record count mismatch");
    if (file.records.size() == 2) {
      const auto& r0 = file.records[0];
      const auto& r1 = file.records[1];
      ok &= Expect(r0.ts_sec == 1700000000 && r0.ts_usec == 123456,
          "first record timestamp mismatch");
      ok &= Expect(r0.incl_len == first.size() && r0.orig_len == first.size() &&
                       r0.data == first,
          "first record bytes/length mismatch");
      ok &= Expect(r1.ts_sec == 1700000001 && r1.ts_usec == 654321,
          "second record timestamp mismatch");
      ok &= Expect(r1.incl_len == second.size() && r1.orig_len == second.size() &&
                       r1.data == second,
          "second record bytes/length mismatch");
    }
  }
  ::unlink(path.c_str());
  return ok;
}

bool TestWriterValidationAndErrors() {
  pcap_iface_mgr::PcapWriter writer;
  bool ok = Expect(!writer.is_open(), "default writer should be closed");
  ok &= Expect(writer.path().empty(), "default writer path should be empty");

  const std::vector<uint8_t> frame = MakePacket(0x01, 60);
  const struct timeval ts {1700000000, 0};
  ok &= Expect(writer.write(frame.data(), static_cast<uint32_t>(frame.size()), ts) ==
                   pcap_iface_mgr::Status::Error,
      "write on closed writer should fail");
  ok &= Expect(!writer.last_error().empty(), "write failure should set last_error");
  ok &= Expect(writer.flush() == pcap_iface_mgr::Status::Error,
      "flush on closed writer should fail");
  ok &= Expect(writer.close() == pcap_iface_mgr::Status::Ok,
      "close on closed writer should succeed");

  ok &= Expect(writer.open("") == pcap_iface_mgr::Status::Error,
      "open with empty path should fail");
  ok &= Expect(writer.open("/nonexistent_pcap_iface_mgr_dir/out.pcap", DLT_EN10MB, 2000) ==
                   pcap_iface_mgr::Status::Error,
      "open in nonexistent directory should fail");
  ok &= Expect(!writer.last_error().empty(), "open failure should set last_error");
  ok &= Expect(!writer.is_open(), "writer should remain closed after failed open");

  const std::string path = MakeTempPath();
  ok &= Expect(!path.empty(), "mkstemp failed");
  ok &= Expect(writer.open(path, DLT_EN10MB, 0) == pcap_iface_mgr::Status::Error,
      "open with zero snaplen should fail");
  ok &= Expect(writer.open(path, DLT_EN10MB, 2000) == pcap_iface_mgr::Status::Ok,
      "writer open failed");
  ok &= Expect(writer.open(path) == pcap_iface_mgr::Status::Error,
      "double open should fail");
  ok &= Expect(writer.is_open() && writer.path() == path,
      "failed double open should keep original file");
  ok &= Expect(writer.write(nullptr, 10, ts) == pcap_iface_mgr::Status::Error,
      "write with null data should fail");
  ok &= Expect(writer.write(frame.data(), 0, ts) == pcap_iface_mgr::Status::Error,
      "write with zero length should fail");
  ok &= Expect(writer.close() == pcap_iface_mgr::Status::Ok, "writer close failed");

  pcap_iface_mgr::PcapWriter bad_ctor("/nonexistent_pcap_iface_mgr_dir/out.pcap");
  ok &= Expect(!bad_ctor.is_open(), "failing constructor should leave writer closed");
  ok &= Expect(!bad_ctor.last_error().empty(), "failing constructor should set last_error");

  ::unlink(path.c_str());
  return ok;
}

bool TestWriterReopen() {
  const std::string first_path = MakeTempPath();
  const std::string second_path = MakeTempPath();
  if (!Expect(!first_path.empty() && !second_path.empty(), "mkstemp failed")) {
    if (!first_path.empty()) ::unlink(first_path.c_str());
    if (!second_path.empty()) ::unlink(second_path.c_str());
    return false;
  }

  const std::vector<uint8_t> a = MakePacket(0x11, 50);
  const std::vector<uint8_t> b = MakePacket(0x22, 70);
  const struct timeval ts {1700000002, 42};

  pcap_iface_mgr::PcapWriter writer;
  bool ok = Expect(writer.open(first_path, DLT_RAW, 1500) == pcap_iface_mgr::Status::Ok,
      "first open failed");
  if (ok) {
    ok &= Expect(writer.write(a.data(), static_cast<uint32_t>(a.size()), ts) ==
                     pcap_iface_mgr::Status::Ok,
        "first write failed");
    ok &= Expect(writer.close() == pcap_iface_mgr::Status::Ok, "first close failed");
    ok &= Expect(writer.open(second_path, DLT_EN10MB, 2000) == pcap_iface_mgr::Status::Ok,
        "second open failed");
    ok &= Expect(writer.write(b.data(), static_cast<uint32_t>(b.size()), ts) ==
                     pcap_iface_mgr::Status::Ok,
        "second write failed");
    ok &= Expect(writer.close() == pcap_iface_mgr::Status::Ok, "second close failed");
  }
  ok &= Expect(writer.path() == second_path, "path after reopen mismatch");

  PcapFile first_file;
  PcapFile second_file;
  ok &= Expect(LoadPcapFile(first_path, &first_file), "failed to parse first pcap file");
  ok &= Expect(LoadPcapFile(second_path, &second_file), "failed to parse second pcap file");
  if (first_file.valid && second_file.valid) {
    // libpcap maps DLT_RAW to LINKTYPE_RAW (101) in the pcap global header.
    ok &= Expect(first_file.linktype == 101 && first_file.snaplen == 1500 &&
                     first_file.records.size() == 1 &&
                     first_file.records[0].data == a,
        "first pcap file content mismatch");
    ok &= Expect(second_file.linktype == DLT_EN10MB && second_file.snaplen == 2000 &&
                     second_file.records.size() == 1 &&
                     second_file.records[0].data == b,
        "second pcap file content mismatch");
  }
  ::unlink(first_path.c_str());
  ::unlink(second_path.c_str());
  return ok;
}

bool TestConcurrentWrites() {
  const std::string path = MakeTempPath();
  if (!Expect(!path.empty(), "mkstemp failed")) return false;

  pcap_iface_mgr::PcapWriter writer;
  if (!Expect(writer.open(path) == pcap_iface_mgr::Status::Ok, "writer open failed")) {
    ::unlink(path.c_str());
    return false;
  }

  constexpr int kThreads = 4;
  constexpr int kPacketsPerThread = 25;
  const struct timeval ts {1700000003, 7};
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < kPacketsPerThread; ++i) {
        const std::vector<uint8_t> frame = MakePacket(
            static_cast<uint8_t>(t * kPacketsPerThread + i), 32);
        if (writer.write(frame.data(), static_cast<uint32_t>(frame.size()), ts) !=
            pcap_iface_mgr::Status::Ok) {
          break;
        }
      }
    });
  }
  for (auto& thread : threads) thread.join();

  bool ok = Expect(writer.close() == pcap_iface_mgr::Status::Ok, "writer close failed");
  PcapFile file;
  ok &= Expect(LoadPcapFile(path, &file), "failed to parse concurrent pcap file");
  if (file.valid) {
    ok &= Expect(file.records.size() == static_cast<size_t>(kThreads * kPacketsPerThread),
        "concurrent write record count mismatch");
    bool all_markers_found = true;
    for (int m = 0; m < kThreads * kPacketsPerThread; ++m) {
      bool found = false;
      for (const auto& record : file.records) {
        if (record.incl_len == 32 && record.data[0] == static_cast<uint8_t>(m)) {
          found = true;
          break;
        }
      }
      if (!found) { all_markers_found = false; break; }
    }
    ok &= Expect(all_markers_found, "concurrent write lost or corrupted packet data");
  }
  ::unlink(path.c_str());
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  ok &= TestWriterRoundTrip();
  ok &= TestWriterValidationAndErrors();
  ok &= TestWriterReopen();
  ok &= TestConcurrentWrites();
  if (!ok) {
    std::fprintf(stderr, "pcap_writer tests FAILED\n");
    return 1;
  }
  std::printf("pcap_writer tests passed\n");
  return 0;
}
