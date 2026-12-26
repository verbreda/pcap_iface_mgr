// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#pragma once

#include "types.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <sys/time.h>

#include <pcap/pcap.h>

namespace pcap_iface_mgr {

// Writes captured frames to a classic libpcap (.pcap) file with microsecond
// timestamps. Use directly from a capture callback, or let an InterfaceSession
// manage a writer via start_capture_file().
//
// All methods are thread-safe; the writer is neither copyable nor movable.
// Writes are buffered by libpcap: call flush() or close() to check for and
// report file I/O errors.
class PcapWriter {
 public:
  PcapWriter();
  PcapWriter(const std::string& path,
      int linktype = DLT_EN10MB,
      uint32_t snaplen = static_cast<uint32_t>(kMaxCaptureBytes));
  ~PcapWriter();

  PcapWriter(const PcapWriter&) = delete;
  PcapWriter& operator=(const PcapWriter&) = delete;

  // Opens (or creates) `path`, writing the pcap global header immediately.
  // Fails if the writer is already open or the path cannot be opened.
  Status open(const std::string& path,
      int linktype = DLT_EN10MB,
      uint32_t snaplen = static_cast<uint32_t>(kMaxCaptureBytes));

  // Appends one packet record. caplen and orig_len are both set to length.
  Status write(const CapturedPacket& packet);
  Status write(const uint8_t* data, uint32_t length, const struct timeval& timestamp);

  // Flushes buffered records and reports any I/O error.
  Status flush();

  // Flushes and closes the file. Safe to call repeatedly.
  Status close();

  bool is_open() const;
  // Path of the currently open file, or of the last opened file after close().
  std::string path() const;
  std::string last_error() const;

 private:
  Status close_locked();

  mutable std::mutex mutex_;
  pcap_t* dead_ = nullptr;
  pcap_dumper_t* dumper_ = nullptr;
  std::string path_;
  std::string last_error_;
};

} // namespace pcap_iface_mgr
