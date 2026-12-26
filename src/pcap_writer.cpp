// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "pcap_writer.hpp"

#include <cerrno>
#include <cstring>
#include <limits>

namespace pcap_iface_mgr {

PcapWriter::PcapWriter() = default;

PcapWriter::PcapWriter(const std::string& path, int linktype, uint32_t snaplen) {
  (void)open(path, linktype, snaplen);
}

PcapWriter::~PcapWriter() {
  (void)close();
}

Status PcapWriter::open(const std::string& path, int linktype, uint32_t snaplen) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (path.empty()) {
    last_error_ = "capture file path is required";
    return Status::Error;
  }
  if (snaplen == 0 || snaplen > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
    last_error_ = "invalid capture file snaplen: " + std::to_string(snaplen);
    return Status::Error;
  }
  if (dumper_ != nullptr) {
    last_error_ = "capture file writer is already open: " + path_;
    return Status::Error;
  }

  pcap_t* dead = pcap_open_dead(linktype, static_cast<int>(snaplen));
  if (dead == nullptr) {
    last_error_ = "pcap_open_dead failed for " + path;
    return Status::Error;
  }

  pcap_dumper_t* dumper = pcap_dump_open(dead, path.c_str());
  if (dumper == nullptr) {
    const char* err = pcap_geterr(dead);
    last_error_ = "pcap_dump_open failed for " + path + ": " +
        ((err != nullptr && err[0] != '\0') ? err : "unknown error");
    pcap_close(dead);
    return Status::Error;
  }

  dead_ = dead;
  dumper_ = dumper;
  path_ = path;
  last_error_.clear();
  return Status::Ok;
}

Status PcapWriter::write(const CapturedPacket& packet) {
  return write(packet.data, packet.length, packet.timestamp);
}

Status PcapWriter::write(const uint8_t* data, uint32_t length,
                         const struct timeval& timestamp) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (data == nullptr || length == 0) {
    last_error_ = "capture file write requires non-empty packet data";
    return Status::Error;
  }
  if (dumper_ == nullptr) {
    last_error_ = "capture file writer is not open";
    return Status::Error;
  }

  struct pcap_pkthdr header {};
  header.ts = timestamp;
  header.caplen = length;
  header.len = length;
  pcap_dump(reinterpret_cast<u_char*>(dumper_), &header, data);
  return Status::Ok;
}

Status PcapWriter::flush() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (dumper_ == nullptr) {
    last_error_ = "capture file writer is not open";
    return Status::Error;
  }
  if (pcap_dump_flush(dumper_) == -1) {
    last_error_ = "pcap_dump_flush failed for " + path_ + ": " + std::strerror(errno);
    return Status::Error;
  }
  last_error_.clear();
  return Status::Ok;
}

Status PcapWriter::close() {
  std::lock_guard<std::mutex> lock(mutex_);
  return close_locked();
}

Status PcapWriter::close_locked() {
  if (dumper_ == nullptr && dead_ == nullptr) {
    last_error_.clear();
    return Status::Ok;
  }

  Status status = Status::Ok;
  if (dumper_ != nullptr) {
    if (pcap_dump_flush(dumper_) == -1) {
      last_error_ = "pcap_dump_flush failed for " + path_ + ": " + std::strerror(errno);
      status = Status::Error;
    }
    pcap_dump_close(dumper_);
    dumper_ = nullptr;
  }
  if (dead_ != nullptr) {
    pcap_close(dead_);
    dead_ = nullptr;
  }
  if (status == Status::Ok) {
    last_error_.clear();
  }
  return status;
}

bool PcapWriter::is_open() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return dumper_ != nullptr;
}

std::string PcapWriter::path() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return path_;
}

std::string PcapWriter::last_error() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return last_error_;
}

} // namespace pcap_iface_mgr
