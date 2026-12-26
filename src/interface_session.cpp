// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "interface_session.hpp"
#include "pcap_writer.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <linux/ethtool.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/ether.h>
#include <net/if_arp.h>
#include <pcap.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <stdexcept>

namespace pcap_iface_mgr {
namespace {

void set_ifreq_name(struct ifreq& ifr, const std::string& name) {
  std::memset(&ifr, 0, sizeof(ifr));
  const size_t n = std::min(name.size(), sizeof(ifr.ifr_name) - 1);
  std::memcpy(ifr.ifr_name, name.data(), n);
  ifr.ifr_name[n] = '\0';
}

std::string pcap_error_detail(pcap_t* pcap) {
  const char* err = pcap_geterr(pcap);
  return (err != nullptr && err[0] != '\0') ? std::string(err) : std::string();
}

std::string pcap_status_message(int rc, pcap_t* pcap) {
  std::string msg = pcap_statustostr(rc);
  const std::string detail = pcap_error_detail(pcap);
  if (!detail.empty() && detail.find(msg) == std::string::npos) {
    msg += " (" + detail + ")";
  }
  return msg;
}

// Configures a freshly created pcap handle and reports the first setter error.
bool configure_capture(pcap_t* pcap, const std::string& name,
                       bool promisc, std::string* error) {
  int rc = pcap_set_snaplen(pcap, static_cast<int>(kMaxCaptureBytes));
  if (rc != 0) {
    *error = "pcap_set_snaplen failed for " + name + ": " + pcap_status_message(rc, pcap);
    return false;
  }
  rc = pcap_set_promisc(pcap, promisc ? 1 : 0);
  if (rc != 0) {
    *error = "pcap_set_promisc failed for " + name + ": " + pcap_status_message(rc, pcap);
    return false;
  }
  rc = pcap_set_immediate_mode(pcap, 1);
  if (rc != 0) {
    *error = "pcap_set_immediate_mode failed for " + name + ": " + pcap_status_message(rc, pcap);
    return false;
  }
  return true;
}

std::string activate_warning_message(int rc, pcap_t* pcap, const std::string& name) {
  return "pcap_activate warning on " + name + ": " + pcap_status_message(rc, pcap);
}

} // namespace

bool MacAddress::is_zero() const {
  for (uint8_t b : bytes) {
    if (b != 0) return false;
  }
  return true;
}

std::string MacAddress::to_string() const {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
      bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
  return std::string(buf);
}

bool Ipv4Address::is_zero() const {
  for (uint8_t b : bytes) {
    if (b != 0) return false;
  }
  return true;
}

std::string Ipv4Address::to_string() const {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
      static_cast<unsigned>(bytes[0]), static_cast<unsigned>(bytes[1]),
      static_cast<unsigned>(bytes[2]), static_cast<unsigned>(bytes[3]));
  return std::string(buf);
}

InterfaceSession::InterfaceSession(std::string name, MacAddress mac, Ipv4Address ipv4)
    : name_(std::move(name)), mac_(mac), ipv4_(ipv4) {}

InterfaceSession::~InterfaceSession() {
  (void)close();
}

void InterfaceSession::update_addresses(MacAddress mac, Ipv4Address ipv4) {
  std::lock_guard<std::mutex> lock(state_mutex_);
  mac_ = mac;
  ipv4_ = ipv4;
}

std::string InterfaceSession::last_error() const {
  std::lock_guard<std::mutex> lock(error_mutex_);
  return last_error_;
}

void InterfaceSession::set_event_callback(EventCallback callback) {
  std::lock_guard<std::mutex> lock(event_mutex_);
  event_callback_ = std::move(callback);
}

void InterfaceSession::emit_event(EventKind kind, const std::string& message, uint64_t value) {
  EventCallback callback;
  {
    std::lock_guard<std::mutex> lock(event_mutex_);
    callback = event_callback_;
  }
  if (!callback) return;
  Event event;
  event.kind = kind;
  event.interface = name_;
  event.message = message;
  event.value = value;
  try {
    callback(event);
  } catch (...) {
    // Never let user callback exceptions break capture/transmit threads.
  }
}

MacAddress InterfaceSession::mac() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return mac_;
}

Ipv4Address InterfaceSession::ipv4() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return ipv4_;
}

void InterfaceSession::set_error(const std::string& message) {
  std::lock_guard<std::mutex> lock(error_mutex_);
  last_error_ = message;
}

bool InterfaceSession::is_open() const {
  std::lock_guard<std::mutex> lock(pcap_mutex_);
  return pcap_ != nullptr;
}

Status InterfaceSession::open() {
  std::lock_guard<std::mutex> lifecycle(state_mutex_);
  std::lock_guard<std::mutex> lock(pcap_mutex_);

  if (pcap_ != nullptr) {
    set_error("interface already open: " + name_);
    return Status::Error;
  }

  pcap_errbuf_[0] = '\0';
  pcap_net_ = 0;
  pcap_mask_ = PCAP_NETMASK_UNKNOWN;
  if (pcap_lookupnet(name_.c_str(), &pcap_net_, &pcap_mask_, pcap_errbuf_) == -1) {
    // Not fatal: some interfaces have no IPv4 netmask.
    pcap_net_ = 0;
    pcap_mask_ = PCAP_NETMASK_UNKNOWN;
  }

  pcap_t* pcap = nullptr;
  std::string first_error;
  std::vector<std::string> warnings;

  // Babyshark-compatible capture setup with checked setters. Positive
  // pcap_activate() results are libpcap warnings, not failures.
  auto try_open = [&](bool promisc, pcap_t** out_pcap,
                      std::string* open_error) -> bool {
    pcap_errbuf_[0] = '\0';
    pcap_t* handle = pcap_create(name_.c_str(), pcap_errbuf_);
    if (handle == nullptr) {
      *open_error = std::string("pcap_create failed for ") + name_ + ": " + pcap_errbuf_;
      return false;
    }
    std::string config_error;
    if (!configure_capture(handle, name_, promisc, &config_error)) {
      *open_error = config_error;
      pcap_close(handle);
      return false;
    }
    const int activate_rc = pcap_activate(handle);
    if (activate_rc < 0) {
      *open_error = std::string("pcap_activate failed for ") + name_ + ": " +
          pcap_status_message(activate_rc, handle);
      pcap_close(handle);
      return false;
    }
    if (activate_rc > 0) {
      warnings.push_back(activate_warning_message(activate_rc, handle, name_));
    }
    *out_pcap = handle;
    return true;
  };

  if (!try_open(true, &pcap, &first_error)) {
    // Some devices (notably loopback or restricted interfaces) reject
    // promiscuous mode. Retry once without promiscuous mode.
    warnings.clear();
    std::string retry_error;
    if (!try_open(false, &pcap, &retry_error)) {
      set_error(retry_error +
          (first_error.empty() ? "" : (" (promiscuous retry after: " + first_error + ")")));
      return Status::Error;
    }
    warnings.push_back("promiscuous mode request failed on " + name_ +
        "; opened without promiscuous mode");
  }

  pcap_ = pcap;
  for (const std::string& warning : warnings) {
    emit_event(EventKind::CaptureWarning, warning);
  }

  // Install pre-configured filter, if any.
  if (!filter_expression_.empty()) {
    struct bpf_program program {};
    if (pcap_compile(pcap_, &program, filter_expression_.c_str(), 1, pcap_net_) != 0) {
      set_error(std::string("pcap_compile failed for filter on ") + name_ + ": " + pcap_geterr(pcap_));
      pcap_close(pcap_);
      pcap_ = nullptr;
      return Status::Error;
    }
    if (pcap_setfilter(pcap_, &program) != 0) {
      set_error(std::string("pcap_setfilter failed on ") + name_ + ": " + pcap_geterr(pcap_));
      pcap_freecode(&program);
      pcap_close(pcap_);
      pcap_ = nullptr;
      return Status::Error;
    }
    pcap_freecode(&program);
  }

  if (pcap_setnonblock(pcap_, 1, pcap_errbuf_) == -1) {
    set_error(std::string("pcap_setnonblock failed on ") + name_ + ": " + pcap_errbuf_);
    pcap_close(pcap_);
    pcap_ = nullptr;
    return Status::Error;
  }

  disable_rx_offloads();
  { std::lock_guard<std::mutex> lock(error_mutex_); last_error_.clear(); }
  return Status::Ok;
}

Status InterfaceSession::close() {
  std::lock_guard<std::mutex> lifecycle(state_mutex_);
  stop_capture_locked();
  stop_transmit_locked();
  std::lock_guard<std::mutex> lock(pcap_mutex_);
  if (pcap_ != nullptr) {
    pcap_close(pcap_);
    pcap_ = nullptr;
  }
  restore_rx_offloads();
  return Status::Ok;
}

void InterfaceSession::mark_interface_removed(const std::string& reason) {
  std::lock_guard<std::mutex> lifecycle(state_mutex_);
  stop_capture_locked();
  stop_transmit_locked();
  {
    std::lock_guard<std::mutex> lock(pcap_mutex_);
    if (pcap_ != nullptr) {
      pcap_close(pcap_);
      pcap_ = nullptr;
    }
  }
  restore_rx_offloads();
  const std::string msg = "interface removed: " + name_ + (reason.empty() ? "" : (" (" + reason + ")"));
  set_error(msg);
  emit_event(EventKind::CaptureError, msg);
}

Status InterfaceSession::set_filter(const std::string& filter_expression) {
  // Compile against a dead Ethernet handle so filter can be validated even
  // before open. The live handle is also updated when open.
  pcap_t* dead = pcap_open_dead(DLT_EN10MB, static_cast<int>(kMaxCaptureBytes));
  if (dead == nullptr) {
    set_error("pcap_open_dead failed while validating filter");
    return Status::Error;
  }

  struct bpf_program program {};
  if (pcap_compile(dead, &program, filter_expression.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
    set_error(std::string("invalid filter '") + filter_expression + "': " + pcap_geterr(dead));
    pcap_close(dead);
    return Status::Error;
  }
  pcap_close(dead);

  std::lock_guard<std::mutex> lock(pcap_mutex_);
  if (pcap_ != nullptr) {
    if (pcap_setfilter(pcap_, &program) != 0) {
      set_error(std::string("failed to install filter on ") + name_ + ": " + pcap_geterr(pcap_));
      pcap_freecode(&program);
      return Status::Error;
    }
  }
  pcap_freecode(&program);
  filter_expression_ = filter_expression;
  { std::lock_guard<std::mutex> lock(error_mutex_); last_error_.clear(); }
  return Status::Ok;
}

uint32_t InterfaceSession::recv_one(uint8_t* buffer, struct timeval* ts) {
  struct pcap_pkthdr* header = nullptr;
  const u_char* data = nullptr;

  std::lock_guard<std::mutex> lock(pcap_mutex_);
  if (pcap_ == nullptr) {
    return 0;
  }

  const int rc = pcap_next_ex(pcap_, &header, &data);
  if (rc != 1 || header == nullptr || data == nullptr) {
    if (rc == -1) {
      stats_.AddRxError();
      const std::string msg = std::string("pcap_next_ex error on ") + name_ + ": " + pcap_geterr(pcap_);
      set_error(msg);
      emit_event(EventKind::CaptureError, msg);
    }
    return 0;
  }

  // Discard and count any packet larger than the supported envelope size.
  // With snaplen=kMaxCaptureBytes, caplen should not exceed this, but enforce
  // the policy explicitly.
  if (header->caplen > kMaxCaptureBytes || header->len > kMaxCaptureBytes) {
    stats_.AddOversizePacket();
    emit_event(EventKind::OversizeCapture,
        "dropped oversized captured packet (caplen=" +
            std::to_string(header->caplen) + ", len=" +
            std::to_string(header->len) + ")",
        static_cast<uint32_t>(header->caplen));
    return 0;
  }

  if (header->caplen == 0) {
    return 0;
  }

  std::memcpy(buffer, data, header->caplen);
  *ts = header->ts;
  return static_cast<uint32_t>(header->caplen);
}

void InterfaceSession::capture_thread_main() {
  uint8_t buffer[kMaxCaptureBytes];
  while (capture_active_.load()) {
    struct timeval ts {};
    const uint32_t len = recv_one(buffer, &ts);
    if (len > 0) {
      stats_.AddRxPacket(len);
      std::shared_ptr<PcapWriter> writer;
      {
        std::lock_guard<std::mutex> lock(capture_file_mutex_);
        writer = capture_file_;
      }
      if (writer) {
        const CapturedPacket file_packet{buffer, len, ts};
        if (writer->write(file_packet) != Status::Ok) {
          bool still_active = false;
          {
            std::lock_guard<std::mutex> lock(capture_file_mutex_);
            still_active = (capture_file_ == writer);
          }
          if (still_active) {
            const std::string msg = "capture file write failed on " + name_ +
                " (" + writer->path() + "): " + writer->last_error();
            set_error(msg);
            emit_event(EventKind::CaptureError, msg);
          }
        }
      }
      if (capture_callback_) {
        CapturedPacket packet;
        packet.data = buffer;
        packet.length = len;
        packet.timestamp = ts;
        try {
          capture_callback_(*this, packet, capture_user_);
        } catch (...) {
          // Never let callback exceptions kill the capture thread.
        }
      }
    } else {
      // If the interface/pcap handle is gone or capture was stopped, exit.
      {
        std::lock_guard<std::mutex> lock(pcap_mutex_);
        if (pcap_ == nullptr) {
          break;
        }
      }
      // On persistent read errors, recv_one() records/emits; avoid a hot loop.
      int fd = -1;
      {
        std::lock_guard<std::mutex> lock(pcap_mutex_);
        if (pcap_ != nullptr) {
          fd = pcap_get_selectable_fd(pcap_);
        }
      }
      if (fd >= 0) {
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        (void)poll(&pfd, 1, 50);
      } else {
        ::usleep(50000);
      }
    }
  }
  capture_active_.store(false);
}

Status InterfaceSession::start_capture(CaptureCallback callback, void* user) {
  if (!callback) {
    set_error("capture callback is required");
    return Status::Error;
  }

  std::lock_guard<std::mutex> lifecycle(state_mutex_);
  if (capture_active_.load()) {
    return Status::Ok;
  }
  {
    std::lock_guard<std::mutex> pcap_lock(pcap_mutex_);
    if (pcap_ == nullptr) {
      set_error("interface must be open before capture: " + name_);
      return Status::Error;
    }
  }

  return start_capture_locked(std::move(callback), user);
}

Status InterfaceSession::start_capture_locked(CaptureCallback callback, void* user) {
  if (capture_thread_.joinable()) {
    capture_thread_.join();
  }

  capture_callback_ = std::move(callback);
  capture_user_ = user;
  capture_active_.store(true);
  try {
    capture_thread_ = std::thread(&InterfaceSession::capture_thread_main, this);
  } catch (...) {
    capture_active_.store(false);
    capture_callback_ = nullptr;
    capture_user_ = nullptr;
    set_error("failed to start capture thread for " + name_);
    return Status::Error;
  }
  return Status::Ok;
}

Status InterfaceSession::start_capture_file(const std::string& path) {
  if (path.empty()) {
    set_error("capture file path is required");
    return Status::Error;
  }

  std::lock_guard<std::mutex> lifecycle(state_mutex_);
  int linktype = DLT_EN10MB;
  int snaplen = static_cast<int>(kMaxCaptureBytes);
  {
    std::lock_guard<std::mutex> lock(pcap_mutex_);
    if (pcap_ == nullptr) {
      set_error("interface must be open before capture file: " + name_);
      return Status::Error;
    }
    linktype = pcap_datalink(pcap_);
    if (linktype < 0) {
      linktype = DLT_EN10MB;
    }
    snaplen = pcap_snapshot(pcap_);
    if (snaplen <= 0) {
      snaplen = static_cast<int>(kMaxCaptureBytes);
    }
  }

  auto writer = std::make_shared<PcapWriter>();
  if (writer->open(path, linktype, static_cast<uint32_t>(snaplen)) != Status::Ok) {
    const std::string msg = "failed to open capture file '" + path + "' on " +
        name_ + ": " + writer->last_error();
    set_error(msg);
    emit_event(EventKind::CaptureError, msg);
    return Status::Error;
  }

  // Holding capture_file_mutex_ while starting the capture thread prevents the
  // first captured packet from being processed before the writer is installed.
  std::shared_ptr<PcapWriter> previous;
  {
    std::lock_guard<std::mutex> lock(capture_file_mutex_);
    if (!capture_active_.load()) {
      if (start_capture_locked(nullptr, nullptr) != Status::Ok) {
        return Status::Error;
      }
    }
    previous = std::move(capture_file_);
    capture_file_ = std::move(writer);
  }

  if (previous) {
    const Status status = previous->close();
    if (status != Status::Ok) {
      const std::string msg = "failed to close previous capture file '" +
          previous->path() + "' on " + name_ + ": " + previous->last_error();
      set_error(msg);
      emit_event(EventKind::CaptureError, msg);
      return Status::Error;
    }
  }

  { std::lock_guard<std::mutex> lock(error_mutex_); last_error_.clear(); }
  return Status::Ok;
}

Status InterfaceSession::stop_capture_file() {
  std::shared_ptr<PcapWriter> writer;
  {
    std::lock_guard<std::mutex> lock(capture_file_mutex_);
    writer = std::move(capture_file_);
  }
  if (!writer) {
    return Status::Ok;
  }

  const Status status = writer->close();
  if (status != Status::Ok) {
    const std::string msg = "failed to close capture file '" + writer->path() +
        "' on " + name_ + ": " + writer->last_error();
    set_error(msg);
    emit_event(EventKind::CaptureError, msg);
    return Status::Error;
  }
  return Status::Ok;
}

bool InterfaceSession::capture_file_active() const {
  std::lock_guard<std::mutex> lock(capture_file_mutex_);
  return capture_file_ != nullptr && capture_file_->is_open();
}

std::string InterfaceSession::capture_file_path() const {
  std::lock_guard<std::mutex> lock(capture_file_mutex_);
  return capture_file_ ? capture_file_->path() : std::string();
}

void InterfaceSession::stop_capture() {
  std::lock_guard<std::mutex> lifecycle(state_mutex_);
  stop_capture_locked();
}

void InterfaceSession::stop_capture_locked() {
  capture_active_.store(false);
  if (capture_thread_.joinable()) {
    capture_thread_.join();
  }
  capture_callback_ = nullptr;
  capture_user_ = nullptr;
  (void)stop_capture_file();
}

void InterfaceSession::transmit_thread_main() {
  active_transmit_workers_.fetch_add(1);
  while (transmit_active_.load()) {
    TransmitFrame frame;
    bool has_frame = false;
    try {
      has_frame = transmit_provider_ && transmit_provider_(*this, frame, transmit_user_);
    } catch (...) {
      stats_.AddTxError();
      const std::string msg = "transmit provider threw an exception on " + name_;
      set_error(msg);
      emit_event(EventKind::InjectionFailure, msg);
      break;
    }

    if (!has_frame) {
      break;
    }

    bool injected = false;
    if (!frame.bytes.empty()) {
      injected = (send(frame.bytes.data(), static_cast<uint32_t>(frame.bytes.size())) == Status::Ok);
      if (transmit_result_callback_) {
        try {
          transmit_result_callback_(*this,
              frame.bytes.data(),
              static_cast<uint32_t>(frame.bytes.size()),
              injected,
              transmit_user_);
        } catch (...) {
          // Ignore callback exceptions to keep worker alive.
        }
      }
      if (!injected) {
        // Avoid hot-looping on a persistent send failure.
        if (frame.period_us == 0) {
          ::usleep(1000);
        }
      }
    }

    if (frame.period_us > 0) {
      ::usleep(frame.period_us);
    }
  }

  const uint32_t remaining = active_transmit_workers_.fetch_sub(1) - 1;
  if (remaining == 0) {
    // Last worker out: mark transmit inactive. Do not join threads here.
    transmit_active_.store(false);
  }
}

Status InterfaceSession::start_transmit(uint32_t thread_count,
    TransmitProvider provider,
    void* user,
    TransmitResultCallback result_callback) {
  if (!provider) {
    set_error("transmit provider is required");
    return Status::Error;
  }
  if (thread_count == 0) {
    set_error("transmit thread_count must be >= 1");
    return Status::Error;
  }

  std::lock_guard<std::mutex> lifecycle(state_mutex_);
  if (transmit_active_.load()) {
    set_error("transmit already active on " + name_);
    return Status::Error;
  }
  {
    std::lock_guard<std::mutex> pcap_lock(pcap_mutex_);
    if (pcap_ == nullptr) {
      set_error("interface must be open before transmit: " + name_);
      return Status::Error;
    }
  }

  for (auto& t : transmit_threads_) {
    if (t.joinable()) t.join();
  }
  transmit_threads_.clear();

  transmit_provider_ = std::move(provider);
  transmit_result_callback_ = std::move(result_callback);
  transmit_user_ = user;
  transmit_thread_count_ = thread_count;
  transmit_threads_.resize(thread_count);
  active_transmit_workers_.store(0);
  transmit_active_.store(true);

  for (uint32_t i = 0; i < thread_count; ++i) {
    try {
      transmit_threads_[i] = std::thread(&InterfaceSession::transmit_thread_main, this);
    } catch (...) {
      transmit_active_.store(false);
      for (uint32_t j = 0; j < i; ++j) {
        if (transmit_threads_[j].joinable()) transmit_threads_[j].join();
      }
      transmit_threads_.clear();
      transmit_provider_ = nullptr;
      transmit_result_callback_ = nullptr;
      transmit_user_ = nullptr;
      transmit_thread_count_ = 0;
      set_error("failed to start transmit thread for " + name_);
      return Status::Error;
    }
  }

  { std::lock_guard<std::mutex> lock(error_mutex_); last_error_.clear(); }
  return Status::Ok;
}

void InterfaceSession::stop_transmit() {
  std::lock_guard<std::mutex> lifecycle(state_mutex_);
  stop_transmit_locked();
}

void InterfaceSession::stop_transmit_locked() {
  transmit_active_.store(false);
  for (auto& t : transmit_threads_) {
    if (t.joinable()) t.join();
  }
  transmit_threads_.clear();
  transmit_provider_ = nullptr;
  transmit_result_callback_ = nullptr;
  transmit_user_ = nullptr;
  transmit_thread_count_ = 0;
  active_transmit_workers_.store(0);
}

Status InterfaceSession::send(const uint8_t* data, uint32_t length) {
  if (data == nullptr || length == 0) {
    const std::string msg = "send requires a non-empty frame";
    set_error(msg);
    stats_.AddTxError();
    emit_event(EventKind::InjectionFailure, msg, length);
    return Status::Error;
  }
  if (length > kMaxCaptureBytes) {
    const std::string msg = "send frame exceeds max size (" + std::to_string(length) +
        " > " + std::to_string(kMaxCaptureBytes) + ")";
    set_error(msg);
    stats_.AddTxError();
    emit_event(EventKind::InjectionFailure, msg, length);
    return Status::Error;
  }

  std::lock_guard<std::mutex> lock(pcap_mutex_);
  if (pcap_ == nullptr) {
    const std::string msg = "cannot send on closed interface " + name_;
    set_error(msg);
    stats_.AddTxError();
    emit_event(EventKind::InjectionFailure, msg, length);
    return Status::Error;
  }

  const int rc = pcap_inject(pcap_, data, length);
  if (rc != static_cast<int>(length)) {
    const std::string msg = std::string("pcap_inject failed on ") + name_ + ": " + pcap_geterr(pcap_);
    set_error(msg);
    stats_.AddTxError();
    emit_event(EventKind::InjectionFailure, msg, length);
    return Status::Error;
  }

  stats_.AddTxPacket(length);
  return Status::Ok;
}

void InterfaceSession::disable_rx_offloads() {
  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    return;
  }

  struct ifreq ifr;
  set_ifreq_name(ifr, name_);

  struct ethtool_value eval {};
  eval.cmd = ETHTOOL_GGRO;
  ifr.ifr_data = reinterpret_cast<char*>(&eval);
  if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0 && eval.data != 0) {
    eval.cmd = ETHTOOL_SGRO;
    eval.data = 0;
    ifr.ifr_data = reinterpret_cast<char*>(&eval);
    if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
      gro_disabled_by_us_ = true;
    }
  }

  std::memset(&eval, 0, sizeof(eval));
  eval.cmd = ETHTOOL_GFLAGS;
  ifr.ifr_data = reinterpret_cast<char*>(&eval);
  if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0 && (eval.data & ETH_FLAG_LRO) != 0) {
    eval.cmd = ETHTOOL_SFLAGS;
    eval.data &= ~static_cast<uint32_t>(ETH_FLAG_LRO);
    ifr.ifr_data = reinterpret_cast<char*>(&eval);
    if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
      lro_disabled_by_us_ = true;
    }
  }

  ::close(fd);
}

void InterfaceSession::restore_rx_offloads() {
  if (!gro_disabled_by_us_ && !lro_disabled_by_us_) {
    return;
  }

  const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    return;
  }

  struct ifreq ifr;
  set_ifreq_name(ifr, name_);

  struct ethtool_value eval {};
  if (gro_disabled_by_us_) {
    eval.cmd = ETHTOOL_SGRO;
    eval.data = 1;
    ifr.ifr_data = reinterpret_cast<char*>(&eval);
    if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
      gro_disabled_by_us_ = false;
    }
  }

  if (lro_disabled_by_us_) {
    std::memset(&eval, 0, sizeof(eval));
    eval.cmd = ETHTOOL_GFLAGS;
    ifr.ifr_data = reinterpret_cast<char*>(&eval);
    if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
      eval.cmd = ETHTOOL_SFLAGS;
      eval.data |= static_cast<uint32_t>(ETH_FLAG_LRO);
      ifr.ifr_data = reinterpret_cast<char*>(&eval);
      if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
        lro_disabled_by_us_ = false;
      }
    }
  }

  ::close(fd);
}

} // namespace pcap_iface_mgr
