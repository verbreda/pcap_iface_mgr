// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "interface_manager.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <pcap.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <thread>

namespace pcap_iface_mgr {
namespace {

Status query_mac_address(const std::string& name, MacAddress& out) {
  struct ifreq ifr {};
  if (name.size() >= sizeof(ifr.ifr_name)) {
    return Status::Error;
  }
  std::strncpy(ifr.ifr_name, name.c_str(), sizeof(ifr.ifr_name) - 1);

  const int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
  if (fd == -1) {
    return Status::Error;
  }
  if (::ioctl(fd, SIOCGIFHWADDR, &ifr) == -1) {
    ::close(fd);
    return Status::Error;
  }
  ::close(fd);

  if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER &&
      ifr.ifr_hwaddr.sa_family != ARPHRD_LOOPBACK) {
    return Status::Error;
  }

  const auto* mac = reinterpret_cast<const uint8_t*>(ifr.ifr_hwaddr.sa_data);
  std::memcpy(out.bytes, mac, sizeof(out.bytes));
  return Status::Ok;
}

} // namespace

InterfaceManager::InterfaceManager() {
  start_stats_updates();
}

InterfaceManager::~InterfaceManager() {
  stop_stats_updates();
  close_all();
}

std::vector<InterfaceInfo> discover_interfaces(std::string* error) {
  char errbuf[PCAP_ERRBUF_SIZE] = {};
  pcap_if_t* all_devs = nullptr;
  if (pcap_findalldevs(&all_devs, errbuf) < 0) {
    if (error != nullptr) {
      *error = errbuf[0] != '\0' ? errbuf : "pcap_findalldevs failed";
    }
    return {};
  }

  std::vector<InterfaceInfo> result;
  for (pcap_if_t* dev = all_devs; dev != nullptr; dev = dev->next) {
    if (dev->name == nullptr) continue;
    InterfaceInfo info;
    info.name = dev->name;
    (void)query_mac_address(info.name, info.mac);

    for (pcap_addr_t* addr = dev->addresses; addr != nullptr; addr = addr->next) {
      if (addr->addr == nullptr) continue;
      if (addr->addr->sa_family == AF_INET) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(addr->addr);
        const uint32_t host = ntohl(in->sin_addr.s_addr);
        info.ipv4.bytes[0] = static_cast<uint8_t>((host >> 24) & 0xFF);
        info.ipv4.bytes[1] = static_cast<uint8_t>((host >> 16) & 0xFF);
        info.ipv4.bytes[2] = static_cast<uint8_t>((host >> 8) & 0xFF);
        info.ipv4.bytes[3] = static_cast<uint8_t>(host & 0xFF);
        break;
      }
    }
    result.push_back(std::move(info));
  }
  pcap_freealldevs(all_devs);

  if (error != nullptr) error->clear();
  return result;
}

Status InterfaceManager::refresh() {
  std::string discovery_error;
  const std::vector<InterfaceInfo> found = discover_interfaces(&discovery_error);
  if (!discovery_error.empty()) {
    std::lock_guard<std::mutex> lock(mutex_);
    last_error_ = discovery_error;
    return Status::Error;
  }
  return refresh(found);
}

Status InterfaceManager::refresh(const std::vector<InterfaceInfo>& found) {
  std::map<std::string, InterfaceInfo> discovered;
  for (const InterfaceInfo& info : found) {
    discovered.emplace(info.name, info);
  }

  std::vector<std::shared_ptr<InterfaceSession>> removed;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    // Remove sessions no longer present. Shared ownership keeps removed
    // sessions alive until mark_interface_removed() has joined their workers.
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      if (discovered.find(it->first) == discovered.end()) {
        removed.push_back(std::move(it->second));
        it = sessions_.erase(it);
      } else {
        ++it;
      }
    }

    // Add/update sessions.
    for (const auto& [name, info] : discovered) {
      auto it = sessions_.find(name);
      if (it == sessions_.end()) {
        auto session = std::make_shared<InterfaceSession>(name, info.mac, info.ipv4);
        {
          std::lock_guard<std::mutex> event_lock(event_mutex_);
          if (event_callback_) session->set_event_callback(event_callback_);
        }
        sessions_.emplace(name, std::move(session));
      } else {
        it->second->update_addresses(info.mac, info.ipv4);
      }
    }

    last_error_.clear();
  }

  // Close/mark removed sessions outside manager lock (joins threads).
  for (const auto& session : removed) {
    session->mark_interface_removed("no longer present during refresh");
  }

  return Status::Ok;
}

std::vector<std::shared_ptr<InterfaceSession>>
InterfaceManager::snapshot_sessions_locked() const {
  std::vector<std::shared_ptr<InterfaceSession>> sessions;
  sessions.reserve(sessions_.size());
  for (const auto& [_, session] : sessions_) {
    sessions.push_back(session);
  }
  return sessions;
}

void InterfaceManager::set_event_callback(EventCallback callback) {
  {
    std::lock_guard<std::mutex> lock(event_mutex_);
    event_callback_ = callback;
  }
  std::vector<std::shared_ptr<InterfaceSession>> sessions;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    sessions = snapshot_sessions_locked();
  }
  for (const auto& session : sessions) {
    session->set_event_callback(callback);
  }
}

std::vector<InterfaceInfo> InterfaceManager::interfaces() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<InterfaceInfo> result;
  result.reserve(sessions_.size());
  for (const auto& [name, session] : sessions_) {
    InterfaceInfo info;
    info.name = name;
    info.mac = session->mac();
    info.ipv4 = session->ipv4();
    result.push_back(info);
  }
  return result;
}

bool InterfaceManager::has_interface(const std::string& name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return sessions_.find(name) != sessions_.end();
}

std::shared_ptr<InterfaceSession> InterfaceManager::find(const std::string& name) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = sessions_.find(name);
  return it == sessions_.end() ? nullptr : it->second;
}

std::shared_ptr<const InterfaceSession> InterfaceManager::find(const std::string& name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = sessions_.find(name);
  return it == sessions_.end() ? nullptr : it->second;
}

Status InterfaceManager::open(const std::string& name) {
  auto session = find(name);
  if (session == nullptr) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = "unknown interface: " + name; return Status::Error; }
  const Status status = session->open();
  if (status != Status::Ok) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = session->last_error(); }
  return status;
}

Status InterfaceManager::close(const std::string& name) {
  auto session = find(name);
  if (session == nullptr) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = "unknown interface: " + name; return Status::Error; }
  return session->close();
}

void InterfaceManager::close_all() {
  std::vector<std::shared_ptr<InterfaceSession>> sessions;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    sessions = snapshot_sessions_locked();
  }
  for (const auto& session : sessions) {
    session->close();
  }
}

Status InterfaceManager::start_capture(const std::string& name, CaptureCallback callback, void* user) {
  auto session = find(name);
  if (session == nullptr) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = "unknown interface: " + name; return Status::Error; }
  const Status status = session->start_capture(std::move(callback), user);
  if (status != Status::Ok) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = session->last_error(); }
  return status;
}

void InterfaceManager::stop_capture(const std::string& name) {
  if (auto session = find(name)) session->stop_capture();
}

Status InterfaceManager::start_capture_file(const std::string& name,
                                            const std::string& path) {
  auto session = find(name);
  if (session == nullptr) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = "unknown interface: " + name; return Status::Error; }
  const Status status = session->start_capture_file(path);
  if (status != Status::Ok) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = session->last_error(); }
  return status;
}

Status InterfaceManager::stop_capture_file(const std::string& name) {
  auto session = find(name);
  if (session == nullptr) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = "unknown interface: " + name; return Status::Error; }
  const Status status = session->stop_capture_file();
  if (status != Status::Ok) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = session->last_error(); }
  return status;
}

Status InterfaceManager::start_transmit(const std::string& name,
    uint32_t thread_count,
    TransmitProvider provider,
    void* user,
    TransmitResultCallback result_callback) {
  auto session = find(name);
  if (session == nullptr) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = "unknown interface: " + name; return Status::Error; }
  const Status status = session->start_transmit(thread_count, std::move(provider), user, std::move(result_callback));
  if (status != Status::Ok) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = session->last_error(); }
  return status;
}

void InterfaceManager::stop_transmit(const std::string& name) {
  if (auto session = find(name)) session->stop_transmit();
}

Status InterfaceManager::set_filter(const std::string& name, const std::string& filter_expression) {
  auto session = find(name);
  if (session == nullptr) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = "unknown interface: " + name; return Status::Error; }
  const Status status = session->set_filter(filter_expression);
  if (status != Status::Ok) { std::lock_guard<std::mutex> lock(mutex_); last_error_ = session->last_error(); }
  return status;
}

void InterfaceManager::update_stats(uint32_t window_ms) {
  std::vector<std::shared_ptr<InterfaceSession>> sessions;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    sessions = snapshot_sessions_locked();
  }
  for (const auto& session : sessions) {
    session->stats().UpdateBandwidth(window_ms);
  }
}

void InterfaceManager::start_stats_updates(uint32_t period_ms, uint32_t window_ms) {
  if (period_ms == 0) period_ms = 1000;
  if (window_ms == 0) window_ms = 1000;
  stats_update_period_ms_.store(period_ms);
  stats_update_window_ms_.store(window_ms);

  if (stats_updates_active_.exchange(true)) {
    return; // already running; period/window updated atomically
  }

  try {
    stats_thread_ = std::thread(&InterfaceManager::stats_thread_main, this);
  } catch (...) {
    stats_updates_active_.store(false);
    std::lock_guard<std::mutex> lock(mutex_);
    last_error_ = "failed to start stats update thread";
  }
}

void InterfaceManager::stop_stats_updates() {
  stats_updates_active_.store(false);
  if (stats_thread_.joinable()) {
    stats_thread_.join();
  }
}

bool InterfaceManager::stats_updates_active() const {
  return stats_updates_active_.load();
}

uint32_t InterfaceManager::stats_update_period_ms() const {
  return stats_update_period_ms_.load();
}

uint32_t InterfaceManager::stats_update_window_ms() const {
  return stats_update_window_ms_.load();
}

void InterfaceManager::stats_thread_main() {
  while (stats_updates_active_.load()) {
    const uint32_t period_ms = stats_update_period_ms_.load();
    const uint32_t window_ms = stats_update_window_ms_.load();
    update_stats(window_ms);

    // Sleep in small chunks so stop_stats_updates() is responsive.
    constexpr uint32_t kStepMs = 50;
    uint32_t slept = 0;
    while (stats_updates_active_.load() && slept < period_ms) {
      const uint32_t step = (period_ms - slept < kStepMs) ? (period_ms - slept) : kStepMs;
      ::usleep(step * 1000);
      slept += step;
    }
  }
}

const std::string& InterfaceManager::last_error() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return last_error_;
}

} // namespace pcap_iface_mgr
