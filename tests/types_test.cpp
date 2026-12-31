// SPDX-License-Identifier: MIT
// Copyright (c) 2026 David Verbree

#include "types.hpp"

#include <cstdio>
#include <string>

namespace {

bool Expect(bool condition, const char* message) {
  if (!condition) {
    std::fprintf(stderr, "FAIL: %s\n", message);
    return false;
  }
  return true;
}

bool TestMacAddress() {
  pcap_iface_mgr::MacAddress mac;
  bool ok = Expect(mac.is_zero(), "default MAC is zero");
  ok &= Expect(mac.to_string() == "00:00:00:00:00:00", "default MAC string");

  mac.bytes[0] = 0x02;
  mac.bytes[5] = 0xff;
  ok &= Expect(!mac.is_zero(), "non-zero MAC detected");
  ok &= Expect(mac.to_string() == "02:00:00:00:00:ff",
      "MAC string is lower-case hex");

  const pcap_iface_mgr::MacAddress spread{
      {0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f}};
  ok &= Expect(!spread.is_zero(), "spread MAC is non-zero");
  ok &= Expect(spread.to_string() == "0a:1b:2c:3d:4e:5f", "spread MAC string");
  return ok;
}

bool TestIpv4Address() {
  pcap_iface_mgr::Ipv4Address addr;
  bool ok = Expect(addr.is_zero(), "default IPv4 is zero");
  ok &= Expect(addr.to_string() == "0.0.0.0", "default IPv4 string");

  addr.bytes[3] = 1;
  ok &= Expect(!addr.is_zero(), "non-zero IPv4 detected");
  ok &= Expect(addr.to_string() == "0.0.0.1", "IPv4 string");

  const pcap_iface_mgr::Ipv4Address full{{192, 168, 1, 254}};
  ok &= Expect(!full.is_zero(), "full IPv4 is non-zero");
  ok &= Expect(full.to_string() == "192.168.1.254", "full IPv4 string");
  return ok;
}

} // namespace

int main() {
  bool ok = true;
  ok &= TestMacAddress();
  ok &= TestIpv4Address();
  if (!ok) {
    return 1;
  }
  std::printf("pcap_iface_mgr types tests passed\n");
  return 0;
}
