# pcap_iface_mgr

[![CI](https://github.com/verbreda/pcap_iface_mgr/actions/workflows/ci.yml/badge.svg)](https://github.com/verbreda/pcap_iface_mgr/actions/workflows/ci.yml)

Small C++17 library for Linux interface discovery, libpcap capture/transmit, and per-interface packet statistics.

It is based on the interface/pcap handling patterns used in `../babyshark`, but keeps packet
parsing, protocol construction, and application policy out of the library.

Additional documentation and guides are available in the
[GitHub wiki](https://github.com/verbreda/pcap_iface_mgr/wiki).

## Features

- Interface discovery via `pcap_findalldevs` with MAC and IPv4 address lookup.
- One capture thread per interface (`start_capture`) invoking a callback per packet.
- Configurable transmit worker threads per interface (`start_transmit`) driven by a caller-supplied frame provider.
- Direct raw-frame injection via `InterfaceSession::send()`.
- Per-interface RX/TX counters, error counters, oversize counters, and bandwidth statistics (`PacketStats`).
- Automatic background bandwidth updates (1000 ms period, 1000 ms window by default; configurable and stoppable).
- Capture configured with `snaplen=2048`, promiscuous mode, immediate mode, nonblocking receive loop.
- Best-effort GRO/LRO disable while an interface is open (restored on close when disabled by the library).
- BPF capture filter validation before an interface is opened, with live filter updates while open.

## Requirements

- Linux (uses `ifreq`/ioctl interface queries, Linux ethtool ioctls, and `pcap_inject`)
- C++17 compiler
- CMake 3.16 or newer
- libpcap development files (`pcap.h` / `libpcap`)
- `CAP_NET_RAW`/`CAP_NET_ADMIN` or root for live capture and raw-frame injection

## Build

```bash
cmake -S . -B build/debug -DCMAKE_BUILD_TYPE=Debug
cmake --build build/debug -j
ctest --test-dir build/debug --output-on-failure
```

Release builds can enable warnings-as-errors:

```bash
cmake -S . -B build/release \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON \
  -DPCAP_IFACE_MGR_BUILD_TESTS=ON \
  -DPCAP_IFACE_MGR_WERROR=ON
cmake --build build/release -j
ctest --test-dir build/release --output-on-failure
```

### Tests

The test suite includes:

- `pcap_iface_mgr_packet_stats` — counter, wire-overhead, bandwidth decay, peak, and series tests
- `pcap_iface_mgr_auto_stats` — default, reconfigured, stopped, and restarted stats updates
- `pcap_iface_mgr_loopback` — loopback send/receive, capture filtering, transmit workers, and counter checks

The loopback send/receive integration tests need raw-capture privileges (`CAP_NET_RAW` or root).
Without those privileges CTest reports the loopback test as skipped; in CI they are run with sudo
after ensuring `lo` is up.

## Integration

### CMake

The library is designed to be consumed from a sibling checkout with `add_subdirectory`:

```cmake
set(PCAP_IFACE_MGR_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(../pcap_iface_mgr ${CMAKE_CURRENT_BINARY_DIR}/pcap_iface_mgr)

target_link_libraries(my_app PRIVATE pcap_iface_mgr)
```

Public headers are exposed directly from the library's `include` directory, so application code
includes the header names directly:

```cpp
#include "interface_manager.hpp"
#include "interface_session.hpp"
#include "packet_stats.hpp"
```

There is currently no installed `find_package()` package configuration; see `TODO.txt`.

## Usage

### Discover and capture

```cpp
#include "interface_manager.hpp"

pcap_iface_mgr::InterfaceManager mgr;

// Bandwidth stats update automatically every 1000 ms using a 1000 ms window.
// To change the cadence/window (or stop/restart updates):
mgr.start_stats_updates(500, 1000); // period_ms, window_ms
// mgr.stop_stats_updates();
// mgr.start_stats_updates(); // back to 1000/1000 defaults

mgr.refresh();

auto* session = mgr.find("eth0");
if (session != nullptr) {
  session->set_filter("tcp port 443"); // can also be called before open
  session->open();
  session->start_capture([](pcap_iface_mgr::InterfaceSession& s,
                            const pcap_iface_mgr::CapturedPacket& pkt,
                            void*) {
    // pkt.data is valid only during this callback.
    (void)s; (void)pkt;
  }, nullptr);
}
```

`discover_interfaces()` returns interfaces in libpcap enumeration order and accepts an optional
error string:

```cpp
std::string error;
const auto interfaces = pcap_iface_mgr::discover_interfaces(&error);
```

`InterfaceManager::interfaces()` returns the manager's current sessions in name-sorted order;
use `discover_interfaces()` when UI enumeration order matters.

### Transmit

Each transmit worker repeatedly calls the caller-supplied provider. The provider fills
`frame.bytes` with a complete Ethernet frame and controls pacing with `frame.period_us`. Returning
`false` stops that worker; call `stop_transmit()` to set the interface inactive and join the
workers. `session.send()` can also be used directly for one frame.

```cpp
session->start_transmit(2,
    [](pcap_iface_mgr::InterfaceSession&,
       pcap_iface_mgr::TransmitFrame& frame,
       void*) {
      frame.bytes = { /* complete Ethernet frame */ };
      frame.period_us = 1000; // pacing after injection
      return true;
    },
    nullptr);

// Stop and join workers from outside callbacks:
mgr.stop_transmit("eth0");
```

The optional `TransmitResultCallback` receives each sent frame and an `injected` success flag.
`send()` and the transmit workers use `pcap_inject()` and update TX statistics; TX error counters
increment on failed injections. Frames exceeding `2048` bytes are rejected by `send()`.

### Statistics

Every `InterfaceSession` owns a `PacketStats` object accessible via `session->stats()`:

- Cumulative RX/TX packet and data-byte counts
- Cumulative wire-byte counts (adds the 24-byte Ethernet preamble/FCS/IFG overhead per frame)
- Oversize capture-record, RX error, and TX error counts
- RX/TX data and wire bandwidth in bits per second, including peak values:
  `rx_data_bits_per_second()`, `rx_wire_bits_per_second()`,
  `tx_data_bits_per_second()`, `tx_wire_bits_per_second()`, and the
  corresponding `peak_*` accessors (the legacy `rx_bits_per_second()` and
  `tx_bits_per_second()` accessors remain wire-bandwidth aliases)
- Consistent per-direction data+wire snapshots via `rx_stats()` / `tx_stats()`,
  returning a `DirectionStats` with packets, data/wire bytes, data/wire
  bandwidth, and peak bandwidth
- Historical data- and wire-Mbps series via `GetRxDataMbps()` / `GetTxDataMbps()`
  and `GetRxWireMbps()` / `GetTxWireMbps()`

`InterfaceManager` automatically updates bandwidth windows in the background. `update_stats()`
can trigger a manual update; `start_stats_updates(period_ms, window_ms)` reconfigures the background
thread. All `PacketStats` accessors are thread-safe.

### Behavioral notes

- Capture uses `snaplen=2048`, promiscuous mode, immediate mode, and a nonblocking receive loop.
- Packet payloads larger than `2048` bytes are not supported by the capture buffer; capture records
  with a captured length above `2048` are counted and dropped. The library intentionally does not
  track a separate captured-vs-original packet length.
- GRO/LRO offloads are disabled on a best-effort basis when an interface is opened and restored on
  close when the library changed them.
- The library intentionally does not parse packets or build protocol headers.
- Capture callbacks run on the per-interface capture thread. The `CapturedPacket::data` pointer is
  valid only during the callback; copy the bytes if they need to outlive it.
- Do not call `close()`, `stop_capture()`, `stop_transmit()`, or destroy the manager/session from
  inside a capture callback or transmit provider; stop those threads from another thread instead.
- `InterfaceSession*` pointers remain valid until the session is removed by `refresh()` or the
  manager is destroyed.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
