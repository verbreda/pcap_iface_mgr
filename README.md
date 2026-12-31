# pcap_iface_mgr

[![CI](https://github.com/verbreda/pcap_iface_mgr/actions/workflows/ci.yml/badge.svg)](https://github.com/verbreda/pcap_iface_mgr/actions/workflows/ci.yml)
[![Coverage](https://verbreda.github.io/pcap_iface_mgr/)](https://verbreda.github.io/pcap_iface_mgr/)

Small C++17 library for Linux interface discovery, libpcap capture/transmit, and per-interface packet statistics.

It is based on the interface/pcap handling patterns used in `../babyshark`, but keeps packet
parsing, protocol construction, and application policy out of the library.

Additional documentation and guides are available in the
[GitHub wiki](https://github.com/verbreda/pcap_iface_mgr/wiki).
Keep the README and wiki in sync when the public API or behavior changes.

## Features

- Interface discovery via `pcap_findalldevs` with MAC and IPv4 address lookup.
- One capture thread per interface (`start_capture`) invoking a callback per packet.
- Configurable transmit worker threads per interface (`start_transmit`) driven by a caller-supplied frame provider.
- Direct raw-frame injection via `InterfaceSession::send()`.
- Per-interface RX/TX counters, error counters, oversize counters, and bandwidth statistics (`PacketStats`).
- Automatic background bandwidth updates (1000 ms period, 1000 ms window by default; configurable and stoppable).
- Capture configured with `snaplen=2000`, promiscuous mode, immediate mode, nonblocking receive loop.
- Best-effort GRO/LRO disable while an interface is open (restored on close when disabled by the library).
- BPF capture filter validation before an interface is opened, with live filter updates while open.
- Optional event callback for oversize/drop, capture errors/warnings, and injection-failure notifications.
- Save captured packets to classic libpcap (`.pcap`) files via `PcapWriter` or `start_capture_file()` on sessions/manager.

## Requirements

- Linux (uses `ifreq`/ioctl interface queries, Linux ethtool ioctls, and `pcap_inject`)
- C++17 compiler
- CMake 3.16 or newer
- libpcap >= 1.5 development files (`pcap.h` / `libpcap`; needed for `pcap_set_immediate_mode()`)
- `CAP_NET_RAW`/`CAP_NET_ADMIN` or root for live capture and raw-frame injection

### Linux-only notes

This library is intentionally Linux-specific. It depends on Linux `ioctl`/`ethtool` offload
controls, `ifreq`/`AF_PACKET` address discovery, and libpcap behavior used by this
implementation (`pcap_inject`, immediate/nonblocking capture). The public header emits a
compile error on non-Linux platforms and CMake warns when configuring on non-Linux systems.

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
- `pcap_iface_mgr_loopback` — loopback send/receive, capture filtering, transmit workers, capture-to-file saving, and counter checks
- `pcap_iface_mgr_pcap_writer` — pcap file format/round-trip, validation/error paths, and concurrent writes
- `pcap_iface_mgr_types` — MAC/IPv4 address zero detection and string formatting

The loopback send/receive integration tests need raw-capture privileges (`CAP_NET_RAW` or root).
Without those privileges CTest reports the loopback test as skipped; in CI they are run with sudo
after ensuring `lo` is up.

ThreadSanitizer can be enabled for the concurrency-heavy tests:

```bash
cmake -S . -B build/tsan -DCMAKE_BUILD_TYPE=Debug -DPCAP_IFACE_MGR_BUILD_TESTS=ON -DPCAP_IFACE_MGR_ENABLE_TSAN=ON
cmake --build build/tsan -j
ctest --test-dir build/tsan --output-on-failure
```

Code coverage instrumentation can be enabled with GCC/Clang:

```bash
cmake -S . -B build/coverage -DCMAKE_BUILD_TYPE=Debug -DPCAP_IFACE_MGR_BUILD_TESTS=ON -DPCAP_IFACE_MGR_ENABLE_COVERAGE=ON
cmake --build build/coverage -j
ctest --test-dir build/coverage --output-on-failure
# then run gcovr/lcov against build/coverage as desired
```

Alternatively, `scripts/coverage.sh [build-dir]` builds with coverage, runs the
whole suite (granting the loopback test its capture capabilities when possible),
and emits a Cobertura XML report (`coverage.xml`) plus an HTML details tree
(`coverage-html/`) under the build directory. Requires `gcovr`:

```bash
bash scripts/coverage.sh build/coverage
```

CI runs this on every push and pull request: the summary is added to the run
page, the XML and HTML reports are uploaded as artifacts, and on `main` the HTML
dashboard is published to GitHub Pages.

## Integration

### CMake (subdirectory)

```cmake
set(PCAP_IFACE_MGR_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(../pcap_iface_mgr ${CMAKE_CURRENT_BINARY_DIR}/pcap_iface_mgr)

target_link_libraries(my_app PRIVATE pcap_iface_mgr::pcap_iface_mgr)
```

### CMake (installed package)

```bash
cmake -S . -B build/install -DCMAKE_BUILD_TYPE=Release -DPCAP_IFACE_MGR_BUILD_TESTS=OFF
cmake --build build/install -j
cmake --install build/install --prefix /tmp/pcap-iface-mgr
```

```cmake
find_package(pcap_iface_mgr CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE pcap_iface_mgr::pcap_iface_mgr)
```

### pkg-config

The install also provides `pcap_iface_mgr.pc`:

```bash
pkg-config --cflags --libs pcap_iface_mgr
```

Public headers are exposed directly from the library's `include` directory, so application code
includes the header names directly:

```cpp
#include "interface_manager.hpp"
#include "interface_session.hpp"
#include "packet_stats.hpp"
#include "pcap_writer.hpp"
```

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

auto session = mgr.find("eth0");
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
use `discover_interfaces()` when UI enumeration order matters. To ensure the displayed
interface list and the manager's sessions come from the same discovery pass, pass that result
to `mgr.refresh(interfaces)` instead of calling `mgr.refresh()` a second time.

### Transmit

Each transmit worker repeatedly calls the caller-supplied provider. The provider fills
`frame.bytes` with a complete Ethernet frame and controls pacing with `frame.period_us`. Returning
`false` stops that worker. `transmit_active()` becomes false automatically when the last worker
exits (including provider `false` return or provider exception); call `stop_transmit()` to join
workers and clear provider/callback state. `session.send()` can also be used directly for one frame.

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
increment on failed injections. Frames exceeding `2000` bytes are rejected by `send()`.

An optional event callback can observe oversize/drop, capture, and injection failures:

```cpp
session->set_event_callback([](const pcap_iface_mgr::Event& ev) {
  // ev.kind, ev.interface, ev.message, ev.value
});
```

### Saving captures to a pcap file

Captured packets can be written to a classic libpcap (`.pcap`) file either automatically by a
session or directly from a capture callback:

```cpp
// Option 1: let the session/manager save captured packets.
session->set_filter("tcp port 443");
session->open();
session->start_capture_file("capture.pcap"); // starts capture if not already running
// ... traffic ...
session->stop_capture();                     // stops capture and flushes/closes the file
```

`start_capture_file()` may also be called after `start_capture()` to record packets alongside a
capture callback (call `start_capture()` first if you want both). Use `stop_capture_file()` to
flush/close the active file while leaving capture running, `capture_file_active()` /
`capture_file_path()` to inspect it, and call `start_capture_file()` again to switch files.
`close()` and `mark_interface_removed()` close the file as well. `InterfaceManager` exposes
`start_capture_file(name, path)` and `stop_capture_file(name)` wrappers.

```cpp
// Option 2: write packets yourself from a capture callback.
pcap_iface_mgr::PcapWriter writer("callback_capture.pcap");
session->start_capture([](pcap_iface_mgr::InterfaceSession&,
                          const pcap_iface_mgr::CapturedPacket& pkt,
                          void* user) {
  static_cast<pcap_iface_mgr::PcapWriter*>(user)->write(pkt);
}, &writer);
```

`PcapWriter::write()` accepts a `CapturedPacket` (keeping its `timestamp`) or explicit data,
length, and `timeval`. The writer uses `pcap_open_dead()`/`pcap_dump_open()` and defaults to
`DLT_EN10MB` with `snaplen=kMaxCaptureBytes`; custom linktype/snaplen can be passed to its
constructor or `open()`. It is thread-safe and buffered, so call `flush()` or `close()` (or let
the destructor close it) to finalize the file and surface I/O errors. Session-managed files use
the live pcap handle's datalink type and snapshot length.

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

- Capture uses `snaplen=2000`, promiscuous mode (with fallback to non-promiscuous if activation rejects it), immediate mode, and a nonblocking receive loop.
- Packets larger than the 2000-byte envelope (`caplen` or original `len` > 2000) are discarded and
  counted as RX oversize packets. The library intentionally does not expose a separate
  captured-vs-original length beyond this drop/count policy.
- GRO/LRO offloads are disabled on a best-effort basis when an interface is opened and restored on
  close when the library changed them.
- The library intentionally does not parse packets or build protocol headers.
- Capture callbacks run on the per-interface capture thread. The `CapturedPacket::data` pointer is
  valid only during the callback; copy the bytes if they need to outlive it.
- Session-managed pcap files contain the same packets delivered to capture callbacks (after the
  capture filter and the 2000-byte oversize drop policy), with their original capture timestamps.
  Writes are buffered by libpcap; `stop_capture_file()` flushes/closes the file and reports I/O
  errors via `Status`, `last_error()`, and `CaptureError` events. `stop_capture()` and `close()`
  also flush/close the file and surface errors via `last_error()`/events.
- Do not call `close()`, `stop_capture()`, `stop_transmit()`, or destroy the manager/session from
  inside a capture callback or transmit provider; stop those threads from another thread instead.
- `InterfaceManager::find()` returns a `std::shared_ptr<InterfaceSession>` (or
  `std::shared_ptr<const InterfaceSession>` for a const manager), so holding it keeps the
  session alive even if `refresh()` removes the interface or the manager is destroyed
  concurrently.
- Linux-only by design; see requirements above for the specific dependencies.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
