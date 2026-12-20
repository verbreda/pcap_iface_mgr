# pcap_iface_mgr

Small C++17 library for Linux interface discovery, libpcap capture/transmit, and per-interface packet statistics.

It is based on the interface/pcap handling patterns used in `../babyshark`.

## Features

- Interface discovery via `pcap_findalldevs` with MAC/IPv4 lookup.
- One capture thread per interface (`start_capture`) invoking a callback per packet.
- Configurable transmit worker threads per interface (`start_transmit`) driven by a caller-supplied frame provider.
- Per-interface RX/TX counters and bandwidth stats (`PacketStats`).
- Automatic background bandwidth updates (1000 ms period, 1000 ms window by default; configurable and stoppable).
- Capture configured with `snaplen=2048`, promiscuous mode, immediate mode, nonblocking receive loop.
- Oversize capture lengths (>2048) are counted and dropped (no separate captured/original length tracking).
- Best-effort GRO/LRO disable while an interface is open (restored on close when disabled by the library).

## Build

```bash
cmake -S . -B build/debug -DCMAKE_BUILD_TYPE=Debug
cmake --build build/debug -j
ctest --test-dir build/debug --output-on-failure
```

The loopback send/receive integration tests need raw-capture privileges
(`CAP_NET_RAW` or root). Without those privileges CTest reports them as skipped;
in CI they are run with sudo after ensuring `lo` is up.

## Usage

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
session->open();
session->start_capture([](pcap_iface_mgr::InterfaceSession& s,
                          const pcap_iface_mgr::CapturedPacket& pkt,
                          void*) {
  // pkt.data is valid only during this callback.
  (void)s; (void)pkt;
}, nullptr);

// Transmit: provider returns false to stop this worker.
session->start_transmit(2, [](pcap_iface_mgr::InterfaceSession&, pcap_iface_mgr::TransmitFrame& frame, void*) {
  frame.bytes = {/* ethernet frame */};
  frame.period_us = 1000; // pacing
  return true;
}, nullptr);
```

## Notes

- Requires Linux/libpcap privileges/capabilities for live capture (`CAP_NET_RAW`/`CAP_NET_ADMIN` as appropriate).
- `send()`/transmit are raw Ethernet frame injection via `pcap_inject`.
- This library intentionally does not parse packets or build protocol headers.
