// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "esphome/core/component.h"
#include <cstdint>
#ifdef USE_WISP_RESERVATIONS
#include <string>
#endif

namespace esphome::wisp_ethernet_lan {

/// Lifetime maxima in microseconds for loop work, queue delay and callback work,
/// followed by cumulative pending skips and failed submissions.
struct LanTiming {
  uint32_t poll_us, wait_us, work_us, busy, failed;
};
/// @return Independently sampled atomics. Reading these does not reset the serial window.
LanTiming lan_timing();

// Only call on the TCP/IP thread. Returns the current lease in network byte order.
/// @param interface Borrowed lwIP netif, distinct from an esp_netif_t handle.
/// @param mac Six bytes identifying the client.
/// @return IPv4 in network order, or zero for an unknown lease or different interface.
uint32_t lookup_lease(const void *interface, const uint8_t mac[6]);

#ifdef USE_WISP_LEASE_CACHE
// Coalescing notification to the ESPHome loop, never an authorization.
/// @return True once per batch of notifications. The loop consumes the flag atomically.
bool take_arp_event();
// ACK timing for diagnostics and bounded recovery, TCP/IP thread. Never substitute this for live ownership.
/// Look up this boot's trace by six-byte @p mac and network-order @p lease.
/// @param now Uptime in milliseconds, using the same clock as the ACK callback.
/// @param[out] neighbor Static label describing the ARP owner observed at ACK time.
/// @param[out] probe Static label for the probe attempt. Both labels default to UNKNOWN.
/// @return Age in milliseconds, or -1 for missing, expired or unmatched evidence.
int32_t ack_context(const uint8_t mac[6], uint32_t lease, uint32_t now,
                    const char *&neighbor, const char *&probe);
/// TCP/IP only, after a live scan found no owner. Share at most one extra
/// request per ACK across ports. A new ACK invalidates the old recovery.
/// @return A static diagnostic label, never evidence of client presence.
const char *retry_renewal(const uint8_t mac[6], uint32_t lease, uint32_t ack_ms, uint32_t now);
/// TCP/IP only. Supply the previous active ARP-only destination in network order.
/// Record it in RAM only when an ACK and the live server agree on a different host.
void remember_arp_target(const void *interface, const uint8_t mac[6], uint32_t previous);
/// TCP/IP task only. Check a network-order @p ip on the bound lwIP @p interface.
/// @return True if the current binding for @p mac displaced that host this boot.
bool superseded(const void *interface, const uint8_t *mac, uint32_t ip);
#endif

#ifdef USE_WISP_RESERVATIONS
/// Main-loop JSON builder. Includes origin, configured address and optional label.
void append_reservations(std::string &json);
#ifdef USE_WISP_WEB_RESERVATIONS
/// Apply a queued edit on the application task. The result is a static UI message.
const char *edit_reservation(const std::string &action, const std::string &mac,
                             const std::string &ip, const std::string &label, uint32_t revision);
#endif
#endif

/// Single Ethernet LAN coordinator. Native WiFi remains the upstream station.
class EthernetLanRouter : public Component {
 public:
#ifdef USE_WISP_RESERVATIONS
  /// Generated configuration only. Register immutable policy before starting DHCP.
  void add_reservation(const char *mac, const char *ip, const char *hostname);
#endif
#ifdef USE_WISP_LEASE_CACHE
  /// Attempt a final hint checkpoint only if no callback owns the shared sample.
  void on_safe_shutdown() override;
#endif
  /// Load optional hints before starting the one-second application timer.
  void setup() override;
};

}  // namespace esphome::wisp_ethernet_lan
