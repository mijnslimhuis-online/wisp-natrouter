#pragma once

#include <cstdint>
#include <cstring>

namespace esphome::wisp_port_forwarding {

/// Shared by the inventory, both live ARP scans and final destination validation.
/// Inputs are IPv4 in network byte order. Exclude the router and both subnet endpoints.
inline bool lan_host(uint32_t ip, uint32_t router, uint32_t mask) {
  const uint32_t host = ip & ~mask;
  return router && mask && (ip & mask) == (router & mask) && ip != router && host && host != ~mask;
}

// Inputs are all in lwIP network byte order. Comparing the prefix shared
// by the two masks detects overlap even when the subnet sizes differ.
/// @return True when the WAN is default, both interface addresses are nonzero and
/// their subnets are disjoint. The caller checks link state before testing the route.
inline bool distinct_route(bool is_default, uint32_t wan, uint32_t wan_mask,
                           uint32_t lan, uint32_t lan_mask) {
  return is_default && wan && lan && ((wan ^ lan) & wan_mask & lan_mask) != 0;
}

// A target must still have a unique matching neighbor at mapping time.
// An ARP cache entry is not a real-time indication of client presence.
/// Accumulate evidence for a single candidate across all relevant downstream rows.
class NeighborMatch {
 public:
  /// Borrow six MAC bytes for this scan. Pass @p ip in network order.
  NeighborMatch(const uint8_t *mac, uint32_t ip) : mac_(mac), ip_(ip) {}
  /// Fold one neighbor into the result. A match on only one field permanently marks conflict.
  void observe(const uint8_t *mac, uint32_t ip) {
    const bool same_mac = std::memcmp(mac_, mac, 6) == 0;
    const bool same_ip = ip_ == ip;
    matched_ |= same_mac && same_ip;
    conflict_ |= same_mac != same_ip;
  }
  /// @return True after at least one exact match and no conflicting row, regardless of order.
  bool valid() const { return matched_ && !conflict_; }

 private:
  const uint8_t *mac_;
  uint32_t ip_;
  bool matched_{false};
  bool conflict_{false};
};

}  // namespace esphome::wisp_port_forwarding
