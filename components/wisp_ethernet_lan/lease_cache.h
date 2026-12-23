// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <cstdint>
#include <cstring>

namespace esphome::wisp_ethernet_lan {
constexpr unsigned SLOTS = 16;
constexpr uint32_t CHECKPOINT_MS = 900000U;
constexpr uint32_t HINT_MS = 7200000U;
/// Six-byte MAC plus the last IPv4 octet on the fixed /24. A zero host marks an empty slot.
struct Binding {
  uint8_t mac[6]{};
  uint8_t host{};
  /// @return True for an occupied row matching the six bytes at @p key.
  bool matches(const uint8_t *key) const { return host && std::memcmp(mac, key, 6) == 0; }
  /// Require a usable host octet and a nonzero unicast MAC.
  bool valid() const {
    static const uint8_t zero[6]{};
    return host > 1 && host < 255 && !(mac[0] & 1) && std::memcmp(mac, zero, 6);
  }
};
/// Fixed, slot-ordered hint table shared by the runtime cache and the preference format.
struct Table {
  Binding rows[SLOTS]{};
  /// @return Number of nonempty slots, including unconfirmed hints.
  unsigned count() const {
    unsigned n = 0;
    for (const auto &row : rows) n += row.host != 0;
    return n;
  }
  /// Reject invalid occupied rows, duplicate MACs and duplicate host octets.
  bool valid() const {
    for (unsigned i = 0; i < SLOTS; ++i) {
      auto &b = rows[i];
      if (!b.host) continue;
      if (!b.valid()) return false;
      for (unsigned j = 0; j < i; ++j)
        if (rows[j].host == b.host || rows[j].matches(b.mac)) return false;
    }
    return true;
  }
  /// Compare serialized slot order to detect changes before a checkpoint.
  bool operator==(const Table &other) const { return !std::memcmp(rows, other.rows, sizeof(rows)); }
};
// NVS contains only address hints. The checksum detects damaged records.
// A cold boot must rediscover ownership before publishing a MAC mapping.
/// Versioned NVS image scoped to the configured gateway and prefix.
struct Record {
  uint32_t format{0x574C0001}, gateway{0xC0A84D01}, prefix{24};
  Table table{};
  uint32_t checksum{};
  /// @return FNV-1a checksum over all MAC and host bytes in slot order, excluding metadata.
  uint32_t digest() const {
    uint32_t v = 2166136261U;
    for (const auto &row : table.rows) {
      for (auto byte : row.mac) v = (v ^ byte) * 16777619U;
      v = (v ^ row.host) * 16777619U;
    }
    return v;
  }
  /// Check format, gateway, prefix, checksum and table invariants before restoring hints.
  bool valid() const {
    return format == 0x574C0001 && gateway == 0xC0A84D01 && prefix == 24 &&
           checksum == digest() && table.valid();
  }
};
static_assert(sizeof(Record) == 128);

// Volatile state, owned by the TCP/IP task after setup. observed is the
// last accepted ACK time in uptime ms. previous suppresses a stale ARP
// address after reassignment. Neither field is restored across a reboot.
/// Runtime companion arrays use the same indices as Table. Only the table is persisted.
struct Cache {
  Table table{};
  bool current[SLOTS]{};
  uint8_t previous[SLOTS]{};
  uint32_t observed[SLOTS]{};
  /// Clear binding and volatile evidence at @p i. Caller guarantees i is below SLOTS.
  void erase(unsigned i) {
    table.rows[i] = {};
    current[i] = false;
    previous[i] = 0;
    observed[i] = 0;
  }
  /// Merge an ACK at uptime @p now in milliseconds. Prefer the same MAC, then a free slot,
  /// then the oldest noncurrent hint. Remove another MAC's claim to the assigned host.
  /// @return False for an invalid binding or when no eligible slot exists.
  bool ack(const Binding &b, uint32_t now) {
    if (!b.valid()) return false;
    unsigned slot = SLOTS, free = SLOTS, oldest = SLOTS;
    for (unsigned i = 0; i < SLOTS; ++i) {
      auto &row = table.rows[i];
      if (row.matches(b.mac)) slot = i;
      else if (row.host == b.host) erase(i);
      if (!row.host && free == SLOTS) free = i;
      if (!current[i] && (oldest == SLOTS || now - observed[i] > now - observed[oldest])) oldest = i;
    }
    if (slot == SLOTS) {
      slot = free != SLOTS ? free : oldest;
      if (slot == SLOTS) return false;
      erase(slot);
    }
    if (table.rows[slot].host != b.host) previous[slot] = table.rows[slot].host;
    table.rows[slot] = b;
    current[slot] = true;
    observed[slot] = now;
    return true;
  }
  /// @return Whether @p host is the preceding address of this MAC's current binding.
  bool superseded(const uint8_t *mac, uint8_t host) const {
    for (unsigned i = 0; i < SLOTS; ++i)
      if (current[i] && previous[i] == host && table.rows[i].matches(mac)) return true;
    return false;
  }
};

// IDF accepts a single contiguous range. Keep a fixed pool for this boot.
/// Scan @p busy indexed by host octet for @p width consecutive free hosts in 2..254.
/// @return First host of the first matching run, or zero on exhaustion.
inline uint8_t pool_start(const bool busy[256], unsigned width) {
  unsigned run = 0;
  for (unsigned host = 2; host <= 254; ++host) {
    run = busy[host] ? 0 : run + 1;
    if (run == width) return host + 1 - width;
  }
  return 0;
}
}  // namespace esphome::wisp_ethernet_lan

namespace esphome::wisp_ethernet_lan {
// Bits represent occupied hosts in the configured 16-address window.
// Prefer a saved MAC binding. A hint alone never authorizes forwarding.
/// Choose a host for @p mac inside the window starting at @p first without mutating @p table.
/// @param occupied Bit i excludes host first+i in addition to other cached bindings.
/// @param proposed Native candidate host octet.
/// @param discover Allow fallback to the native proposal or first free host.
/// @param observed Unique LAN ARP host for this MAC, or zero. Saved bindings take priority.
/// @return Selected octet or zero if no permitted candidate exists.
inline uint8_t select_host(const Table &table, uint8_t first, const uint8_t *mac,
                           uint16_t occupied, uint8_t proposed, bool discover, uint8_t observed = 0) {
  uint8_t saved = 0;
  for (const auto &row : table.rows) {
    if (row.host < first || row.host >= first + 16U) continue;
    if (row.matches(mac)) saved = row.host;
    else occupied |= 1U << (row.host - first);
  }
  auto available = [&](unsigned h) {
    return h >= first && h < first + 16U && !(occupied & (1U << (h - first)));
  };
  if (available(saved)) return saved;
  // Do not recover another address over a known but occupied saved binding.
  if (!saved && available(observed)) return observed;
  if (discover && available(proposed)) return proposed;
  if (discover)
    for (unsigned h = first; h < first + 16U; ++h)
      if (available(h)) return h;
  return 0;
}
}  // namespace esphome::wisp_ethernet_lan
