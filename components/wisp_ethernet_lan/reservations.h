// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#ifdef WISP_STABLE_FIRST
#include "lease_cache.h"
#include <cstdio>
#include <string>

namespace esphome::wisp_ethernet_lan {
/// One fixed pool slot. The MAC is the key. Labels are display-only and safe in JSON.
struct Reservation {
  uint8_t mac[6]{};
  char label[32]{};
  bool empty() const {
    static constexpr uint8_t zero[6]{};
    return !std::memcmp(mac, zero, 6);
  }
  bool matches(const uint8_t *key) const { return !std::memcmp(mac, key, 6); }
  /// Validate persisted bytes as well as web input before rendering a label.
  bool valid() const {
    if (empty() || (mac[0] & 1) || label[31]) return false;
    for (unsigned i = 0; label[i]; ++i) {
      const char c = label[i];
      if (c == '-' && i && label[i + 1]) continue;
      if (!(('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9'))) return false;
    }
    return true;
  }
  /// Parse strict colon-separated hex, rejecting whitespace, signs and partial octets.
  bool parse(const std::string &key, const std::string &name) {
    if (key.size() != 17 || name.size() > 31 || name.find('\0') != std::string::npos) return false;
    for (unsigned i = 0; i < 17; ++i) {
      const char c = key[i];
      if (i % 3 == 2) {
        if (c != ':') return false;
        continue;
      }
      int digit;
      if (c >= '0' && c <= '9') digit = c - '0';
      else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
      else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
      else return false;
      if (i % 3 == 0) mac[i / 3] = digit << 4;
      else mac[i / 3] |= digit;
    }
    std::memcpy(label, name.c_str(), name.size()+1);
    return valid();
  }
};

/// The preference image contains web rows only. ESPHome preferences supply the integrity check.
struct ReservationRecord {
  uint32_t version{0x57520100U | WISP_STABLE_FIRST};
  Reservation rows[16]{};
};
static_assert(sizeof(ReservationRecord) == 612);

/// Index by pool offset. A slot can be YAML, web or unused. No allocations on DHCP calls.
struct ReservationTable {
  ReservationRecord data{};
  uint16_t fixed{};
  /// @return Slot index for an existing MAC, or 16 when absent.
  unsigned find(const uint8_t *mac) const {
    for (unsigned i=0; i<16; ++i)
      if (data.rows[i].matches(mac)) return i;
    return 16;
  }
  /// Resolve only canonical addresses in this exact window. Reject shortened IPv4 spellings.
  static unsigned index(const std::string &ip) {
    char text[16];
    for (unsigned i=0; i<16; ++i) {
      std::snprintf(text, sizeof(text), "192.168.77.%u", WISP_STABLE_FIRST+i);
      if (ip == text) return i;
    }
    return 16;
  }
  /// Overlay only compatible, valid web rows after generated YAML entries.
  unsigned restore(const ReservationRecord &saved) {
    unsigned ignored=0;
    for (unsigned i=0; i<16; ++i) {
      const auto &r=saved.rows[i];
      if (r.empty()) continue;
      if (saved.version!=data.version || !r.valid() || !data.rows[i].empty() || find(r.mac)!=16) ++ignored;
      else data.rows[i]=r;
    }
    return ignored;
  }
  /// Apply a single edit to a main-loop candidate. Never change YAML rows via the API.
  const char *change(const std::string &action, const std::string &mac, const std::string &ip,
                     const std::string &label) {
    Reservation value{};
    if (!value.parse(mac,label)) return "Invalid MAC or hostname";
    const unsigned old=find(value.mac);
    if (old<16 && (fixed & (1U<<old))) return "YAML reservation is read-only";
    const bool create=action=="reserve" || action=="yaml";
    if (create && old<16) return "MAC already reserved";
    if (!create && old==16) return "Reservation not found";
    if (action=="unreserve") { data.rows[old]={}; return nullptr; }
    if (!create && action!="update_reservation") return "Invalid action";
    const unsigned pos=index(ip);
    if (pos>=16) return "IP outside DHCP pool";
    if (old!=pos && !data.rows[pos].empty()) return "IP already reserved";
    if (old<16) data.rows[old]={};
    data.rows[pos]=value;
    if (action=="yaml") fixed |= 1U<<pos;
    return nullptr;
  }
  /// Reserve all foreign slots even when their clients are silent. A reserved client
  /// must wait for its own slot if another live lease or a visible owner blocks it.
  uint8_t pick(const Table &hints, const uint8_t *mac, uint16_t occupied,
               uint8_t proposed, bool fallback, uint8_t observed) const {
    const unsigned own=find(mac);
    if (own<16) return (occupied & (1U<<own)) ? 0 : WISP_STABLE_FIRST+own;
    for (unsigned i=0; i<16; ++i)
      if (!data.rows[i].empty()) occupied |= 1U<<i;
    return select_host(hints,WISP_STABLE_FIRST,mac,occupied,proposed,fallback,observed);
  }
};
}  // namespace esphome::wisp_ethernet_lan
#endif  // WISP_STABLE_FIRST
