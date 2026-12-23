// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace esphome::wisp_port_forwarding::ap_pool {
constexpr unsigned COUNT = 11;
inline std::string address(uint32_t ip) {
  char text[16];
  std::snprintf(text, sizeof(text), "%u.%u.%u.%u", unsigned(ip >> 24), unsigned(ip >> 16 & 255),
                unsigned(ip >> 8 & 255), unsigned(ip & 255));
  return text;
}
struct Row {
  uint8_t mac[6]{};
  char label[32]{};
  bool matches(const uint8_t *key) const { return std::memcmp(mac, key, 6) == 0; }
  bool empty() const {
    constexpr uint8_t zero[6]{};
    return matches(zero);
  }
  bool valid() const {
    if (empty() || (mac[0] & 1) || label[31]) return false;
    for (unsigned i = 0; label[i]; ++i) {
      char c = label[i];
      if (c == '-' && i && label[i + 1]) continue;
      if (!(('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9'))) return false;
    }
    return true;
  }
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
      mac[i / 3] = uint8_t((mac[i / 3] << 4) | digit);
    }
    std::memcpy(label, name.c_str(), name.size()+1);
    return valid();
  }
};
struct Table {
  uint32_t first{};
  Row rows[COUNT]{};
  unsigned find(const uint8_t *key) const {
    for (unsigned i = 0; i < COUNT; ++i)
      if (rows[i].matches(key)) return i;
    return COUNT;
  }
  bool valid_for(uint32_t start) const {
    if (first != start) return false;
    for (unsigned i = 0; i < COUNT; ++i)
      if (!rows[i].empty() && (!rows[i].valid() || find(rows[i].mac) != i)) return false;
    return true;
  }
  const char *change(const std::string &op, const std::string &key, const std::string &ip,
                     const std::string &label) {
    Row row{};
    if (!row.parse(key, label)) return "Invalid MAC or hostname";
    unsigned old = find(row.mac);
    if (op == "reserve" && old < COUNT) return "MAC already reserved";
    if (op != "reserve" && old == COUNT) return "Reservation not found";
    if (op == "unreserve") { rows[old] = {}; return nullptr; }
    if (op != "reserve" && op != "update_reservation") return "Invalid action";
    unsigned slot = 0;
    while (slot < COUNT && ip != address(first + slot)) ++slot;
    if (slot == COUNT) return "IP outside DHCP pool";
    if (slot != old && !rows[slot].empty()) return "IP already reserved";
    if (old < COUNT) rows[old] = {};
    rows[slot] = row;
    return nullptr;
  }
  uint32_t pick(const uint8_t *mac, uint16_t used, uint32_t proposed) const {
    // With no web entries the native AP allocator remains authoritative.
    uint16_t reserved = 0;
    for (unsigned i = 0; i < COUNT; ++i)
      if (!rows[i].empty()) reserved |= 1U << i;
    if (!reserved) return proposed;
    unsigned own = find(mac);
    if (own < COUNT) return (used & (1U << own)) ? 0 : first + own;
    used |= reserved;
    if (proposed - first < COUNT && !(used & (1U << (proposed - first)))) return proposed;
    for (unsigned i = 0; i < COUNT; ++i)
      if (!(used & (1U << i))) return first + i;
    return 0;
  }
};
void setup();
void append(std::string &json);
const char *edit(const std::string &action, const std::string &mac, const std::string &ip,
                 const std::string &label, uint32_t revision);
}  // namespace esphome::wisp_port_forwarding::ap_pool
