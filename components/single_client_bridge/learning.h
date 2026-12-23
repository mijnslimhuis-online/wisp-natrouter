#pragma once
#include "split.h"

namespace e12 {
inline bool unicast(const Mac &m) { return !(m[0] & 1) && m != Mac{}; }

// Only accept frames supported by the bridge. ARP must agree with Ethernet.
// Ethernet CRC is checked by the W5500. A MAC is not proof of identity.
inline Mac candidate(const uint8_t *p, size_t n) {
  if (!p || n < 14 || n > 1514) return {};
  Mac src{};
  memcpy(src.data(), p + 6, 6);
  if (!unicast(src)) return {};
  if (be16(p + 12) == 0x0806) {
    if (n >= 42 && be16(p + 14) == 1 && be16(p + 16) == 0x0800 && p[18] == 6 && p[19] == 4 &&
        (be16(p + 20) == 1 || be16(p + 20) == 2) && same(p + 22, src))
      return src;
  } else if (be16(p + 12) == 0x0800 && n >= 34 && (p[14] >> 4) == 4) {
    unsigned h = (p[14] & 15) * 4, len = be16(p + 16);
    if (h >= 20 && len >= h && len <= n - 14) return src;
  }
  return {};
}

// One selection per physical link. A restored address is usable immediately,
// but can be replaced by the first valid sender after boot or a cable cycle.
struct Learning {
  Mac current{}, pending{};
  bool linked{}, locked{};
  void link(bool up) {
    if (up == linked) return;
    linked = up;
    locked = false;
    pending = {};
  }
  void observe(const Mac &src) {
    if (!linked || locked || !unicast(src)) return;
    locked = true;
    if (src != current) pending = src;
  }
  bool apply() {
    if (!linked || !unicast(pending)) return false;
    current = pending;
    pending = {};
    return true;
  }
  bool fallback_due(uint32_t now, uint32_t start) const {
    return current == Mac{} && pending == Mac{} && uint32_t(now - start) >= 30000;
  }
};
}  // namespace e12
