#pragma once
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace e12 {
using Mac = std::array<uint8_t, 6>;
using IP = std::array<uint8_t, 4>;
enum class In { STA, WIRE };
enum class Out { DROP, LOCAL, PEER, BOTH, CONFLICT };
static unsigned be16(const uint8_t *p) { return unsigned(p[0]) * 256 + p[1]; }
template <size_t N>
bool same(const uint8_t *p, const std::array<uint8_t, N> &a) {
  return std::memcmp(p, a.data(), N) == 0;
}

// STA uses the configured wired MAC. Board IP is static. No Ethernet IP stack.
// PEER means opposite interface. BOTH includes local delivery on the STA stack.
// No RX buffer mutation or ownership transfer here.
// Inspect only unfragmented UDP headers for diagnostics. Never modify frames.
inline bool dhcp(const uint8_t *p, size_t n, In in) {
  if (!p || n < 42 || be16(p + 12) != 0x0800 || p[14] >> 4 != 4 || p[23] != 17 || (be16(p + 20) & 0x3fff))
    return false;
  unsigned h = (p[14] & 15) * 4, len = be16(p + 16);
  if (h < 20 || h + 8 > len || len > n - 14) return false;
  auto *udp = p + 14 + h;
  return be16(udp) == (in == In::WIRE ? 68 : 67) && be16(udp + 2) == (in == In::WIRE ? 67 : 68) &&
         be16(udp + 4) >= 8 && be16(udp + 4) <= len - h;
}
struct Split {
  Mac client;
  IP management, broadcast;
  Out decide(In in, const uint8_t *p, size_t n, bool linked) const {
    if (!p || n < 14) return Out::DROP;
    bool wire = in == In::WIRE;
    bool group = p[0] & 1;
    if (wire && (!linked || !same(p + 6, client))) return Out::DROP;
    if (!wire && same(p + 6, client)) return Out::DROP;  // reflected multicast
    if (!wire && !group && !same(p, client)) return Out::DROP;
    Out pass = (wire || linked) ? Out::PEER : Out::DROP;
    Out shared = wire ? Out::PEER : (linked ? Out::BOTH : Out::LOCAL);
    switch (be16(p + 12)) {
      case 0x0806: {
        if (n < 42 || be16(p + 14) != 1 || be16(p + 16) != 0x0800 || p[18] != 6 || p[19] != 4 ||
            (be16(p + 20) != 1 && be16(p + 20) != 2) || std::memcmp(p + 22, p + 6, 6) != 0)
          return Out::DROP;
        if (same(p + 28, management)) return Out::CONFLICT;
        if (same(p + 38, management)) return wire ? Out::DROP : Out::LOCAL;
        return pass;
      }
      case 0x0800: {
        if (n < 34 || p[14] >> 4 != 4) return Out::DROP;
        unsigned h = (p[14] & 15) * 4, len = be16(p + 16);
        if (h < 20 || len < h || len > n - 14) return Out::DROP;
        if (same(p + 26, management)) return Out::CONFLICT;
        if (same(p + 30, management)) return wire ? Out::DROP : Out::LOCAL;
        bool multi = (p[30] & 240) == 224 || same(p + 30, broadcast) || same(p + 30, IP{255, 255, 255, 255});
        if (multi) return shared;
        return !wire && group ? Out::DROP : pass;
      }
      default:
        return Out::DROP;  // IPv4 lab only
    }
  }
};
}  // namespace e12
