#pragma once
#include <cstdint>

namespace esphome::single_client_bridge {
// Unsigned deltas survive both a millisecond rollover and a byte-counter wrap.
// At 100 Mbit/s the 60 s maximum interval is well below a full byte wrap.
struct Rates {
  uint32_t time, up, down;
  float upload{}, download{};
  bool sample(uint32_t now, uint32_t sent, uint32_t received) {
    const uint32_t elapsed = now - time;
    if (elapsed == 0) return false;
    upload = float(sent - up) * 0.008f / elapsed;
    download = float(received - down) * 0.008f / elapsed;
    time = now;
    up = sent;
    down = received;
    return true;
  }
};
}  // namespace esphome::single_client_bridge
