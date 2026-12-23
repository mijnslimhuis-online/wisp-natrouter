// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <cstdint>

namespace esphome::wisp_ethernet_lan {

/// Main-task state for a single producer. No allocation, callbacks or sleeps.
/// BaseMs is the first minimum delay. Consecutive failures double it up to 4x.
/// Recovery measures time until submission succeeds, including scheduler delay.
template<uint32_t BaseMs> struct QueueBackoff {
  uint32_t first_ms{}, last_ms{}, streak{}, peak_streak{}, peak_recovery_ms{};

  /// @return Minimum spacing since the most recent rejected submission.
  uint32_t delay_ms() const {
    return streak == 0 ? 0 : BaseMs << (streak >= 3 ? 2 : streak - 1);
  }

  /// Use unsigned elapsed time across the millis() rollover.
  bool ready(uint32_t now) const { return now - last_ms >= delay_ms(); }

  /// Record a rejection. Skipped and coalesced work must never count as failures.
  void reject(uint32_t now) {
    if (!streak) first_ms = now;
    last_ms = now;
    if (streak != UINT32_MAX) ++streak;
    if (streak > peak_streak) peak_streak = streak;
  }

  /// Close one burst after successful enqueue. Preserve lifetime high-water marks.
  uint32_t recover(uint32_t now) {
    if (!streak) return 0;
    const uint32_t elapsed = now - first_ms;
    if (elapsed > peak_recovery_ms) peak_recovery_ms = elapsed;
    streak = 0;
    return elapsed;
  }
};

}  // namespace esphome::wisp_ethernet_lan
