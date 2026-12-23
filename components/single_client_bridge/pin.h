#pragma once
#include "learning.h"

namespace e12 {
// Require a stable release after startup and each activation. A button
// held through boot or through a cable swap must never repeat the action.
struct HoldButton {
  enum class State { LOCKED, RELEASING, READY, PRESSED };
  State state{State::LOCKED};
  uint32_t since{};
  bool sample(bool pressed, uint32_t now, uint32_t hold_ms) {
    if (!pressed) {
      if (state == State::LOCKED) {
        since = now;
        state = State::RELEASING;
      } else if (state == State::RELEASING && uint32_t(now - since) >= 50) {
        state = State::READY;
      } else if (state == State::PRESSED) {
        state = State::READY;
      }
    } else if (state == State::RELEASING) {
      state = State::LOCKED;
    } else if (state == State::READY) {
      since = now;
      state = State::PRESSED;
    } else if (state == State::PRESSED && uint32_t(now - since) >= hold_ms) {
      state = State::LOCKED;
      return true;
    }
    return false;
  }
};

// Access under mac_lock. New link must prove a matching source before either
// direction is opened. A mismatch closes both directions until disconnect.
struct Pin {
  enum class Phase { IDLE, WAIT_DOWN, CLEAR, DELAY };
  Phase phase{Phase::IDLE};
  uint32_t cleared_at{};
  bool blocked{}, matched{}, mismatch{};
  // An empty stored record indicates a reset interrupted by a reboot.
  // Only a genuinely absent record permits unattended first pairing.
  void restore(Learning &l, const Mac &saved, bool absent) {
    l.current = saved;
    blocked = !absent && !unicast(saved);
  }
  void request(Learning &l) {
    if (phase != Phase::IDLE) return;
    phase = Phase::WAIT_DOWN;
    if (!l.linked) disconnected(l);
  }
  void disconnected(Learning &l) {
    if (phase != Phase::WAIT_DOWN) return;
    l.current = l.pending = {};
    l.locked = false;
    blocked = matched = mismatch = false;
    phase = Phase::CLEAR;
  }
  void link(Learning &l, bool up) {
    if (l.linked == up) return;
    l.link(up);
    if (!up) disconnected(l);
    matched = mismatch = false;
  }
  void cleared(Learning &l, bool ok, uint32_t now) {
    if (!ok) {
      blocked = true;
      l.pending = {};
      phase = Phase::IDLE;
      return;
    }
    cleared_at = now;
    phase = Phase::DELAY;
  }
  bool finish_delay(uint32_t now) {
    if (phase != Phase::DELAY || uint32_t(now - cleared_at) < 7000) return false;
    phase = Phase::IDLE;
    return true;
  }
  void observe(Learning &l, const Mac &src) {
    if (blocked || !l.linked || mismatch || !unicast(src)) return;
    if (!unicast(l.current)) {
      if (unicast(l.pending) && l.pending != src) {
        mismatch = true;
        l.pending = {};
        return;
      }
      l.observe(src);
      return;
    }
    matched = l.current == src;
    mismatch = !matched;
  }
};
}  // namespace e12
