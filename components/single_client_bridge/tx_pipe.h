#pragma once
#include <atomic>
#include <cstdint>
#include <cstring>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

namespace esphome::single_client_bridge {
struct Frame {
  unsigned epoch;
  uint32_t queued_us;
  uint16_t len;
  alignas(4) uint8_t bytes[1516];
};

struct Peaks {
  unsigned buffers, wait_us, tx_us;
};

inline void record_peak(std::atomic<unsigned> &peak, unsigned value) {
  auto previous = peak.load(std::memory_order_relaxed);
  while (previous < value && !peak.compare_exchange_weak(previous, value, std::memory_order_relaxed)) {
  }
}

// Each direction owns its pool and one sending task. No waiting or allocation
// in the driver callbacks. The current transmission retains its slot until
// the driver returns. The pool bounds both pending and in-flight frames.
template <unsigned N>
class TxPipe {
 public:
  bool init() {
    free_ = xQueueCreate(N, sizeof(Frame *));
    pending_ = xQueueCreate(N, sizeof(Frame *));
    if (!free_ || !pending_) return false;
    for (auto &item : pool_) {
      Frame *f = &item;
      if (xQueueSend(free_, &f, 0) != pdTRUE) return false;
    }
    return true;
  }
  bool push(const uint8_t *data, size_t n, unsigned epoch, uint32_t now) {
    Frame *f;
    if (n > 1514 || xQueueReceive(free_, &f, 0) != pdTRUE) return false;
    record_peak(buffers_, used_.fetch_add(1, std::memory_order_relaxed) + 1);
    f->epoch = epoch;
    f->queued_us = now;
    f->len = n;
    memcpy(f->bytes, data, n);
    if (xQueueSend(pending_, &f, 0) == pdTRUE) return true;
    release(f);
    return false;
  }
  Frame *pop() {
    Frame *f;
    return xQueueReceive(pending_, &f, portMAX_DELAY) == pdTRUE ? f : nullptr;
  }
  void complete(Frame *f, uint32_t start, uint32_t end) {
    record_peak(wait_, uint32_t(start - f->queued_us));
    record_peak(tx_, uint32_t(end - start));
    release(f);
  }
  void release(Frame *f) {
    used_.fetch_sub(1, std::memory_order_relaxed);
    xQueueSend(free_, &f, 0);
  }
  Peaks sample() { return {buffers_.exchange(used_.load()), wait_.exchange(0), tx_.exchange(0)}; }

 private:
  Frame pool_[N];
  QueueHandle_t free_{}, pending_{};
  std::atomic<unsigned> used_{}, buffers_{}, wait_{}, tx_{};
};
}  // namespace esphome::single_client_bridge
