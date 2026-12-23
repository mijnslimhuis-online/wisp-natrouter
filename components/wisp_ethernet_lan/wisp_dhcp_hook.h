// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
/// @return Nonzero if the supplied native server is the WISP instance. Pass a live server.
int wisp_lan_server(const void *server);
#ifdef __cplusplus
}
#endif

// ESP-IDF 5.5.6 invokes this before the END marker. The ACK hook also
// runs on INFORM replies, which carry no lease. Leave those untouched.
/// Append option 58 (300 s) and 59 (600 s) only for eligible leases longer than 600 s.
/// @param options Writable options buffer including the four-byte cookie.
/// @param end Insertion cursor within that buffer before the END marker.
/// @param capacity Total buffer length in bytes, including space for END.
/// @return Advanced cursor or the original cursor when the append is skipped.
static inline uint8_t *wisp_timers(uint8_t *options, uint8_t *end, size_t capacity) {
  if (capacity < 17 || end < options + 4 || end > options + capacity - 13) return end;
  int lease = 0;
  for (uint8_t *p = options + 4; p < end;) {
    uint8_t code = *p++;
    if (!code) continue;
    if (code == 255 || code == 58 || code == 59 || p == end) return end;
    uint8_t len = *p++;
    if (end - p < len) return end;
    if (code == 51 && len == 4 &&
        (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]) > 600U)
      lease = 1;
    p += len;
  }
  if (!lease) return end;
  const uint8_t timers[] = {58,4,0,0,1,44,59,4,0,0,2,88};
  for (size_t i = 0; i < sizeof(timers); ++i) *end++ = timers[i];
  return end;
}

// IDF 5.5.6 names its outgoing dhcps_msg parameter m in all four call sites.
/// Restrict timer insertion to offers and acknowledgements from our Ethernet server.
#define LWIP_HOOK_DHCPS_POST_APPEND_OPTS(iface, srv, state, cursor) \
  do { if (((state) == DHCPOFFER || (state) == DHCPACK) && wisp_lan_server(srv)) \
    *(cursor) = wisp_timers(m->options, *(cursor), sizeof(m->options)); } while (0);

#ifdef WISP_STABLE_FIRST
#include "stable_pool.h"
#endif
