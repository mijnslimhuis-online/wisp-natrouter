// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#ifdef WISP_STABLE_FIRST
#include <stdint.h>
#include <string.h>
#ifndef WISP_HOST_SIM
#include "esp_idf_version.h"
#if ESP_IDF_VERSION != ESP_IDF_VERSION_VAL(5, 5, 6)
#error "Experimental stable_pool_start requires ESP-IDF 5.5.6"
#endif
#endif
#ifdef __cplusplus
extern "C" {
#endif
/// C bridge for the TCP/IP task. Combine native occupancy with ARP owners and saved hints.
/// @param mac Borrowed six-byte client key.
/// @param occupied Native lease bitmap relative to WISP_STABLE_FIRST.
/// @param proposed Native host octet.
/// @param discover Allow fallback for OFFER or native ACK.
/// @param use_arp Consider unique ARP evidence for OFFER or NAK recovery only.
/// A REQUEST still has to match the selected host exactly in the C hook.
/// @return Host octet, or zero to decline allocation.
uint8_t wisp_pick_host(const uint8_t *mac, uint16_t occupied, uint8_t proposed, int discover, int use_arp);
#ifdef __cplusplus
}
#endif

// Only direct Ethernet requests. Refuse ambiguous, malformed or foreign
// requests. Return -1 to ignore, 0 for no preference, otherwise the host.
/// Parse @p n bytes from the borrowed DHCP payload @p wire without modifying the packet.
/// @param discover Expect DISCOVER when nonzero, otherwise REQUEST.
/// @return -1 to ignore, zero for no local preference, or the requested host octet.
static inline int wisp_requested(const uint8_t *wire, size_t n, int discover) {
  if (n < 244 || wire[0] != 1 || wire[1] != 1 || wire[2] != 6 ||
      (wire[28] & 1) || !memcmp(wire+28,"\0\0\0\0\0\0",6) ||
      memcmp(wire+24,"\0\0\0\0",4) || memcmp(wire+236,"\x63\x82\x53\x63",4)) return -1;
  const uint8_t *addr = wire + 12;
  int type = 0, requested = 0, sid = 0;
  for (size_t i = 240; i < n;) {
    unsigned code = wire[i++];
    if (code == 0) continue;
    if (code == 255) {
      if (type != (discover ? 1 : 3)) return -1;
      if (discover || !memcmp(addr,"\0\0\0\0",4)) return 0;
      return !memcmp(addr,"\xc0\xa8\x4d",3) ? addr[3] : 0;
    }
    if (i == n) return -1;
    unsigned len = wire[i++];
    if (len > n-i) return -1;
    if (code == 53) {
      if (type || len != 1) return -1;
      type = wire[i];
    } else if (code == 50) {
      if (requested++ || len != 4 || memcmp(wire+12,"\0\0\0\0",4)) return -1;
      addr = wire+i;
    } else if (code == 54) {
      if (sid++ || len != 4 || memcmp(wire+i,"\xc0\xa8\x4d\x01",4)) return -1;
    }
    i += len;
  }
  return -1;
}

// IDF 5.5.6 hook runs after parse_msg and before reply construction.
// occupied bit zero corresponds to WISP_STABLE_FIRST, not host zero.
// Native leases, ARP owners and other saved bindings all constrain the
// choice. An unobserved static device inside the pool cannot be excluded.
// Reuse the native sorted list and timer. IDF has already removed the
// tentative node on NAK. Recover only an exact REQUEST with saved or unique ARP evidence.
/// Rewrite the native reply state and lease list together. Depends on IDF parser-local symbols.
#define LWIP_HOOK_DHCPS_POST_STATE(msg, capacity, initial) ({ \
  int ws = (initial); \
  if (wisp_lan_server(dhcps) && (ws == DHCPS_STATE_OFFER || ws == DHCPS_STATE_ACK || ws == DHCPS_STATE_NAK)) { \
    int offer = ws == DHCPS_STATE_OFFER; \
    int req = wisp_requested((const uint8_t *)(msg), tlen, offer); \
    uint16_t occupied = 0; unsigned others = 0; list_node *mine = NULL; \
    for (list_node *it = dhcps->plist; it; it = it->pnext) { \
      struct dhcps_pool *row = (struct dhcps_pool *)it->pnode; \
      unsigned host = ((uint8_t *)&row->ip.addr)[3]; \
      if (!memcmp(row->mac, (msg)->chaddr, 6)) mine = it; \
      else { ++others; if (host >= WISP_STABLE_FIRST && host < WISP_STABLE_FIRST+16) occupied |= 1U << (host-WISP_STABLE_FIRST); } \
    } \
    unsigned original = ((uint8_t *)&dhcps->client_address.addr)[3]; \
    int chosen = req < 0 || others >= MAX_STATION_NUM ? 0 : \
      wisp_pick_host((msg)->chaddr, occupied, original, offer || ws == DHCPS_STATE_ACK, ws != DHCPS_STATE_ACK); \
    if (req < 0) ws = DHCPS_STATE_IDLE; \
    else if (!chosen || (!offer && chosen != req)) ws = offer ? DHCPS_STATE_IDLE : DHCPS_STATE_NAK; \
    else { \
      if (!mine) { \
        mine = (list_node *)mem_calloc(1, sizeof(list_node)); \
        if (mine) { \
          mine->pnode = mem_calloc(1, sizeof(struct dhcps_pool)); \
          if (!mine->pnode) { mem_free(mine); mine = NULL; } \
        } \
      } else node_remove_from_list(&dhcps->plist, mine); \
      if (!mine) ws = DHCPS_STATE_IDLE; \
      else { \
        struct dhcps_pool *row = (struct dhcps_pool *)mine->pnode; \
        IP4_ADDR(&row->ip,192,168,77,chosen); \
        memcpy(row->mac,(msg)->chaddr,6); \
        row->lease_timer = dhcps->dhcps_lease_time * DHCPS_LEASE_UNIT / DHCPS_COARSE_TIMER_SECS; \
        node_insert_to_list(&dhcps->plist,mine); \
        dhcps->client_address = row->ip; \
        ws = offer ? DHCPS_STATE_OFFER : DHCPS_STATE_ACK; \
      } \
    } \
    if (mine && (ws == DHCPS_STATE_IDLE || ws == DHCPS_STATE_NAK)) { \
      node_remove_from_list(&dhcps->plist,mine); mem_free(mine->pnode); mem_free(mine); \
    } \
  } \
  if (wisp_lan_server(dhcps) && ws == DHCPS_STATE_NAK) dhcps->client_address.addr = 0; \
  ws; \
})
#endif
