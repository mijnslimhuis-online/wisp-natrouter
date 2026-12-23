// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <stdint.h>
#include <string.h>
#ifndef WISP_HOST_SIM
#include "esp_idf_version.h"
#if ESP_IDF_VERSION != ESP_IDF_VERSION_VAL(5, 5, 6)
#error "WISP AP reservations require ESP-IDF 5.5.6. Set web_reservations: false to disable."
#endif
#endif
#ifdef __cplusplus
extern "C" {
#endif
// All address arguments use host byte order. Zero means no eligible lease.
uint32_t wisp_ap_pick(void *iface, uint32_t server, uint32_t first, uint32_t last,
                      const uint8_t *mac, uint16_t occupied, uint32_t proposed);
#ifdef __cplusplus
}
#endif

// IDF owns allocation, expiry, declines, releases and DHCP option parsing.
// Change only a native OFFER. An ACK for an obsolete address must instead
// become a NAK so that the client restarts discovery for the new address.
#define LWIP_HOOK_DHCPS_POST_STATE(msg, capacity, initial) ({ \
  int ws = (initial); \
  if (ws == DHCPS_STATE_OFFER || ws == DHCPS_STATE_ACK) { \
    uint32_t first = ntohl(dhcps->dhcps_poll.start_ip.addr); \
    uint32_t proposed = ntohl(dhcps->client_address.addr); \
    uint16_t used = 0; list_node *mine = NULL; \
    for (list_node *it = dhcps->plist; it; it = it->pnext) { \
      struct dhcps_pool *row = (struct dhcps_pool *)it->pnode; \
      uint32_t index = ntohl(row->ip.addr) - first; \
      if (!memcmp(row->mac, (msg)->chaddr, 6)) mine = it; \
      else if (index < 11) used |= (uint16_t)(1U << index); \
    } \
    uint32_t chosen = mine ? wisp_ap_pick(dhcps->dhcps_netif, ntohl(dhcps->server_address.addr), \
        first, ntohl(dhcps->dhcps_poll.end_ip.addr), (msg)->chaddr, used, proposed) : 0; \
    if (!chosen || chosen != proposed) { \
      if (mine) node_remove_from_list(&dhcps->plist, mine); \
      if (mine && chosen && ws == DHCPS_STATE_OFFER) { \
        struct dhcps_pool *row = (struct dhcps_pool *)mine->pnode; \
        row->ip.addr = htonl(chosen); \
        node_insert_to_list(&dhcps->plist, mine); \
        dhcps->client_address = row->ip; \
      } else { \
        if (mine) { mem_free(mine->pnode); mem_free(mine); } \
        dhcps->client_address.addr = 0; \
        ws = ws == DHCPS_STATE_OFFER ? DHCPS_STATE_IDLE : DHCPS_STATE_NAK; \
      } \
    } \
  } \
  ws; \
})
