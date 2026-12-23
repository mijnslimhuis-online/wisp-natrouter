// SPDX-License-Identifier: GPL-3.0-only
#include "esphome/core/defines.h"
#ifdef USE_WISP_AP_RESERVATIONS
#include "ap_reservations.h"
#include "esphome/core/log.h"
#include "esphome/core/preferences.h"
#include <lwip/etharp.h>
#include <mutex>

namespace esphome::wisp_port_forwarding::ap_pool {
static constexpr uint32_t FIRST = WISP_AP_FIRST;
static Table table;
static std::mutex guard;
static ESPPreferenceObject pref;
static uint16_t revision;

void setup() {
  // A separate preference namespace keeps wired reservations independent.
  pref = global_preferences->make_preference<Table>(0x57415031U, true);
  Table saved{};
  if (!pref.load(&saved) || !saved.valid_for(FIRST)) saved = Table{FIRST};
  {
    std::lock_guard<std::mutex> lock(guard);
    table = saved;
  }
  ESP_LOGI("wisp.ap", "DHCP reservations %s - %s", address(FIRST).c_str(), address(FIRST+COUNT-1).c_str());
}

// Main loop is the only writer. DHCP reads under guard without flash I/O.
const char *edit(const std::string &action, const std::string &mac, const std::string &ip,
                 const std::string &label, uint32_t expected) {
  if (expected != revision) return "Reservations changed. Refresh and retry";
  Table next = table;
  if (const char *err = next.change(action, mac, ip, label)) return err;
  if (!std::memcmp(&next, &table, sizeof(next))) return "Reservation unchanged";
  if (!pref.save(&next) || !global_preferences->sync()) return "Reservation storage failed";
  {
    std::lock_guard<std::mutex> lock(guard);
    table = next;
  }
  ++revision;
  return action == "unreserve" ? "Reservation removed" : "Reservation saved for next DHCP exchange";
}

void append(std::string &json) {
  char line[180];
  std::snprintf(line, sizeof(line),
                ",\"pool_start\":\"%s\",\"pool_end\":\"%s\",\"reservation_revision\":%u,"
                "\"reservation_editable\":true,\"reservations\":[",
                address(FIRST).c_str(), address(FIRST+COUNT-1).c_str(), unsigned(revision));
  json += line;
  bool comma = false;
  for (unsigned i = 0; i < COUNT; ++i) {
    const auto &row = table.rows[i];
    if (row.empty()) continue;
    const auto *m = row.mac;
    std::snprintf(line, sizeof(line),
                  "%s{\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"ip\":\"%s\",\"hostname\":\"%s\",\"yaml\":false}",
                  comma ? "," : "", m[0], m[1], m[2], m[3], m[4], m[5], address(FIRST+i).c_str(), row.label);
    json += line;
    comma = true;
  }
  json += ']';
}

extern "C" uint32_t wisp_ap_pick(void *iface, uint32_t server, uint32_t first, uint32_t last,
                                  const uint8_t *mac, uint16_t used, uint32_t proposed) {
  if (server != FIRST - 99) return proposed;
  if (first != FIRST || last != FIRST + COUNT - 1) return proposed;
  // Called on the lwIP thread. Never assign a slot with a visible different owner.
  for (int i = 0; i < ARP_TABLE_SIZE; ++i) {
    ip4_addr_t *ip = nullptr;
    netif *owner = nullptr;
    eth_addr *hw = nullptr;
    if (!etharp_get_entry(i, &ip, &owner, &hw) || owner != iface || !ip || !hw) continue;
    const uint32_t slot = ntohl(ip->addr) - first;
    if (slot < COUNT && std::memcmp(hw->addr, mac, 6)) used |= 1U << slot;
  }
  std::lock_guard<std::mutex> lock(guard);
  if (!table.first) return 0;
  return table.pick(mac, used, proposed);
}
}  // namespace esphome::wisp_port_forwarding::ap_pool
#endif
