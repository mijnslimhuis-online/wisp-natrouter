#include "wisp_port_forwarding.h"
#include "wisp_route.h"
#ifdef USE_WISP_AP_RESERVATIONS
#include "ap_reservations.h"
#endif
#include "esphome/core/log.h"
#ifdef USE_WISP_WEB
#include "wisp_web.h"
#endif

#include <cstdio>
#include <cstring>
#include <esp_event.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include <esp_netif.h>
#include <esp_wifi.h>
#if defined(USE_WISP_ETH_WAN) || defined(USE_WISP_ETH_LAN)
#include <esp_eth.h>
#ifdef USE_WISP_ETH_LAN
#include "esphome/components/wisp_ethernet_lan/wisp_ethernet_lan.h"
#endif
#endif
#ifdef USE_WISP_ETH_WAN
#include "esphome/components/wifi/wifi_component.h"
#endif
#include <esp_err.h>
#include <esp_netif_net_stack.h>
#include <lwip/ip4_addr.h>
#include <lwip/etharp.h>
#include <lwip/lwip_napt.h>
#include <lwip/netif.h>
#include <lwip/tcpip.h>

namespace esphome::wisp_port_forwarding {

static const char *const TAG = "wisp_port_forwarding";

void WispAPSwitch::setup_control() {
  // Restore the requested state using ESPHome's standard switch preferences.
  this->restore(true);
}

void WispAPSwitch::write_state(bool state) {
  this->requested_ = state;
  this->reconcile();
}

void WispAPSwitch::reconcile() {
#ifdef USE_WISP_ETH_WAN
  // Only the AP uses the radio. Let ESPHome own initialization, DNS and NAPT.
  auto *radio = wifi::global_wifi_component;
  if (!radio) return;
  if (requested_ && radio->is_disabled()) radio->enable();
  if (!requested_ && !radio->is_disabled()) radio->disable();
  auto *ap = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  actual_ap_up_ = ap && esp_netif_is_netif_up(ap);
#else
  wifi_mode_t mode;
  if (esp_wifi_get_mode(&mode) != ESP_OK)
    return;

  // Never start WiFi ourselves or change an AP-only or disabled radio.
  // ESPHome owns the station lifecycle and the initial WISP configuration.
  if (mode != WIFI_MODE_STA && mode != WIFI_MODE_APSTA) {
    actual_ap_up_ = false;
    return;
  }

  bool active = mode == WIFI_MODE_APSTA;
  if (!this->ap_initialized_) {
    auto *ap = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
    // Wait for ESPHome to configure and start the AP at least once.
    // Starting it earlier could expose an unconfigured access point.
    if (!active || !ap || !esp_netif_is_netif_up(ap)) {
      return;
    }
    this->ap_initialized_ = true;
  }

  if (active != this->requested_) {
    const esp_err_t result = esp_wifi_set_mode(
        this->requested_ ? WIFI_MODE_APSTA : WIFI_MODE_STA);
    if (result != ESP_OK) {
      ESP_LOGW(TAG, "Could not change AP mode: %s", esp_err_to_name(result));
      // Continue to report the actual interface state below.
    } else {
      active = this->requested_;
      ESP_LOGI(TAG, "WISP access point %s", active ? "enabled" : "disabled");
    }
  }
  // Driver mode is a request, not proof that the AP interface is running.
  // Keep the switch as the requested setting to avoid persisting a transient failure.
  auto *ap = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  actual_ap_up_ = active && ap && esp_netif_is_netif_up(ap);
#endif
  const bool mismatch = requested_ != actual_ap_up_;
  if (mismatch && !mismatch_reported_)
    ESP_LOGW(TAG, "WISP AP requested=%d, interface up=%d", requested_, actual_ap_up_);
  mismatch_reported_ = mismatch;
  this->publish_state(requested_);
}

bool WispPortForwarding::is_reserved_(uint8_t protocol, uint16_t port) const {
  const uint32_t key = (uint32_t(protocol) << 16) | port;
  for (auto reserved : reserved_ports_)
    if (reserved == key) return true;
  return false;
}

void WispPortForwarding::add_rule(uint8_t protocol, uint16_t external_port,
                                  const char *internal_ip, uint16_t internal_port) {
  ip4_addr_t address{};
  if (!ip4addr_aton(internal_ip, &address))
    return;  // YAML validation normally prevents this.
  this->rules_.push_back({protocol, external_port, address.addr, internal_port, false});
}

void WispPortForwarding::add_mac_rule(uint8_t protocol, uint16_t external_port,
                                     const char *mac, uint16_t internal_port) {
  Rule rule{protocol, external_port, 0, internal_port};
  unsigned bytes[6];
  if (std::sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x", &bytes[0], &bytes[1],
                  &bytes[2], &bytes[3], &bytes[4], &bytes[5]) != 6)
    return;
  for (int i = 0; i < 6; ++i)
    rule.mac[i] = static_cast<uint8_t>(bytes[i]);
  rule.mac_bound = true;
  this->rules_.push_back(rule);
}

#ifdef USE_WISP_ETH_LAN
/// Format the first two distinct usable hosts outside the TCP/IP callback.
static void format_pair(uint32_t a, uint32_t b, char (&out)[33]) {
  ip4_addr_t ip{};
  char x[16], y[16];
  ip.addr = a;
  ip4addr_ntoa_r(&ip, x, sizeof(x));
  ip.addr = b;
  ip4addr_ntoa_r(&ip, y, sizeof(y));
  std::snprintf(out, sizeof(out), "%s, %s", x, y);
}
#endif

void WispPortForwarding::capture_arp_(void *arg) {
  auto *self = static_cast<WispPortForwarding *>(arg);
  self->arp_count_ = 0;
#ifdef USE_WISP_ETH_LAN
  auto *handle = esp_netif_get_handle_from_ifkey("ETH_DEF");
#else
  auto *handle = self->downstream_handle_.load();
#endif
  auto *ap = handle ? static_cast<struct netif *>(esp_netif_get_netif_impl(handle)) : nullptr;
  // Only inspect stable entries on the downstream interface, on the TCP/IP thread.
  if (ap && netif_is_up(ap) && netif_is_link_up(ap)) {
    const uint32_t gateway = netif_ip4_addr(ap)->addr;
    const uint32_t mask = netif_ip4_netmask(ap)->addr;
    for (size_t i = 0; i < ARP_TABLE_SIZE && self->arp_count_ < ARP_CAPACITY; ++i) {
      ip4_addr_t *ip = nullptr;
      struct netif *iface = nullptr;
      struct eth_addr *mac = nullptr;
      if (!etharp_get_entry(i, &ip, &iface, &mac) || iface != ap || !ip || !mac) continue;
#ifdef USE_WISP_LEASE_CACHE
      if (wisp_ethernet_lan::superseded(ap, mac->addr, ip->addr)) continue;
#endif
      if (!lan_host(ip->addr, gateway, mask)) continue;
      auto &entry = self->arp_entries_[self->arp_count_++];
      std::memcpy(entry.mac, mac->addr, 6);
      entry.ip = ip->addr;
    }
  }
  self->arp_ready_.store(true);
  self->arp_pending_.store(false);
}

#ifdef USE_WISP_LEASE_CACHE
/// Report successful enqueue separately from actual mapping or ARP recovery.
template<uint32_t BaseMs>
static void log_recovery(const char *producer, wisp_ethernet_lan::QueueBackoff<BaseMs> &queue) {
  if (!queue.streak) return;
  const auto count = queue.streak;
  const auto elapsed = queue.recover(millis());
  ESP_LOGI(TAG, "%s enqueue recovered failures=%u elapsed_ms=%u max_streak=%u max_recovery_ms=%u",
           producer, unsigned(count), unsigned(elapsed), unsigned(queue.peak_streak), unsigned(queue.peak_recovery_ms));
}

#ifdef WISP_STABLE_FIRST
/// Only a stable, known DHCP range lets us classify out-of-pool addresses.
/// The Ethernet LAN component fixes the subnet to 192.168.77.0/24.
static bool manual_host(uint8_t host) {
  return host > 1 && host < 255 && (host < WISP_STABLE_FIRST || host >= WISP_STABLE_FIRST + 16);
}

void WispPortForwarding::load_manual_() {
  using namespace wisp_ethernet_lan;
  static_assert(SLOTS <= 16);
  manual_pref_ = global_preferences->make_preference<Record>(0x574D4131U);
  Record disk{};
  if (manual_pref_.load(&disk) && disk.valid()) {
    manual_saved_ = disk.table;
    for (unsigned i = 0; i < SLOTS; ++i) {
      const auto &b = manual_saved_.rows[i];
      if (!manual_host(b.host)) continue;
      for (auto &r : rules_) {
        if (r.enabled && !r.deleted && r.mac_bound && b.matches(r.mac)) {
          r.manual_host_hint = b.host;
        }
      }
    }
  }
  ESP_LOGI(TAG, "E11.13 manual hints loaded=%u", manual_saved_.count());
}

void WispPortForwarding::checkpoint_manual_() {
  using namespace wisp_ethernet_lan;
  Record disk{};
  unsigned count = 0;
  {
    std::unique_lock<std::mutex> lock(rules_mutex_, std::try_to_lock);
    if (!lock.owns_lock()) return;
    for (const auto &r : rules_) {
      if (count == SLOTS) break;
      if (!r.enabled || r.deleted || !r.mac_bound || r.lease) continue;
      Binding b{};
      std::memcpy(b.mac, r.mac, 6);
      b.host = r.manual_host_hint;
      if (!manual_host(b.host) || !b.valid()) continue;
      bool duplicate = false;
      for (unsigned i = 0; i < count; ++i)
        duplicate |= disk.table.rows[i].matches(b.mac) || disk.table.rows[i].host == b.host;
      if (!duplicate) disk.table.rows[count++] = b;
    }
    if (disk.table == manual_saved_) return;
  }
  disk.checksum = disk.digest();
  // Keep flash access outside the TCP/IP task and outside the rule lock.
  if (!manual_pref_.save(&disk) || !global_preferences->sync()) {
    ESP_LOGW(TAG, "E11.13 manual hint checkpoint failed");
    return;
  }
  {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    manual_saved_ = disk.table;
  }
  ESP_LOGI(TAG, "E11.13 manual hints saved=%u", count);
}

void WispPortForwarding::on_safe_shutdown() { checkpoint_manual_(); }
#endif

void WispPortForwarding::loop() {
  // Disable before consuming so a concurrent wake cannot be lost. A busy
  // callback or a late ARP reply is covered by the existing timed checks.
  disable_loop();
  if (!renewal_pending_.load()) return;
  // A wake can precede both the reply and the end of the triggering callback.
  // Allow one short response window without blocking either task.
  set_timeout("renewal_check", 15, [this]() {
    renewal_ticks_ = 10;
    renewal_pending_.store(false);
    if (!reconcile_pending_.load()) reconcile_();
  });
}

void WispPortForwarding::request_snapshot_() {
  if (arp_pending_.exchange(true)) return;
  arp_ready_.store(false);
  const auto rc = tcpip_try_callback(&WispPortForwarding::capture_arp_, this);
  if (rc == ERR_OK) {
    snapshot_retries_ = 0;
    log_recovery("ARP", inventory_queue_);
    return;
  }
  arp_pending_.store(false);
#ifdef USE_WISP_PERFORMANCE
  ++arp_failed_;
#endif
  inventory_queue_.reject(millis());
  ++snapshot_errors_;
  ESP_LOGW(TAG, "E11.13 ARP snapshot queue error=%d failures=%u retries_left=%u streak=%u retry_ms=%u at_ms=%u",
           int(rc), unsigned(snapshot_errors_), unsigned(snapshot_retries_),
           unsigned(inventory_queue_.streak), unsigned(inventory_queue_.delay_ms()), unsigned(inventory_queue_.last_ms));
}

// Main loop only. Coalesce events and check live ownership on the TCP/IP
// thread. A 100 ms scheduler tick is not a permanent 10 Hz network poll.
void WispPortForwarding::fast_poll_() {
  // A scheduler tick may follow a failed enqueue by only a few milliseconds.
  // Space the two retries from the actual failure, including across uptime wrap.
  if (snapshot_retries_ && inventory_queue_.ready(millis())) {
    --snapshot_retries_;
    request_snapshot_();
  }
  // Give an ARP reply one scheduler tick before the first extra check.
  // Continuous events cannot postpone an already scheduled check.
  if (wisp_ethernet_lan::take_arp_event() && fast_ticks_ == 0) fast_ticks_ = 9;
  const auto tick = fast_ticks_ ? fast_ticks_-- : 0;
  // Fold a due retry and a probe follow-up into one live check. After two
  // rejected retries the regular timer owns recovery via network_dirty_.
  const bool retry = mapping_queue_.streak && mapping_queue_.streak <= 2 && mapping_queue_.ready(millis());
  // Use the existing 100 ms scheduler. Merge coincident work. The first
  // tick can be immediate, so leave a tick before the first timed follow-up.
  if (renewal_ticks_ && !reconcile_pending_.load() && !renewal_active_.load()) renewal_ticks_ = 0;
  const auto phase = renewal_ticks_ ? renewal_ticks_-- : 0;
  const bool renewal = phase == 9 || phase == 8 || phase == 7 || phase == 5 || phase == 2;
  if ((renewal || retry || tick == 8 || tick == 6 || tick == 1) && !reconcile_pending_.load())
    reconcile_();
}
#endif

void WispPortForwarding::refresh_targets_() {
#ifdef USE_WISP_ETH_LAN
  // Ethernet has no association list. Only use observed LAN neighbors.
  // Never infer presence from the link or from an unexpired lease alone.
  if (arp_pending_.load()) return;
#ifdef USE_WISP_LEASE_CACHE
  // The UI retains the last complete sample on queue failure. An actual
  // empty sample still clears the list. Rules never use this UI copy.
  if (!arp_ready_.load()) {
    if (snapshot_retries_ || !inventory_queue_.ready(millis())) return;
    snapshot_retries_ = 2;
    request_snapshot_();
    return;
  }
#endif
  clients_.clear();
  client_sources_.clear();
  // Fold each row into the first matching client. A second distinct IP
  // makes this MAC ambiguous for the whole snapshot, even after a repeat.
  if (arp_ready_.load()) {
    for (size_t j = 0; j < arp_count_; ++j) {
      const auto &entry = arp_entries_[j];
      size_t i = 0;
      while (i < clients_.size() && std::memcmp(clients_[i].mac, entry.mac, 6) != 0) ++i;
      if (i == clients_.size()) {
        esp_netif_pair_mac_ip_t client{};
        std::memcpy(client.mac, entry.mac, 6);
        client.ip.addr = entry.ip;
        clients_.push_back(client);
        client_sources_.push_back(2);
      } else if (clients_[i].ip.addr != entry.ip) {
        clients_[i].ip.addr = 0;
        client_sources_[i] = 3;
      }
    }
  }
#else
  // Resolve only currently associated stations. A stale DHCP lease alone
  // must never keep a MAC-bound forwarding rule active.
  wifi_sta_list_t stations{};
  auto *ap = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  const bool ready = ap && esp_wifi_ap_get_sta_list(&stations) == ESP_OK;
  // One DHCP query for all associated stations; reuse the result for diagnostics.
  clients_.clear();
  if (ready && stations.num > 0) {
    clients_.resize(stations.num);
    for (int i = 0; i < stations.num; ++i)
      for (int j = 0; j < 6; ++j)
        clients_[i].mac[j] = stations.sta[i].mac[j];
#ifdef USE_WISP_PERFORMANCE
    const uint32_t started = millis();
#endif
    const auto result = esp_netif_dhcps_get_clients_by_mac(ap, stations.num, clients_.data());
#ifdef USE_WISP_PERFORMANCE
    dhcp_duration_ = millis() - started;

    if (dhcp_duration_ > dhcp_max_) dhcp_max_ = dhcp_duration_;
#endif
#ifdef USE_WISP_PERFORMANCE
    if (dhcp_duration_ > 100)
      ESP_LOGW(TAG, "DHCP client lookup took %u ms", static_cast<unsigned>(dhcp_duration_));
#endif
    if (result != ESP_OK)
      for (auto &client : clients_)
        client.ip.addr = 0;
  }
  // WiFi starts from the association list, so it still needs an ARP lookup
  // for stations without a usable DHCP result.
  // DHCP wins; multiple distinct ARP addresses are deliberately not guessed.
  client_sources_.assign(clients_.size(), 0);
  const bool snapshot_available = !arp_pending_.load() && arp_ready_.load();
  for (size_t i = 0; i < clients_.size(); ++i) {
    auto &client = clients_[i];
    if (client.ip.addr) { client_sources_[i] = 1; continue; }
    if (!snapshot_available) continue;
    uint32_t found = 0;
    bool ambiguous = false;
    for (size_t j = 0; j < arp_count_; ++j) {
      const auto &entry = arp_entries_[j];
      if (std::memcmp(client.mac, entry.mac, 6) != 0) continue;
      if (found && found != entry.ip) ambiguous = true;
      found = entry.ip;
    }
    if (ambiguous) client_sources_[i] = 3;
    else if (found) { client.ip.addr = found; client_sources_[i] = 2; }
  }
#endif  // USE_WISP_ETH_LAN
#ifdef USE_WISP_LEASE_CACHE
  snapshot_retries_ = 2;
  request_snapshot_();
#else
  // DHCP-only clients do not need an ARP scan. Keep the fallback for unknown IPs.
#ifdef USE_WISP_ETH_LAN
  const bool needs_arp = true;
#else
  bool needs_arp = false;
  for (auto source : client_sources_) needs_arp |= source != 1;
#endif
  if (needs_arp && !arp_pending_.exchange(true)) {
    arp_ready_.store(false);
    if (tcpip_try_callback(&WispPortForwarding::capture_arp_, this) != ERR_OK) {
#ifdef USE_WISP_PERFORMANCE
      ++arp_failed_;
#endif
      arp_pending_.store(false);
    }
  }
  if (!needs_arp && !arp_pending_.load()) arp_ready_.store(false);
  std::unique_lock<std::mutex> lock(rules_mutex_, std::try_to_lock);
  if (!lock.owns_lock())
    return;
  for (auto &rule : this->rules_) {
    if (!rule.mac_bound)
      continue;
    uint32_t resolved_ip = 0;
    for (const auto &client : clients_) {
      bool match = true;
      for (int j = 0; j < 6; ++j)
        match &= rule.mac[j] == client.mac[j];
      if (match) {
        resolved_ip = client.ip.addr;
        break;
      }
    }
    if (rule.internal_ip != resolved_ip) {
      rule.internal_ip = resolved_ip;
      // Do not display a newly resolved IP as an already installed mapping.
      const uint32_t bit = uint32_t{1} << (&rule - rules_.data());
      set_status_snapshot_(active_mask_ & ~bit, conflict_mask_ & ~bit);
      rule.reason = "PENDING";
      rule.report = false;
      rule.changed_ms = 0;
      network_dirty_.store(true);
      diagnostics_dirty_.store(true);
    }
  }
#endif
}

// Runtime edits are serialized with the TCP/IP reconciliation callback.
// Deleted entries remain until their owned mapping has been removed.
bool WispPortForwarding::update_dynamic(uint8_t protocol, uint16_t external_port,
                                       const std::string &target, uint16_t internal_port,
                                       bool enabled) {
  validation_error_ = "Invalid protocol, port or destination";
  if (!restoring_ && is_reserved_(protocol, external_port)) {
    validation_error_ = "External port reserved by a local service";
    return false;
  }
  if (!dynamic_enabled_ || (protocol != 6 && protocol != 17) || !external_port || !internal_port)
    return false;
  Rule candidate{protocol, external_port, 0, internal_port};
  candidate.dynamic = true;
  candidate.enabled = enabled;
  ip4_addr_t ip{};
  unsigned bytes[6];
  char tail;
  if (ip4addr_aton(target.c_str(), &ip) && ip.addr && ip.addr != 0xffffffffU) {
    candidate.internal_ip = ip.addr;
  } else if (std::sscanf(target.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x%c",
                         &bytes[0], &bytes[1], &bytes[2], &bytes[3], &bytes[4], &bytes[5], &tail) == 6) {
    if (bytes[0] & 1)
      return false;
    candidate.mac_bound = true;
    for (int i = 0; i < 6; ++i)
      candidate.mac[i] = bytes[i];
  } else {
    return false;
  }
  std::lock_guard<std::mutex> lock(rules_mutex_);
  Rule *existing = nullptr;
  for (auto &rule : rules_) {
    if (rule.protocol != protocol)
      continue;
    if (rule.external_port == external_port) {
      if (!rule.dynamic) {
        validation_error_ = "External port belongs to a static rule";
        return false;
      }
      existing = &rule;
    } else if (!rule.deleted && rule.internal_port == internal_port &&
               rule.mac_bound == candidate.mac_bound) {
      bool same = rule.internal_ip == candidate.internal_ip;
      if (rule.mac_bound) {
        same = true;
        for (int i = 0; i < 6; ++i)
          same &= rule.mac[i] == candidate.mac[i];
      }
      if (same) {
        validation_error_ = "Destination already configured for this protocol; lwIP supports only one external port per internal endpoint";
        return false;
      }
    }
  }
  if (existing) {
    // Preserve ownership until lwIP has removed the previous target.
    candidate.owned = existing->owned;
    candidate.installed_ip = existing->installed_ip;
    candidate.installed_port = existing->installed_port;
    const uint32_t bit = uint32_t{1} << (existing - rules_.data());
    set_status_snapshot_(active_mask_ & ~bit, conflict_mask_ & ~bit);
    *existing = candidate;
  } else {
    if (rules_.size() >= 32) {
      validation_error_ = "Forwarding table is full";
      return false;
    }
    rules_.push_back(candidate);
  }
  preferences_dirty_ = restore_dynamic_;
  network_dirty_.store(true);
  diagnostics_dirty_.store(true);
  return true;
}

bool WispPortForwarding::delete_dynamic(uint8_t protocol, uint16_t external_port) {
  std::lock_guard<std::mutex> lock(rules_mutex_);
  for (auto &rule : rules_) {
    if (rule.dynamic && rule.protocol == protocol && rule.external_port == external_port) {
      rule.deleted = true;
      preferences_dirty_ = restore_dynamic_;
      network_dirty_.store(true);
      diagnostics_dirty_.store(true);
      return true;
    }
  }
  return false;
}

void WispPortForwarding::save_dynamic_() {
  if (!restore_dynamic_)
    return;
  StoredRules data{};
  data.version = 1;
  {
  std::lock_guard<std::mutex> lock(rules_mutex_);
  for (const auto &rule : rules_) {
    if (!rule.dynamic || rule.deleted)
      continue;
    auto &entry = data.rules[data.count++];
    entry.ip = rule.mac_bound ? 0 : rule.internal_ip;
    entry.external_port = rule.external_port;
    entry.internal_port = rule.internal_port;
    entry.protocol = rule.protocol;
    entry.flags = (rule.mac_bound ? 1 : 0) | (rule.enabled ? 2 : 0);
    for (int i = 0; i < 6; ++i)
      entry.mac[i] = rule.mac[i];
  }
  }
  if (!dynamic_pref_.save(&data))
    ESP_LOGW(TAG, "Could not save dynamic rules");
}

void WispPortForwarding::load_dynamic_() {
  if (!dynamic_enabled_ || !restore_dynamic_)
    return;
  dynamic_pref_ = global_preferences->make_preference<StoredRules>(0x57495350U);
  StoredRules data{};
  if (!dynamic_pref_.load(&data) || data.version != 1 || data.count > 32)
    return;
  // Suppress writes during restore; static YAML always takes precedence.
  restore_dynamic_ = false;
  restoring_ = true;
  for (uint32_t i = 0; i < data.count; ++i) {
    const auto &entry = data.rules[i];
    char target[24];
    if (entry.flags & 1) {
      std::snprintf(target, sizeof(target), "%02X:%02X:%02X:%02X:%02X:%02X",
                    entry.mac[0], entry.mac[1], entry.mac[2], entry.mac[3], entry.mac[4], entry.mac[5]);
    } else {
      ip4_addr_t ip{};
      ip.addr = entry.ip;
      ip4addr_ntoa_r(&ip, target, sizeof(target));
    }
    update_dynamic(entry.protocol, entry.external_port, target, entry.internal_port, entry.flags & 2);
  }
  restoring_ = false;
  restore_dynamic_ = true;
}

void WispPortForwarding::refresh_interfaces_() {
#ifdef USE_WISP_ETH_WAN
  constexpr auto upstream = "ETH_DEF";
#else
  constexpr auto upstream = "WIFI_STA_DEF";
#endif
#ifdef USE_WISP_ETH_LAN
  constexpr auto downstream = "ETH_DEF";
#else
  constexpr auto downstream = "WIFI_AP_DEF";
#endif
  auto *wan = esp_netif_get_handle_from_ifkey(upstream);
  auto *lan = esp_netif_get_handle_from_ifkey(downstream);
  if (upstream_handle_.exchange(wan) != wan) network_dirty_.store(true);
  if (downstream_handle_.exchange(lan) != lan) network_dirty_.store(true);
}

void WispPortForwarding::setup() {
#ifdef USE_WISP_AP_RESERVATIONS
  ap_pool::setup();
#endif
  // Reuse inventory storage across polls, including association changes.
#ifdef USE_WISP_ETH_LAN
  constexpr size_t station_capacity = ARP_CAPACITY;
#else
  constexpr size_t station_capacity = sizeof(((wifi_sta_list_t *) nullptr)->sta) / sizeof(((wifi_sta_list_t *) nullptr)->sta[0]);
#endif
  clients_.reserve(station_capacity);
  client_sources_.reserve(station_capacity);
  previous_clients_.reserve(station_capacity);
  previous_sources_.reserve(station_capacity);
#ifndef USE_WISP_ETH_LAN
  refresh_interfaces_();
#endif
  // Event callbacks only mark work pending; never touch rules or preferences.
  auto event = [](void *arg, esp_event_base_t, int32_t, void *) {
    static_cast<WispPortForwarding *>(arg)->network_dirty_.store(true);
  };
  if (esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, event, this) != ESP_OK ||
#if defined(USE_WISP_ETH_WAN) || defined(USE_WISP_ETH_LAN)
      esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, event, this) != ESP_OK ||
#endif
      esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, event, this) != ESP_OK) {
    ESP_LOGW(TAG, "Network event registration failed; using periodic reconciliation");
    reconciliation_interval_ = 1000;
  }
  load_dynamic_();
#if defined(USE_WISP_LEASE_CACHE) && defined(WISP_STABLE_FIRST)
  load_manual_();
  set_interval("manual_hints", wisp_ethernet_lan::CHECKPOINT_MS, [this]() { checkpoint_manual_(); });
#endif
#ifdef USE_WISP_PERFORMANCE
  {
    set_interval("performance", 60000, [this]() {
      // Share a single set of heap readings between serial and web output.
      const unsigned free_bytes = heap_caps_get_free_size(MALLOC_CAP_8BIT);
      const unsigned low_water = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
      const unsigned largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
      const unsigned count = reconcile_count_.load();
      ESP_LOGI(TAG, "Heap free=%u minimum=%u largest=%u; DHCP=%u ms; reconcile=%u us count=%u",
               free_bytes, low_water, largest, unsigned(dhcp_duration_), unsigned(reconcile_duration_.load()), count);
#ifdef USE_WISP_WEB
      char metrics[512];
      std::snprintf(metrics, sizeof(metrics), "{\"heap_free\":%u,\"heap_min\":%u,\"heap_largest\":%u,\"dhcp_max_ms\":%u,\"reconcile_max_us\":%u,\"reconcile_count\":%u,\"skipped\":%u,\"queue_failed\":%u,\"arp_failed\":%u,\"json_count\":%u,\"json_max_us\":%u,\"uptime_s\":%u,\"reset_reason\":%u}",
        free_bytes, low_water, largest, (unsigned) dhcp_max_, (unsigned) reconcile_max_.load(), count, (unsigned) reconcile_skipped_.load(), (unsigned) reconcile_failed_.load(), (unsigned) arp_failed_, (unsigned) json_count_, (unsigned) json_max_, (unsigned)(millis()/1000), (unsigned)esp_reset_reason());
      performance_json_ = metrics;
#ifdef USE_WISP_ETH_LAN
      const auto t = wisp_ethernet_lan::lan_timing();
      std::snprintf(metrics, sizeof(metrics),
                    ",\"lan_poll_us\":%u,\"lan_wait_us\":%u,\"lan_work_us\":%u,\"lan_busy\":%u,\"lan_failed\":%u}",
                    unsigned(t.poll_us), unsigned(t.wait_us), unsigned(t.work_us), unsigned(t.busy), unsigned(t.failed));
      performance_json_.pop_back();  // Replace the closing brace with LAN diagnostics.
      performance_json_ += metrics;
#endif
      web_dirty_ = true;
#endif  // USE_WISP_WEB
    });
  }
#endif
#ifdef USE_WISP_WEB
  if (web_enabled_) register_wisp_web(this);
#endif
  // Reconcile rather than relying on event ordering: ESPHome enables NAPT
  // asynchronously after AP_START. This also handles AP restarts and DHCP changes.
  if (this->ap_switch_ != nullptr)
    this->ap_switch_->setup_control();
#ifdef USE_WISP_LEASE_CACHE
  this->set_interval("arp_fast", 100, [this]() { fast_poll_(); });
#endif
  this->set_interval("clients", client_interval_, [this]() {
    this->refresh_targets_();
    this->publish_clients_();
    // Compare fields, not struct padding; retain capacity between polls.
    bool changed = clients_.size() != previous_clients_.size() || client_sources_ != previous_sources_;
    if (!changed) {
      for (size_t i = 0; i < clients_.size(); ++i)
        if (clients_[i].ip.addr != previous_clients_[i].ip.addr ||
            std::memcmp(clients_[i].mac, previous_clients_[i].mac, 6) != 0) { changed = true; break; }
    }
    if (changed) {
#ifdef USE_WISP_LEASE_CACHE
      network_dirty_.store(true);
#endif
      previous_clients_ = clients_;
      previous_sources_ = client_sources_;
      web_dirty_ = true;
    }
  });
  this->set_interval("reconcile", 1000, [this]() {
#ifndef USE_WISP_ETH_LAN
    if (network_dirty_.load() || !upstream_handle_.load() || !downstream_handle_.load())
      refresh_interfaces_();
#endif
    // Reapply the requested AP mode if the native WiFi state machine changes it.
    if (this->ap_switch_ != nullptr)
      this->ap_switch_->reconcile();
    if (ap_switch_ && (ap_reported_ != ap_switch_->actual_ap_up() || ap_requested_reported_ != ap_switch_->requested_ap_up())) {
      ap_reported_ = ap_switch_->actual_ap_up();
      ap_requested_reported_ = ap_switch_->requested_ap_up();
      web_dirty_ = true;
    }
    {
      std::unique_lock<std::mutex> lock(rules_mutex_, std::try_to_lock);
      if (lock.owns_lock()) {
        reclaim_deleted_();
      }
    }
    // Preferences are serialized on the main thread, outside the rules lock.
    if (preferences_dirty_) {
      preferences_dirty_ = false;
      save_dynamic_();
    }
    if (diagnostics_dirty_.exchange(false)) {
      report_changes_();
      this->publish_forward_status_();
      web_dirty_ = true;
    }
    if (network_dirty_.exchange(false) || millis() - last_reconciliation_ >= reconciliation_interval_) {
      last_reconciliation_ = millis();
      this->reconcile_();
    }
    if (web_enabled_) web_tick_();
  });
}

void WispPortForwarding::dump_config() {
#ifdef USE_WISP_ETH_LAN
  ESP_LOGCONFIG(TAG, "E11.13 WiFi WAN / Ethernet LAN (DHCP server)");
#elif defined(USE_WISP_ETH_WAN)
  ESP_LOGCONFIG(TAG, "E11.13 Ethernet WAN / WiFi AP LAN");
#endif
  LOG_SWITCH("", "WISP Access Point", this->ap_switch_);
  LOG_TEXT_SENSOR("", "WISP DNAT Forwards", this->forward_status_);
  ESP_LOGCONFIG(TAG, "WISP port forwarding: %u configured rules",
                static_cast<unsigned>(this->rules_.size()));
}

void WispPortForwarding::reconcile_() {
#ifdef USE_WISP_LEASE_CACHE
  // All producers share this gate. Preserve work arriving during cooldown.
  if (!mapping_queue_.ready(millis())) {
    network_dirty_.store(true);
    return;
  }
#endif
  // Mapping operations run exclusively on the TCP/IP thread.
  if (reconcile_pending_.exchange(true)) {
#ifdef USE_WISP_PERFORMANCE
    ++reconcile_skipped_;
#endif
    network_dirty_.store(true);
    return;
  }
#ifdef USE_WISP_LEASE_CACHE
  // A fast check also services prior dirty events. Consume before submitting
  // so changes raised during the callback remain visible to the next tick.
  network_dirty_.store(false);
#endif
  const err_t result = tcpip_try_callback(&WispPortForwarding::reconcile_callback_, this);
  if (result != ERR_OK) {
#ifdef USE_WISP_PERFORMANCE
    ++reconcile_failed_;
#endif
    reconcile_pending_.store(false);
    network_dirty_.store(true);
#ifdef USE_WISP_LEASE_CACHE
    mapping_queue_.reject(millis());
    ESP_LOGW(TAG, "Mapping enqueue rc=%d streak=%u retry_ms=%u at_ms=%u", int(result),
             unsigned(mapping_queue_.streak), unsigned(mapping_queue_.delay_ms()), unsigned(mapping_queue_.last_ms));
#else
    ESP_LOGW(TAG, "Could not schedule lwIP reconciliation: %d at_ms=%u", static_cast<int>(result), unsigned(millis()));
#endif
    return;
  }
#ifdef USE_WISP_LEASE_CACHE
  log_recovery("Mapping", mapping_queue_);
  // A fast pass performs the full check, so the periodic deadline moves too.
  last_reconciliation_ = millis();
#endif
}

void WispPortForwarding::reclaim_deleted_() {
  // Reclaim deleted slots only after lwIP has relinquished ownership.
  // Shift masks with surviving rules to preserve their published state.
  for (auto it = rules_.begin(); it != rules_.end();) {
    if (it->deleted && !it->owned) {
      const size_t index = it - rules_.begin();
      const uint32_t low = (uint32_t{1} << index) - 1;
      auto erase_bit = [low](uint32_t bits) { return (bits & low) | ((bits >> 1) & ~low); };
      it = rules_.erase(it);
      network_dirty_.store(true);
      set_status_snapshot_(erase_bit(active_mask_), erase_bit(conflict_mask_));
      diagnostics_dirty_.store(true);
    } else {
      ++it;
    }
  }
}

void WispPortForwarding::set_status_snapshot_(uint32_t active, uint32_t conflict) {
  // Caller already owns rules_mutex_. Keep both masks in the same snapshot.
  if (active_mask_ != active || conflict_mask_ != conflict)
    diagnostics_dirty_.store(true);
  this->active_mask_ = active;
  this->conflict_mask_ = conflict;
}

void WispPortForwarding::publish_clients_() {
#ifdef USE_SENSOR
  publish_count_(0, clients_.size());
#endif
  if (!client_status_) return;
  unsigned with_ip = 0;
  for (const auto &client : clients_)
    if (client.ip.addr) ++with_ip;
  char status[80];
#ifdef USE_WISP_ETH_LAN
  std::snprintf(status, sizeof(status), "%u ARP neighbors, %u with IP",
#else
  std::snprintf(status, sizeof(status), "%u connected, %u with IP",
#endif
                static_cast<unsigned>(clients_.size()), with_ip);
  if (last_clients_ != status) {
    last_clients_ = status;
    client_status_->publish_state(status);
  }
}

void WispPortForwarding::publish_forward_status_() {
  unsigned configured = 0, active = 0, inactive = 0, disabled = 0, conflict = 0, reserved = 0;
  {
    std::unique_lock<std::mutex> lock(rules_mutex_, std::try_to_lock);
    if (!lock.owns_lock()) {
      diagnostics_dirty_.store(true);
      return;
    }
    // Count each configured rule exactly once. Deleted entries are not configuration.
    for (size_t i = 0; i < rules_.size(); ++i) {
      const auto &rule = rules_[i];
      if (rule.deleted) continue;
      ++configured;
      const uint32_t bit = uint32_t{1} << i;
      if (is_reserved_(rule.protocol, rule.external_port)) ++reserved;
      else if (!rule.enabled) ++disabled;
      else if (active_mask_ & bit) ++active;
      else if (conflict_mask_ & bit) ++conflict;
      else ++inactive;
    }
  }
  // Publish outside the lock. Full rule details remain available in the web manager.
  if (forward_status_) {
    char status[160];
    std::snprintf(status, sizeof(status),
                  "%u configured, %u active, %u inactive, %u disabled, %u conflicting, %u reserved",
                  configured, active, inactive, disabled, conflict, reserved);
    if (last_status_ != status) {
      last_status_ = status;
      forward_status_->publish_state(status);
    }
  }
#ifdef USE_SENSOR
  publish_count_(1, configured);
  publish_count_(2, active);
  publish_count_(3, inactive);
  publish_count_(4, disabled);
  publish_count_(5, conflict);
  publish_count_(6, reserved);
#endif
}

// Log changes from the ESPHome loop, never while holding the TCP/IP thread.
void WispPortForwarding::report_changes_() {
#if defined(USE_WISP_LEASE_CACHE) && defined(WISP_STABLE_FIRST)
  const auto probe = manual_probe_report_.exchange(0);
  if (probe) {
    ESP_LOGI(TAG, "E11.13 manual ARP probe=192.168.77.%u result=%s mode=%s", unsigned(probe & 255U),
             (probe & 256U) ? "ERROR" : "SENT", (probe & 512U) ? "refresh" : "rediscover");
  }
#endif
  for (size_t i = 0; ; ++i) {
    std::unique_lock<std::mutex> lock(rules_mutex_, std::try_to_lock);
    if (!lock.owns_lock()) { diagnostics_dirty_.store(true); return; }
    if (i >= rules_.size()) break;
    auto &r = rules_[i];
    if (!r.report) continue;
    r.report = false;
    const auto copy = r;
    lock.unlock();
#ifdef USE_WISP_LEASE_CACHE
    if (copy.gaps) {
      ESP_LOGI(TAG, "E11.13 proto=%u port=%u gaps=%u closed_ms=%u longest_ms=%u open=%d",
               unsigned(copy.protocol), unsigned(copy.external_port), unsigned(copy.gaps),
               unsigned(copy.gap_ms), unsigned(copy.longest_ms), copy.interrupted);
      ip4_addr_t prior{}, at_loss{};
      prior.addr = copy.gap_ip;
      at_loss.addr = copy.gap_lease;
      char previous[16], binding[16];
      ip4addr_ntoa_r(&prior, previous, sizeof(previous));
      ip4addr_ntoa_r(&at_loss, binding, sizeof(binding));
      ESP_LOGI(TAG, "E11.13 gap proto=%u port=%u seq=%u cause=%s start_ms=%u end_ms=%u "
                    "previous=%s lease=%s ack_age_ms=%d ack_arp=%s probe=%s checks=%u retry_probe=%s",
               unsigned(copy.protocol), unsigned(copy.external_port), unsigned(copy.gaps),
               copy.gap_reason, unsigned(copy.lost_ms), unsigned(copy.recovered_ms), previous,
               binding, int(copy.ack_age_ms), copy.ack_neighbor, copy.ack_probe,
               unsigned(copy.renewal_checks), copy.renewal_probe);
    }
#endif
    ip4_addr_t ip{}, lease{};
    ip.addr = copy.observed_ip;
    lease.addr = copy.lease;
    char address[16], dhcp[16], key[24] = "fixed";
    ip4addr_ntoa_r(&ip, address, sizeof(address));
    ip4addr_ntoa_r(&lease, dhcp, sizeof(dhcp));
#ifdef USE_WISP_ETH_LAN
    if (copy.ambiguous_b) {
      char pair[33];
      format_pair(copy.ambiguous_a, copy.ambiguous_b, pair);
      ESP_LOGI(TAG, "E11.13 ARP_AMBIGUOUS proto=%u port=%u candidates=%s",
               unsigned(copy.protocol), unsigned(copy.external_port), pair);
    }
#endif
    if (copy.mac_bound)
      std::snprintf(key, sizeof(key), "%02X:%02X:%02X:%02X:%02X:%02X", copy.mac[0],
                    copy.mac[1], copy.mac[2], copy.mac[3], copy.mac[4], copy.mac[5]);
    ESP_LOGI(TAG, "E11.13 %s %u target=%s ip=%s:%u lease=%s reason=%s at_ms=%u",
             copy.protocol == 6 ? "TCP" : "UDP", copy.external_port, key, address,
             copy.internal_port, dhcp, copy.reason, (unsigned) copy.changed_ms);
  }
}

void WispPortForwarding::reconcile_callback_(void *arg) {
  auto *self = static_cast<WispPortForwarding *>(arg);
  // Clear the pending flag on every exit, after releasing the rule lock.
  struct PendingGuard {
    std::atomic<bool> &pending;
    ~PendingGuard() { pending.store(false); }
  } guard{self->reconcile_pending_};
  std::unique_lock<std::mutex> lock(self->rules_mutex_, std::try_to_lock);
  if (!lock.owns_lock()) {
#ifdef USE_WISP_PERFORMANCE
    ++self->reconcile_skipped_;
#endif
    self->network_dirty_.store(true);
    return;
  }
#ifdef USE_WISP_PERFORMANCE
  const uint32_t started = micros();
#endif
  // Default interface keys are assigned by ESP-IDF, not ESPHome internals.
#ifdef USE_WISP_ETH_LAN
  auto *wan_handle = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  auto *lan_handle = esp_netif_get_handle_from_ifkey("ETH_DEF");
#else
  auto *wan_handle = self->upstream_handle_.load();
  auto *lan_handle = self->downstream_handle_.load();
#endif
  auto *wan = wan_handle ? static_cast<struct netif *>(esp_netif_get_netif_impl(wan_handle)) : nullptr;
  auto *lan = lan_handle ? static_cast<struct netif *>(esp_netif_get_netif_impl(lan_handle)) : nullptr;

  const uint32_t now = millis();
  uint32_t first_ip = 0, second_ip = 0;
  bool follow = false;
  auto record = [self, now, &first_ip, &second_ip, &follow](Rule &r, const char *reason, uint32_t lease) {
    bool changed = false;
#ifdef USE_WISP_ETH_LAN
    const bool conflict = std::strcmp(reason, "ARP_AMBIGUOUS") == 0;
    const uint32_t a = conflict ? first_ip : 0, b = conflict ? second_ip : 0;
    changed = r.ambiguous_a != a || r.ambiguous_b != b;
    r.ambiguous_a = a;
    r.ambiguous_b = b;
#endif
#ifdef USE_WISP_LEASE_CACHE
    // Count actual live rechecks, including the successful pass. No timer
    // or failed enqueue counts as a check. Stop on any change of ownership.
    if (r.renewing) {
      const auto elapsed = now - r.lost_ms;
      if (elapsed <= 1000U && r.renewal_checks < 255) ++r.renewal_checks;
      if (elapsed >= 800U || lease != r.gap_ip || std::strcmp(reason, "ARP_MISSING") != 0) {
        r.renewing = false;
      } else if (elapsed >= 75U && std::strcmp(r.renewal_probe, "WAIT") == 0) {
        r.renewal_probe = wisp_ethernet_lan::retry_renewal(r.mac, lease, r.lost_ms - uint32_t(r.ack_age_ms), now);
        if (std::strcmp(r.renewal_probe, "STALE") == 0) r.renewing = false;
      }
      if (!r.renewing) {
        if (std::strcmp(r.renewal_probe, "WAIT") == 0) r.renewal_probe = "NONE";
        r.report = true;
        self->diagnostics_dirty_.store(true);
      }
      follow |= r.renewing;
    }
#endif
    if (!changed && r.observed_ip == r.internal_ip && r.lease == lease && std::strcmp(r.reason, reason) == 0) return;
#ifdef USE_WISP_LEASE_CACHE
    const bool active = std::strcmp(reason, "ACTIVE") == 0;
#ifdef WISP_STABLE_FIRST
    // Only ACTIVE follows both unique live ARP validation and portmap success.
    // Keep a verified hint if the ARP row ages out while the device is idle.
    const auto previous_hint = r.manual_host_hint;
    if (lease || r.ambiguous_b || !r.enabled || r.deleted) r.manual_host_hint = 0;
    else if (active && r.mac_bound) {
      const auto ip = lwip_ntohl(r.installed_ip);
      r.manual_host_hint = (ip >> 8) == 0xC0A84D && manual_host(uint8_t(ip)) ? uint8_t(ip) : 0;
    }
    if (!r.manual_host_hint || previous_hint != r.manual_host_hint)
      r.presence = Rule::Presence::NEW;
#endif
    if (r.enabled && !r.deleted && !active && !r.interrupted && std::strcmp(r.reason, "ACTIVE") == 0) {
      r.interrupted = true;
      // Snapshot the initial transition before a fast retry overwrites reason.
      // All reason strings are static literals. No logging on the TCP/IP task.
      r.gap_reason = reason;
      r.gap_ip = r.observed_ip;
      r.gap_lease = lease;
      r.recovered_ms = 0;
      r.ack_age_ms = r.mac_bound ? wisp_ethernet_lan::ack_context(
          r.mac, lease, now, r.ack_neighbor, r.ack_probe) : -1;
      // Never retain an unverified mapping. Retry only after an ACK for
      // the same active address, with the original ARP request sent.
      r.renewal_checks = 0;
      r.renewing = lease && lease == r.gap_ip && r.ack_age_ms >= 0 && r.ack_age_ms <= 250 &&
                   std::strcmp(reason, "ARP_MISSING") == 0 && std::strcmp(r.ack_probe, "SENT") == 0;
      r.renewal_probe = r.renewing ? "WAIT" : "NONE";
      follow |= r.renewing;
      if (r.renewing && !self->renewal_pending_.exchange(true))
        self->enable_loop_soon_any_context();
      r.lost_ms = now;
      ++r.gaps;
    } else if (active && r.interrupted) {
      r.interrupted = false;
      r.recovered_ms = now;
      const uint32_t duration = now - r.lost_ms;
      r.gap_ms += duration;
      if (duration > r.longest_ms) r.longest_ms = duration;
    }
#endif
    r.observed_ip = r.internal_ip;
    r.reason = reason;
    r.lease = lease;
    r.changed_ms = now;
    r.report = true;
    self->diagnostics_dirty_.store(true);
  };

  // NAPT owns the table lifetime. Never access it before the native WISP
  // implementation has enabled NAPT, or after it has freed the table.
  if (!lan || !lan->napt) {
    for (auto &rule : self->rules_) {
      rule.owned = false;
      record(rule, !rule.enabled ? "DISABLED" : !lan ? "NO_LAN" :
             !netif_is_up(lan) || !netif_is_link_up(lan) ? "LAN_DOWN" : "WAIT_NAPT", 0);
    }
#ifdef USE_WISP_LEASE_CACHE
    self->renewal_active_.store(false);
#endif
    self->set_status_snapshot_(0, 0);
    self->network_dirty_.store(true);
    return;
  }

  const uint32_t upstream = wan ? netif_ip4_addr(wan)->addr : 0;
  const uint32_t lan_ip = netif_ip4_addr(lan)->addr;
  const uint32_t mask = netif_ip4_netmask(lan)->addr;
  bool ready = wan && netif_is_up(wan) && netif_is_link_up(wan) &&
                     netif_is_up(lan) && netif_is_link_up(lan) && upstream && lan_ip && mask;

#if defined(USE_WISP_ETH_WAN) || defined(USE_WISP_ETH_LAN)
  if (ready) {
    const uint32_t wan_mask = netif_ip4_netmask(wan)->addr;
    ready = distinct_route(netif_default == wan, upstream, wan_mask, lan_ip, mask);
  }
#endif

#ifdef USE_WISP_LEASE_CACHE
  // Resolve before duplicate-target arbitration. No main-loop snapshot can
  // override this decision. The validation below checks both MAC and IP.
  for (auto &r : self->rules_) {
    if (!r.mac_bound || r.deleted) continue;
    uint32_t target = 0;
    if (ready) {
      // The first ACK after reboot can replace an ARP-only mapping.
      // Remember only the last active endpoint before resolving this pass.
      // A new address still needs live ARP and the ownership check below.
      if (r.owned && !r.lease && r.installed_ip == r.observed_ip && std::strcmp(r.reason, "ACTIVE") == 0)
        wisp_ethernet_lan::remember_arp_target(lan, r.mac, r.installed_ip);
      for (size_t j = 0; j < ARP_TABLE_SIZE; ++j) {
        ip4_addr_t *ip = nullptr;
        struct netif *iface = nullptr;
        struct eth_addr *mac = nullptr;
        if (!etharp_get_entry(j, &ip, &iface, &mac) || iface != lan || !ip || !mac ||
            !lan_host(ip->addr, lan_ip, mask) || std::memcmp(r.mac, mac->addr, 6) != 0 ||
            wisp_ethernet_lan::superseded(lan, mac->addr, ip->addr)) continue;
        if (target && target != ip->addr) {
          target = 0;
          break;
        }
        target = ip->addr;
      }
    }
    r.internal_ip = target;
  }
#endif
  // lwIP reverse port mapping selects the first matching destination.
  // Reserve each resolved endpoint for one enabled rule, with static rules
  // taking precedence and configuration order breaking ties.
  // Build once per pass under rules_mutex_. Never carry this index mask
  // across a delete or reorder. Avoid scanning services for every pair.
  uint32_t reserved_mask = 0;
  for (size_t i = 0; i < self->rules_.size(); ++i) {
    const auto &r = self->rules_[i];
    if (self->is_reserved_(r.protocol, r.external_port)) reserved_mask |= uint32_t{1} << i;
  }
  uint32_t destination_conflicts = 0;
  for (size_t i = 0; i < self->rules_.size(); ++i) {
    const auto &r = self->rules_[i];
    if (!r.enabled || r.deleted || !r.internal_ip || (reserved_mask & (uint32_t{1} << i))) continue;
    for (size_t j = 0; j < self->rules_.size(); ++j) {
      const auto &other = self->rules_[j];
      if (i == j || !other.enabled || other.deleted || (reserved_mask & (uint32_t{1} << j))) continue;
      if (other.protocol != r.protocol || other.internal_ip != r.internal_ip || other.internal_port != r.internal_port) continue;
      if ((!other.dynamic && r.dynamic) || (other.dynamic == r.dynamic && j < i)) {
        destination_conflicts |= uint32_t{1} << i;
        break;
      }
    }
  }
  // Remove losing mappings before installing winners, regardless of vector order.
  for (size_t i = 0; i < self->rules_.size(); ++i) {
    auto &r = self->rules_[i];
    if (!(destination_conflicts & (uint32_t{1} << i)) || !r.owned) continue;
    uint32_t mapped = 0, target = 0;
    uint16_t port = 0;
    if (ip_portmap_get(r.protocol, r.external_port, &mapped, &target, &port) &&
        target == r.installed_ip && port == r.installed_port)
      if (!ip_portmap_remove(r.protocol, r.external_port))
        continue;  // Keep ownership for a second checked attempt below.
    r.owned = false;
  }
  uint32_t active_mask = 0, conflict_mask = destination_conflicts;
  for (size_t i = 0; i < self->rules_.size(); ++i) {
    auto &rule = self->rules_[i];
    const uint32_t bit = uint32_t{1} << i;
    uint32_t mapped_ip = 0, target_ip = 0;
    uint16_t target_port = 0;
    const bool exists = ip_portmap_get(rule.protocol, rule.external_port,
                                      &mapped_ip, &target_ip, &target_port);
    const bool ours = exists && rule.owned && target_ip == rule.installed_ip &&
                      target_port == rule.installed_port;
    const bool valid_target = lan_host(rule.internal_ip, lan_ip, mask);
    const char *wait = nullptr;
    uint32_t lease = 0;
    if (rule.deleted) wait = "DELETED";
    else if (!rule.enabled) wait = "DISABLED";
    else if (reserved_mask & bit) wait = "RESERVED";
    else if (destination_conflicts & bit) wait = "DUPLICATE_TARGET";
    else if (!netif_is_up(lan) || !netif_is_link_up(lan)) wait = "LAN_DOWN";
    else if (!wan || !netif_is_up(wan) || !netif_is_link_up(wan) || !upstream) wait = "WAN_DOWN";
    else if (!lan_ip || !mask) wait = "LAN_NO_IPV4";
    else if (!ready) wait = netif_default != wan ? "NOT_DEFAULT_ROUTE" : "CHECK_SUBNET";
    else if (rule.internal_ip && !valid_target) wait = "INVALID_TARGET";
#ifdef USE_WISP_ETH_LAN
    if (rule.mac_bound) {
      lease = wisp_ethernet_lan::lookup_lease(lan, rule.mac);
#ifdef USE_WISP_LEASE_CACHE
      if (!wait && lease && rule.internal_ip && rule.internal_ip != lease) wait = "LEASE_TARGET_CHANGED";
#endif
      if (!wait) {
        NeighborMatch match(rule.mac, rule.internal_ip);
        bool seen = false, ambiguous = false, lease_busy = false;
        first_ip = second_ip = 0;
        for (size_t j = 0; j < ARP_TABLE_SIZE; ++j) {
          ip4_addr_t *ip = nullptr;
          struct netif *iface = nullptr;
          struct eth_addr *mac = nullptr;
          if (!etharp_get_entry(j, &ip, &iface, &mac) || iface != lan || !ip || !mac ||
              !lan_host(ip->addr, lan_ip, mask)) continue;
#ifdef USE_WISP_LEASE_CACHE
          // Never hide a different MAC claiming the candidate address.
          if (std::memcmp(rule.mac, mac->addr, 6) == 0 &&
              wisp_ethernet_lan::superseded(lan, mac->addr, ip->addr)) continue;
#endif
          match.observe(mac->addr, ip->addr);
          if (std::memcmp(rule.mac, mac->addr, 6) == 0) {
            if (!seen) first_ip = ip->addr;
            else if (first_ip != ip->addr && !second_ip) {
              second_ip = ip->addr;
              ambiguous = true;
            }
            seen = true;
          } else if (lease && ip->addr == lease) {
            lease_busy = true;
          }
        }
        if (ambiguous) wait = "ARP_AMBIGUOUS";
        else if (!seen) wait = lease_busy ? "LEASE_IP_IN_USE" : "ARP_MISSING";
        else if (!rule.internal_ip || first_ip != rule.internal_ip) wait = "ARP_REFRESH";
        else if (!match.valid()) wait = "ARP_CONFLICT";
#ifdef USE_WISP_PROBE_MISSING_ARP
        // Directed by the local server's current lease only. Never install
        // from the lease. A later pass must see a unique ARP match.
        bool ack_busy = false;
#ifdef USE_WISP_LEASE_CACHE
        if (!seen && !lease_busy && lease) {
          const char *neighbor, *probe;
          const auto age = wisp_ethernet_lan::ack_context(rule.mac, lease, now, neighbor, probe);
          ack_busy = age >= 0 && age <= 1000 && std::strcmp(probe, "SENT") == 0;
        }
#endif
        const uint32_t lease_host = lease & ~mask;
        if (!ack_busy && !seen && !lease_busy && lease && lease != lan_ip && (lease & mask) == (lan_ip & mask) &&
            lease_host && lease_host != ~mask &&
            (!rule.probed || now - rule.probe_ms >= 30000U) &&
            (!self->sent_probe_ || now - self->last_probe_ms_ >= 5000U)) {
          ip4_addr_t address{};
          address.addr = lease;
          rule.probed = self->sent_probe_ = true;
          rule.probe_ms = self->last_probe_ms_ = now;
          wait = etharp_request(lan, &address) == ERR_OK ? "ARP_REQUESTED" : "ARP_REQUEST_FAILED";
        }
#endif
      }
    }
#endif
    if (!wait && (!rule.internal_ip || !valid_target)) wait = "NO_TARGET_IP";

    if (ours && (wait || mapped_ip != upstream || target_ip != rule.internal_ip || target_port != rule.internal_port)) {
      if (!ip_portmap_remove(rule.protocol, rule.external_port)) {
        record(rule, "PORTMAP_REMOVE_FAILED", lease);
        continue;
      }
      rule.owned = false;
    } else if (exists) {
      if (!ours) {
        rule.owned = false;
        conflict_mask |= bit;
        record(rule, "PORT_IN_USE", lease);
      } else {
        active_mask |= bit;
        record(rule, "ACTIVE", lease);
      }
      continue;
    } else {
      rule.owned = false;
    }
    if (wait) {
      record(rule, wait, lease);
    } else if (ip_portmap_add(rule.protocol, upstream, rule.external_port,
                              rule.internal_ip, rule.internal_port)) {
      rule.owned = true;
      rule.installed_ip = rule.internal_ip;
      rule.installed_port = rule.internal_port;
      active_mask |= bit;
      record(rule, "ACTIVE", lease);
    } else {
      record(rule, "PORTMAP_ADD_FAILED", lease);
    }
  }
#ifdef USE_WISP_LEASE_CACHE
#ifdef WISP_STABLE_FIRST
  // Only the live checks above may install a mapping. A remembered address
  // selects an ARP question, never a forwarding destination. No flash writes.
  if (ready) {
    using Phase = Rule::Presence;
    for (auto &r : self->rules_) {
      if (!r.enabled || r.deleted || !r.mac_bound || r.lease || !manual_host(r.manual_host_hint)) continue;
      const bool online = std::strcmp(r.reason, "ACTIVE") == 0;
      if (!online && std::strcmp(r.reason, "ARP_MISSING") != 0) continue;
      if (online && r.presence != Phase::ONLINE) {
        r.presence = Phase::ONLINE;
        r.presence_ms = now;
      }
      // A missing live row starts a fresh sequence immediately. After
      // initial send, try at +1 and +5 seconds, then once per minute.
      const auto elapsed = now - r.presence_ms;
      if (online && elapsed < 120000U) continue;
      if (!online && r.presence == Phase::OFFLINE && elapsed < 60000U) continue;
      if (!online && ((r.presence == Phase::RETRY_ONE && elapsed < 1000U) ||
                      (r.presence == Phase::RETRY_FIVE && elapsed < 4000U))) {
        self->network_dirty_.store(true);
        continue;
      }
      if (self->manual_sent_ && now - self->manual_last_ms_ < 1000U) {
        self->network_dirty_.store(true);
        break;
      }
      ip4_addr_t address{};
      address.addr = lwip_htonl(0xC0A84D00U | r.manual_host_hint);
      if (!lan_host(address.addr, lan_ip, mask)) continue;
      // A missing MAC can still have another device at its remembered IP.
      // Suppress stale hints even when a different live row was superseded.
      bool conflict = false;
      for (size_t j = 0; j < ARP_TABLE_SIZE; ++j) {
        ip4_addr_t *ip = nullptr;
        struct netif *iface = nullptr;
        struct eth_addr *mac = nullptr;
        if (!etharp_get_entry(j, &ip, &iface, &mac) || iface != lan || !ip || !mac) continue;
        const bool same_mac = std::memcmp(r.mac, mac->addr, 6) == 0;
        if ((ip->addr == address.addr) != same_mac) { conflict = true; break; }
      }
      if (conflict) continue;
      const auto next = online ? Phase::ONLINE :
          r.presence == Phase::RETRY_ONE ? Phase::RETRY_FIVE :
          r.presence == Phase::RETRY_FIVE || r.presence == Phase::OFFLINE ? Phase::OFFLINE : Phase::RETRY_ONE;
      // Synchronise all ports of this client, including across rule removal.
      // Failed sends consume the same budget as successful requests.
      for (auto &peer : self->rules_) {
        if (peer.manual_host_hint == r.manual_host_hint && peer.enabled && !peer.deleted &&
            peer.mac_bound && !peer.lease && std::memcmp(peer.mac, r.mac, 6) == 0) {
          peer.presence = next;
          peer.presence_ms = now;
        }
      }
      self->manual_sent_ = true;
      self->manual_last_ms_ = now;
      const auto result = etharp_request(lan, &address);
      self->manual_probe_report_.store(r.manual_host_hint | (result == ERR_OK ? 0U : 256U) |
                                      (online ? 512U : 0U));
      self->diagnostics_dirty_.store(true);
      self->network_dirty_.store(true);
      break;
    }
  }
#endif
  self->renewal_active_.store(follow);
#endif
  self->set_status_snapshot_(active_mask, conflict_mask);
  if (!ready) self->network_dirty_.store(true);
#ifdef USE_WISP_PERFORMANCE
  const uint32_t elapsed = micros() - started;
  self->reconcile_duration_.store(elapsed);
  if (elapsed > self->reconcile_max_.load()) self->reconcile_max_.store(elapsed);
  self->reconcile_count_.fetch_add(1);
#endif
}


std::string WispPortForwarding::web_snapshot() {
  std::lock_guard<std::mutex> lock(web_mutex_);
  return web_snapshot_.empty() ? "{\"rules\":[],\"clients\":[],\"result\":\"starting\"}" : web_snapshot_;
}

// HTTP handlers only enqueue work. Preferences and rule changes stay on the main loop.
bool WispPortForwarding::web_command(const std::string &action, uint8_t old_proto, uint16_t old_port,
    uint8_t proto, uint16_t port, const std::string &target, uint16_t dest, bool enabled) {
  std::lock_guard<std::mutex> lock(web_mutex_);
  if (!dynamic_enabled_ || web_pending_ || target.size() > 17)
    return false;
  web_pending_ = [=, this]() {
    validation_error_ = "Rule not found or external port already in use";
    bool ok = false;
    if (action == "delete") {
      ok = delete_dynamic(old_proto, old_port);
    } else if (action == "save") {
      // A changed key must not overwrite an unrelated rule. Keep the old mapping
      // until the new rule has passed validation.
      bool valid = true;
      {
        std::lock_guard<std::mutex> lock(rules_mutex_);
        bool found = old_port == 0;
        for (const auto &r : rules_) {
          if (r.deleted) continue;
          if (r.protocol == old_proto && r.external_port == old_port && r.dynamic) found = true;
          if (r.protocol == proto && r.external_port == port &&
              (!old_port || proto != old_proto || port != old_port)) valid = false;
        }
        valid &= found;
      }
      if (valid && old_port && (old_proto != proto || old_port != port)) {
        // Temporarily exclude the old endpoint from duplicate-target validation.
        {
          std::lock_guard<std::mutex> lock(rules_mutex_);
          for (auto &r : rules_)
            if (r.dynamic && r.protocol == old_proto && r.external_port == old_port) r.deleted = true;
        }
        ok = update_dynamic(proto, port, target, dest, enabled);
        if (!ok) {
          std::lock_guard<std::mutex> lock(rules_mutex_);
          for (auto &r : rules_)
            if (r.dynamic && r.protocol == old_proto && r.external_port == old_port) r.deleted = false;
        }
      } else if (valid) {
        ok = update_dynamic(proto, port, target, dest, enabled);
      }
    }
    web_result_ = ok ? "saved" : validation_error_;
  };
  return true;
}

#ifdef USE_WISP_WEB_RESERVATIONS
bool WispPortForwarding::web_reservation(const std::string &action, const std::string &mac,
                                          const std::string &ip, const std::string &label, uint32_t revision) {
  if (mac.size() != 17 || ip.size() > 15 || label.size() > 31 ||
      (action != "reserve" && action != "unreserve" && action != "update_reservation")) return false;
  std::lock_guard<std::mutex> lock(web_mutex_);
  if (web_pending_) return false;
  web_pending_ = [=, this]() {
#ifdef USE_WISP_AP_RESERVATIONS
    web_result_ = ap_pool::edit(action, mac, ip, label, revision);
#else
    web_result_ = wisp_ethernet_lan::edit_reservation(action, mac, ip, label, revision);
#endif
  };
  return true;
}
#endif

void WispPortForwarding::web_tick_() {
  std::function<void()> command;
  {
    std::lock_guard<std::mutex> lock(web_mutex_);
    command.swap(web_pending_);
  }
  if (command) { command(); web_dirty_ = true; }
  if (!web_dirty_) return;
#ifdef USE_WISP_PERFORMANCE
  const uint32_t json_started = micros();
#endif
  auto &data = web_buffer_;
  data.assign("{\"rules\":[");
  {
    std::unique_lock<std::mutex> lock(rules_mutex_, std::try_to_lock);
    if (!lock.owns_lock()) return;
    bool first = true;
    for (size_t i = 0; i < rules_.size(); ++i) {
      const auto &r = rules_[i];
      if (r.deleted) continue;
      char ip[16], target[24], line[352], lease[16];
      ip4_addr_t leased{};
      leased.addr = r.lease;
      ip4addr_ntoa_r(&leased, lease, sizeof(lease));
      ip4_addr_t addr{}; addr.addr = r.internal_ip;
      ip4addr_ntoa_r(&addr, ip, sizeof(ip));
      if (r.mac_bound)
        std::snprintf(target, sizeof(target), "%02X:%02X:%02X:%02X:%02X:%02X", r.mac[0],r.mac[1],r.mac[2],r.mac[3],r.mac[4],r.mac[5]);
      else std::snprintf(target, sizeof(target), "%s", ip);
      std::snprintf(line, sizeof(line), "%s{\"protocol\":%u,\"port\":%u,\"target\":\"%s\",\"ip\":\"%s\",\"dest\":%u,\"enabled\":%s,\"dynamic\":%s,\"reason\":\"%s\",\"lease\":\"%s\",\"changed_ms\":%u,\"status\":\"%s\"}",
        first?"":",", r.protocol,r.external_port,target,ip,r.internal_port,r.enabled?"true":"false",r.dynamic?"true":"false",
        r.reason, lease, (unsigned)r.changed_ms,
        is_reserved_(r.protocol,r.external_port)?"RESERVED PORT":!r.enabled?"DISABLED":(conflict_mask_ & (uint32_t{1} << i))?"CONFLICT":(active_mask_ & (uint32_t{1} << i))?"ACTIVE":r.mac_bound&&!r.internal_ip?"OFFLINE":"INACTIVE");
      data += line;
#ifdef USE_WISP_ETH_LAN
      if (r.ambiguous_b) {
        char pair[33];
        format_pair(r.ambiguous_a, r.ambiguous_b, pair);
        data.pop_back();
        std::snprintf(line, sizeof(line), ",\"arp_candidates\":\"%s\"}", pair);
        data += line;
      }
#endif
#ifdef USE_WISP_LEASE_CACHE
      if (r.gaps) {
        data.pop_back();
        std::snprintf(line, sizeof(line),
            ",\"gaps\":%u,\"gap_reason\":\"%s\",\"gap_start_ms\":%u,\"gap_end_ms\":%u,"
            "\"gap_open\":%s,\"ack_age_ms\":%d,\"ack_arp\":\"%s\",\"ack_probe\":\"%s\",\"checks\":%u,\"retry_probe\":\"%s\"}",
            unsigned(r.gaps), r.gap_reason, unsigned(r.lost_ms), unsigned(r.recovered_ms),
            r.interrupted ? "true" : "false", int(r.ack_age_ms), r.ack_neighbor, r.ack_probe,
            unsigned(r.renewal_checks), r.renewal_probe);
        data += line;
      }
#endif
      first = false;
    }
  }
  data += "],\"clients\":[";
  bool first = true;
  for (size_t i = 0; i < clients_.size(); ++i) {
    const auto &client = clients_[i];
    const char *source = client_sources_[i] == 1 ? "DHCP" : client_sources_[i] == 2 ? "ARP" : client_sources_[i] == 3 ? "Ambiguous" : "Unknown";
    char ip[16], line[128]; ip4_addr_t addr{}; addr.addr=client.ip.addr;
    ip4addr_ntoa_r(&addr, ip, sizeof(ip));
    std::snprintf(line,sizeof(line),"%s{\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"ip\":\"%s\",\"source\":\"%s\"}",first?"":",",client.mac[0],client.mac[1],client.mac[2],client.mac[3],client.mac[4],client.mac[5],ip,source);
    data += line; first=false;
  }
  // Append into the retained buffer without constructing a temporary
  // string the size of the result or performance object on each refresh.
  data += "],\"result\":\"";
  data += web_result_;
  data += '"';
#ifdef USE_WISP_ETH_LAN
  data += ",\"ethernet_lan\":true";
#endif
#ifdef USE_WISP_AP_RESERVATIONS
  ap_pool::append(data);
#elif defined(USE_WISP_RESERVATIONS)
  wisp_ethernet_lan::append_reservations(data);
#endif
  if (ap_switch_) {
    data += ",\"ap_requested\":";
    data += ap_requested_reported_ ? "true" : "false";
    data += ",\"ap_up\":";
    data += ap_reported_ ? "true" : "false";
  }
#ifdef USE_WISP_PERFORMANCE
  if (!performance_json_.empty()) {
    data += ",\"performance\":";
    data += performance_json_;
  }
#endif
  data += "}";
#ifdef USE_WISP_PERFORMANCE
  ++json_count_;
  const uint32_t elapsed = micros() - json_started;
  if (elapsed > json_max_) json_max_ = elapsed;
#endif
  std::lock_guard<std::mutex> lock(web_mutex_);
  web_snapshot_.swap(data);
  web_dirty_ = false;
}

}  // namespace esphome::wisp_port_forwarding
