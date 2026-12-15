#include "wisp_port_forwarding.h"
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

void WispPortForwarding::capture_arp_(void *arg) {
  auto *self = static_cast<WispPortForwarding *>(arg);
  self->arp_count_ = 0;
  auto *ap = self->ap_handle_ ? static_cast<struct netif *>(esp_netif_get_netif_impl(self->ap_handle_)) : nullptr;
  // Only inspect stable entries on the downstream interface, on the TCP/IP thread.
  if (ap && netif_is_up(ap)) {
    const uint32_t gateway = netif_ip4_addr(ap)->addr;
    const uint32_t mask = netif_ip4_netmask(ap)->addr;
    for (size_t i = 0; i < ARP_TABLE_SIZE && self->arp_count_ < ARP_CAPACITY; ++i) {
      ip4_addr_t *ip = nullptr;
      struct netif *iface = nullptr;
      struct eth_addr *mac = nullptr;
      if (!etharp_get_entry(i, &ip, &iface, &mac) || iface != ap || !ip || !mac) continue;
      const uint32_t host = ip->addr & ~mask;
      if (!mask || (ip->addr & mask) != (gateway & mask) || ip->addr == gateway ||
          !host || host == ~mask) continue;
      auto &entry = self->arp_entries_[self->arp_count_++];
      std::memcpy(entry.mac, mac->addr, 6);
      entry.ip = ip->addr;
    }
  }
  self->arp_ready_.store(true);
  self->arp_pending_.store(false);
}

void WispPortForwarding::refresh_targets_() {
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
  // Consume the previous completed snapshot before scheduling another one.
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
  // DHCP-only clients do not need an ARP scan. Keep the fallback for unknown IPs.
  bool needs_arp = false;
  for (auto source : client_sources_) needs_arp |= source != 1;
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
      network_dirty_.store(true);
      diagnostics_dirty_.store(true);
    }
  }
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

void WispPortForwarding::setup() {
  rules_.reserve(32);
  // Reuse inventory storage across polls, including association changes.
  constexpr size_t station_capacity = sizeof(((wifi_sta_list_t *) nullptr)->sta) / sizeof(((wifi_sta_list_t *) nullptr)->sta[0]);
  clients_.reserve(station_capacity);
  client_sources_.reserve(station_capacity);
  previous_clients_.reserve(station_capacity);
  previous_sources_.reserve(station_capacity);
  sta_handle_ = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  ap_handle_ = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  // Event callbacks only mark work pending; never touch rules or preferences.
  auto event = [](void *arg, esp_event_base_t, int32_t, void *) {
    static_cast<WispPortForwarding *>(arg)->network_dirty_.store(true);
  };
  if (esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, event, this) != ESP_OK ||
      esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, event, this) != ESP_OK) {
    ESP_LOGW(TAG, "Network event registration failed; using periodic reconciliation");
    reconciliation_interval_ = 1000;
  }
  load_dynamic_();
#ifdef USE_WISP_PERFORMANCE
  {
    set_interval("performance", 60000, [this]() {
      ESP_LOGI(TAG, "Heap free=%u minimum=%u largest=%u; DHCP=%u ms; reconcile=%u us count=%u",
        (unsigned) heap_caps_get_free_size(MALLOC_CAP_8BIT),
        (unsigned) heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT),
        (unsigned) heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),
        (unsigned) dhcp_duration_, (unsigned) reconcile_duration_.load(),
        (unsigned) reconcile_count_.load());
      char metrics[512];
      std::snprintf(metrics, sizeof(metrics), "{\"heap_free\":%u,\"heap_min\":%u,\"heap_largest\":%u,\"dhcp_max_ms\":%u,\"reconcile_max_us\":%u,\"reconcile_count\":%u,\"skipped\":%u,\"queue_failed\":%u,\"arp_failed\":%u,\"json_count\":%u,\"json_max_us\":%u,\"uptime_s\":%u,\"reset_reason\":%u}",
        (unsigned) heap_caps_get_free_size(MALLOC_CAP_8BIT), (unsigned) heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT), (unsigned) heap_caps_get_largest_free_block(MALLOC_CAP_8BIT), (unsigned) dhcp_max_, (unsigned) reconcile_max_.load(), (unsigned) reconcile_count_.load(), (unsigned) reconcile_skipped_.load(), (unsigned) reconcile_failed_.load(), (unsigned) arp_failed_, (unsigned) json_count_, (unsigned) json_max_, (unsigned)(millis()/1000), (unsigned)esp_reset_reason());
      performance_json_ = metrics;
      web_dirty_ = true;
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
      previous_clients_ = clients_;
      previous_sources_ = client_sources_;
      web_dirty_ = true;
    }
  });
  this->set_interval("reconcile", 1000, [this]() {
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
      // Reclaim deleted slots only after lwIP has relinquished ownership.
      // Reset index-based diagnostics when the vector layout changes.
      for (auto it = rules_.begin(); it != rules_.end();) {
        if (it->deleted && !it->owned) {
          it = rules_.erase(it);
          network_dirty_.store(true);
          set_status_snapshot_(0, 0);
          diagnostics_dirty_.store(true);
        } else {
          ++it;
        }
      }
      }
    }
    // Preferences are serialized on the main thread, outside the rules lock.
    if (preferences_dirty_) {
      preferences_dirty_ = false;
      save_dynamic_();
    }
    if (diagnostics_dirty_.exchange(false)) {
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
  LOG_SWITCH("", "WISP Access Point", this->ap_switch_);
  LOG_TEXT_SENSOR("", "WISP DNAT Forwards", this->forward_status_);
  ESP_LOGCONFIG(TAG, "WISP port forwarding: %u configured rules",
                static_cast<unsigned>(this->rules_.size()));
}

void WispPortForwarding::reconcile_() {
  // Mapping operations run exclusively on the TCP/IP thread.
  if (reconcile_pending_.exchange(true)) {
#ifdef USE_WISP_PERFORMANCE
    ++reconcile_skipped_;
#endif
    network_dirty_.store(true);
    return;
  }
  const err_t result = tcpip_try_callback(&WispPortForwarding::reconcile_callback_, this);
  if (result != ERR_OK) {
#ifdef USE_WISP_PERFORMANCE
    ++reconcile_failed_;
#endif
    reconcile_pending_.store(false);
    network_dirty_.store(true);
    ESP_LOGW(TAG, "Could not schedule lwIP reconciliation: %d", static_cast<int>(result));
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
  unsigned with_ip = 0;
  for (const auto &client : clients_)
    if (client.ip.addr) ++with_ip;
  char status[80];
  std::snprintf(status, sizeof(status), "%u connected, %u with IP",
                static_cast<unsigned>(clients_.size()), with_ip);
  if (client_status_ && last_clients_ != status) {
    last_clients_ = status;
    client_status_->publish_state(status);
  }
#ifdef USE_SENSOR
  publish_count_(0, clients_.size());
#endif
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
  char status[160];
  std::snprintf(status, sizeof(status),
                "%u configured, %u active, %u inactive, %u disabled, %u conflicting, %u reserved",
                configured, active, inactive, disabled, conflict, reserved);
  if (forward_status_ && last_status_ != status) {
    last_status_ = status;
    forward_status_->publish_state(status);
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
  auto *sta_handle = self->sta_handle_;
  auto *ap_handle = self->ap_handle_;
  auto *sta = sta_handle ? static_cast<struct netif *>(esp_netif_get_netif_impl(sta_handle)) : nullptr;
  auto *ap = ap_handle ? static_cast<struct netif *>(esp_netif_get_netif_impl(ap_handle)) : nullptr;

  // NAPT owns the table lifetime. Never access it before the native WISP
  // implementation has enabled NAPT, or after it has freed the table.
  if (!ap || !ap->napt) {
    for (auto &rule : self->rules_)
      rule.owned = false;
    self->set_status_snapshot_(0, 0);
    self->network_dirty_.store(true);
    return;
  }

  const uint32_t upstream = sta ? netif_ip4_addr(sta)->addr : 0;
  const uint32_t ap_ip = netif_ip4_addr(ap)->addr;
  const uint32_t mask = netif_ip4_netmask(ap)->addr;
  const bool ready = sta && netif_is_up(sta) && netif_is_link_up(sta) &&
                     netif_is_up(ap) && netif_is_link_up(ap) && upstream && ap_ip && mask;

  // lwIP reverse port mapping selects the first matching destination.
  // Reserve each resolved endpoint for one enabled rule, with static rules
  // taking precedence and configuration order breaking ties.
  uint32_t destination_conflicts = 0;
  for (size_t i = 0; i < self->rules_.size(); ++i) {
    const auto &r = self->rules_[i];
    if (!r.enabled || r.deleted || !r.internal_ip || self->is_reserved_(r.protocol, r.external_port)) continue;
    for (size_t j = 0; j < self->rules_.size(); ++j) {
      const auto &other = self->rules_[j];
      if (i == j || !other.enabled || other.deleted || self->is_reserved_(other.protocol, other.external_port)) continue;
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
      ip_portmap_remove(r.protocol, r.external_port);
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
    const uint32_t host = rule.internal_ip & ~mask;
    const bool valid_target = (rule.internal_ip & mask) == (ap_ip & mask) &&
                              rule.internal_ip != ap_ip && host != 0 && host != ~mask;
    const bool desired = !(destination_conflicts & bit) && ready && valid_target && rule.internal_ip != 0 && rule.enabled && !rule.deleted && !self->is_reserved_(rule.protocol, rule.external_port);

    if (ours && (!desired || mapped_ip != upstream || target_ip != rule.internal_ip || target_port != rule.internal_port)) {
      ip_portmap_remove(rule.protocol, rule.external_port);
      rule.owned = false;

    } else if (exists) {
      // Do not overwrite another component's mapping.
      if (!ours) {
        rule.owned = false;
        conflict_mask |= bit;
      } else if (desired && mapped_ip == upstream) {
        active_mask |= bit;
      }
      continue;
    } else {
      rule.owned = false;
    }

    if (desired && ip_portmap_add(rule.protocol, upstream, rule.external_port,
                                  rule.internal_ip, rule.internal_port)) {
      rule.owned = true;
      rule.installed_ip = rule.internal_ip;
      rule.installed_port = rule.internal_port;
      active_mask |= bit;

    }
  }
  self->set_status_snapshot_(active_mask, conflict_mask);
  if (!ready) self->network_dirty_.store(true);
#ifdef USE_WISP_PERFORMANCE
  const uint32_t elapsed = micros() - started;
#endif
#ifdef USE_WISP_PERFORMANCE
  self->reconcile_duration_.store(elapsed);
#endif
#ifdef USE_WISP_PERFORMANCE
  if (elapsed > self->reconcile_max_.load()) self->reconcile_max_.store(elapsed);
#endif
#ifdef USE_WISP_PERFORMANCE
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
      char ip[16], target[24], line[256];
      ip4_addr_t addr{}; addr.addr = r.internal_ip;
      ip4addr_ntoa_r(&addr, ip, sizeof(ip));
      if (r.mac_bound)
        std::snprintf(target, sizeof(target), "%02X:%02X:%02X:%02X:%02X:%02X", r.mac[0],r.mac[1],r.mac[2],r.mac[3],r.mac[4],r.mac[5]);
      else std::snprintf(target, sizeof(target), "%s", ip);
      std::snprintf(line, sizeof(line), "%s{\"protocol\":%u,\"port\":%u,\"target\":\"%s\",\"ip\":\"%s\",\"dest\":%u,\"enabled\":%s,\"dynamic\":%s,\"status\":\"%s\"}",
        first?"":",", r.protocol,r.external_port,target,ip,r.internal_port,r.enabled?"true":"false",r.dynamic?"true":"false",
        is_reserved_(r.protocol,r.external_port)?"RESERVED PORT":!r.enabled?"DISABLED":(conflict_mask_ & (uint32_t{1} << i))?"CONFLICT":(active_mask_ & (uint32_t{1} << i))?"ACTIVE":r.mac_bound&&!r.internal_ip?"OFFLINE":"INACTIVE");
      data += line; first = false;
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
  data += "],\"result\":\"" + web_result_ + "\"";
  if (ap_switch_) {
    data += ",\"ap_requested\":";
    data += ap_requested_reported_ ? "true" : "false";
    data += ",\"ap_up\":";
    data += ap_reported_ ? "true" : "false";
  }
#ifdef USE_WISP_PERFORMANCE
  if (!performance_json_.empty()) data += ",\"performance\":" + performance_json_;
#endif
  data += "}";
#ifdef USE_WISP_PERFORMANCE
  ++json_count_;
#endif
#ifdef USE_WISP_PERFORMANCE
  const uint32_t elapsed = micros() - json_started;
#endif
#ifdef USE_WISP_PERFORMANCE
  if (elapsed > json_max_) json_max_ = elapsed;
#endif
  std::lock_guard<std::mutex> lock(web_mutex_);
  web_snapshot_.swap(data);
  web_dirty_ = false;
}

}  // namespace esphome::wisp_port_forwarding
