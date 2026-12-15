#pragma once

#include "esphome/core/component.h"
#include "esphome/components/switch/switch.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/core/preferences.h"
#include <cstdint>
#ifdef USE_SENSOR
#include "esphome/components/sensor/sensor.h"
#endif
#include <atomic>
#include <functional>
#include <esp_netif.h>
#include <mutex>
#include <string>
#include <vector>

namespace esphome::wisp_port_forwarding {

// Keep the requested AP state separate from the state reported by the driver.
class WispAPSwitch : public switch_::Switch {
 public:
  void setup_control();
  void reconcile();
  bool actual_ap_up() const { return actual_ap_up_; }
  bool requested_ap_up() const { return requested_; }

 protected:
  void write_state(bool state) override;
  bool requested_{true};
  bool ap_initialized_{false};
  bool actual_ap_up_{false};
  bool mismatch_reported_{false};
};

class WispPortForwarding : public Component {
 public:
  void reserve_port(uint8_t protocol, uint16_t port) { reserved_ports_.push_back((uint32_t(protocol) << 16) | port); }
  void add_rule(uint8_t protocol, uint16_t external_port, const char *internal_ip,
                uint16_t internal_port);
  void add_mac_rule(uint8_t protocol, uint16_t external_port, const char *mac,
                    uint16_t internal_port);
  void set_reconciliation_interval(uint32_t value) { reconciliation_interval_ = value; }
  void set_client_interval(uint32_t value) { client_interval_ = value; }
  void enable_dynamic(bool restore) { dynamic_enabled_ = true; restore_dynamic_ = restore; }
  bool update_dynamic(uint8_t protocol, uint16_t external_port, const std::string &target,
                      uint16_t internal_port, bool enabled);
  bool delete_dynamic(uint8_t protocol, uint16_t external_port);
  void set_ap_switch(WispAPSwitch *ap_switch) { this->ap_switch_ = ap_switch; }
  void set_forward_status(text_sensor::TextSensor *sensor) { this->forward_status_ = sensor; }
  void set_client_status(text_sensor::TextSensor *sensor) { this->client_status_ = sensor; }
#ifdef USE_SENSOR
  void set_count_sensor(uint8_t index, sensor::Sensor *entity) {
    if (index < 7) count_sensors_[index] = entity;
  }
#endif
  void setup() override;
  std::string web_snapshot();
  bool web_command(const std::string &action, uint8_t old_proto, uint16_t old_port, uint8_t proto, uint16_t port, const std::string &target, uint16_t dest, bool enabled);
  void enable_web() { web_enabled_ = true; }
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

 protected:
  struct Rule {
    uint8_t protocol;
    uint16_t external_port;
    uint32_t internal_ip;
    uint16_t internal_port;
    bool owned{false};
    uint8_t mac[6]{};
    bool mac_bound{false};
    uint32_t installed_ip{0};
    uint16_t installed_port{0};
    bool dynamic{false};
    bool enabled{true};
    bool deleted{false};
  };
  // Reservations are immutable after code generation and safe to read from lwIP.
  std::vector<uint32_t> reserved_ports_;
  bool is_reserved_(uint8_t protocol, uint16_t port) const;
  bool restoring_{false};
  std::string validation_error_;
  void reconcile_();
  void publish_forward_status_();
  void publish_clients_();
  void refresh_targets_();
  static void capture_arp_(void *arg);
  // Single producer (lwIP), single consumer (ESPHome). The pending flag
  // protects the fixed snapshot until the callback has finished writing.
  struct ArpEntry { uint8_t mac[6]; uint32_t ip; };
  static constexpr size_t ARP_CAPACITY = 32;
  ArpEntry arp_entries_[ARP_CAPACITY]{};
  size_t arp_count_{0};
  std::atomic<bool> arp_pending_{false};
  std::atomic<bool> arp_ready_{false};
  std::vector<uint8_t> client_sources_;  // 0 unknown, 1 DHCP, 2 ARP, 3 ambiguous

  bool web_enabled_{false};
  std::mutex web_mutex_;
  std::string web_snapshot_;
  std::function<void()> web_pending_;
  std::string web_result_;
  void web_tick_();
  uint32_t client_interval_{3000};
  uint32_t reconciliation_interval_{30000};
  uint32_t last_reconciliation_{0};
  std::atomic<bool> network_dirty_{true};
#ifdef USE_WISP_PERFORMANCE
  std::atomic<uint32_t> reconcile_duration_{0};
  std::atomic<uint32_t> reconcile_count_{0};
  uint32_t dhcp_duration_{0}, dhcp_max_{0};
  std::atomic<uint32_t> reconcile_max_{0}, reconcile_skipped_{0}, reconcile_failed_{0};
  uint32_t arp_failed_{0};
  uint32_t json_count_{0}, json_max_{0};
  std::string performance_json_;
#endif
  bool ap_reported_{false}, ap_requested_reported_{false};
  std::vector<esp_netif_pair_mac_ip_t> previous_clients_;
  std::vector<uint8_t> previous_sources_;
  esp_netif_t *sta_handle_{nullptr};
  esp_netif_t *ap_handle_{nullptr};
  std::vector<esp_netif_pair_mac_ip_t> clients_;
  std::atomic<bool> reconcile_pending_{false};
  void save_dynamic_();
  bool preferences_dirty_{false};
  std::atomic<bool> diagnostics_dirty_{true};
  bool web_dirty_{true};
  std::string web_buffer_;
  void load_dynamic_();
  bool dynamic_enabled_{false};
  bool restore_dynamic_{true};
  ESPPreferenceObject dynamic_pref_;
  struct StoredRule {
    uint32_t ip;
    uint16_t external_port, internal_port;
    uint8_t protocol, flags, mac[6];
  };
  struct StoredRules {
    uint32_t version;
    uint32_t count;
    StoredRule rules[32];
  };
  void set_status_snapshot_(uint32_t active, uint32_t conflict);
  static void reconcile_callback_(void *arg);
  std::vector<Rule> rules_;
  WispAPSwitch *ap_switch_{nullptr};
  text_sensor::TextSensor *forward_status_{nullptr};
  // Transfer only a small status snapshot between lwIP and ESPHome threads.
  std::mutex rules_mutex_;
  uint32_t active_mask_{0};
  uint32_t conflict_mask_{0};
  std::string last_status_;
  text_sensor::TextSensor *client_status_{nullptr};
  std::string last_clients_;
#ifdef USE_SENSOR
  sensor::Sensor *count_sensors_[7]{};
  int last_counts_[7]{-1, -1, -1, -1, -1, -1, -1};
  void publish_count_(uint8_t index, unsigned count) {
    if (count_sensors_[index] && last_counts_[index] != static_cast<int>(count)) {
      last_counts_[index] = count;
      count_sensors_[index]->publish_state(count);
    }
  }
#endif
};

}  // namespace esphome::wisp_port_forwarding
