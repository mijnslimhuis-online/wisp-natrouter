#pragma once

#include "esphome/core/component.h"
#include "esphome/components/switch/switch.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/core/preferences.h"
#include <cstdint>
#ifdef USE_WISP_LEASE_CACHE
#include "../wisp_ethernet_lan/queue_backoff.h"
#ifdef WISP_STABLE_FIRST
#include "../wisp_ethernet_lan/lease_cache.h"
#endif
#endif
#ifdef USE_SENSOR
#include "esphome/components/sensor/sensor.h"
#endif
#include <atomic>
#include <functional>
#include <esp_netif.h>
#ifndef ARP_TABLE_SIZE
#include "lwip/opt.h"
#endif
#include <mutex>
#include <string>
#include <vector>

namespace esphome::wisp_port_forwarding {

// Keep the requested AP state separate from the state reported by the driver.
/// Controls the downstream AP. Published switch state follows intent even during radio startup.
class WispAPSwitch : public switch_::Switch {
 public:
  /// Restore the configured switch policy once from the parent setup, defaulting to on.
  void setup_control();
  /// Apply the request when the radio is ready and sample the AP netif on the main loop.
  void reconcile();
  /// @return Last observed driver state, possibly behind the request.
  bool actual_ap_up() const { return actual_ap_up_; }
  /// @return Desired AP state, including requests deferred during initialization.
  bool requested_ap_up() const { return requested_; }

 protected:
  /// Record @p state and attempt reconciliation immediately. The parent retries periodically.
  void write_state(bool state) override;
  bool requested_{true};
  bool ap_initialized_{false};
  bool actual_ap_up_{false};
  bool mismatch_reported_{false};
};

/// Owns rule configuration, target discovery and lwIP port map reconciliation.
/// Ports are host-order numbers. Protocol is 6 (TCP) or 17 (UDP). IPv4 integers use
/// network byte order. ESPHome owns attached entities for the component lifetime.
class WispPortForwarding : public Component {
 public:
  // Code generation calls this before adding YAML rules. A dynamic table
  // reserves all slots once so edits never reallocate under rules_mutex_.
  /// Preallocate @p count slots before any insertions. This does not enforce the limit.
  void reserve_rules(size_t count) { rules_.reserve(count); }
  /// Protect a local listener keyed by @p protocol and @p port during generated setup.
  void reserve_port(uint8_t protocol, uint16_t port) { reserved_ports_.push_back((uint32_t(protocol) << 16) | port); }
  /// Append a fixed YAML mapping from @p external_port to @p internal_ip and @p internal_port.
  /// The IPv4 string is parsed immediately. Invalid syntax leaves the vector unchanged.
  void add_rule(uint8_t protocol, uint16_t external_port, const char *internal_ip,
                uint16_t internal_port);
  /// Append a fixed YAML mapping to @p internal_port on a colon-separated @p mac.
  /// Copy the six bytes now and resolve the destination IPv4 during operation.
  void add_mac_rule(uint8_t protocol, uint16_t external_port, const char *mac,
                    uint16_t internal_port);
  /// Set the periodic safety check interval in milliseconds. Dirty events may run sooner.
  void set_reconciliation_interval(uint32_t value) { reconciliation_interval_ = value; }
  /// Set the inventory sampling interval in milliseconds before setup.
  void set_client_interval(uint32_t value) { client_interval_ = value; }
  /// Allow runtime edits. Set @p restore to persist and reload dynamic rules.
  void enable_dynamic(bool restore) { dynamic_enabled_ = true; restore_dynamic_ = restore; }
  /// Create or replace a dynamic rule on the main loop. Acquires rules_mutex_ internally.
  /// @param target IPv4 or MAC text copied into the runtime representation.
  /// @param enabled Whether reconciliation may install the requested mapping.
  /// @return True when accepted in RAM. Installation and preference writes follow separately.
  bool update_dynamic(uint8_t protocol, uint16_t external_port, const std::string &target,
                      uint16_t internal_port, bool enabled);
  /// Mark the dynamic protocol/port pair for removal on the main loop.
  /// @return False if no matching editable entry was found. Reclamation waits for lwIP.
  bool delete_dynamic(uint8_t protocol, uint16_t external_port);
  /// Attach the optional AP controller before setup. Ethernet LAN has no downstream AP.
  void set_ap_switch(WispAPSwitch *ap_switch) { this->ap_switch_ = ap_switch; }
  /// Borrow the optional text entity for rule summaries.
  void set_forward_status(text_sensor::TextSensor *sensor) { this->forward_status_ = sensor; }
  /// Borrow the optional text entity for the downstream inventory.
  void set_client_status(text_sensor::TextSensor *sensor) { this->client_status_ = sensor; }
#ifdef USE_SENSOR
  /// Bind a diagnostic entity to the zero-based COUNTERS position in wisp/sensor.py.
  void set_count_sensor(uint8_t index, sensor::Sensor *entity) {
    if (index < 7) count_sensors_[index] = entity;
  }
#endif
  /// Initialize inventory, dynamic preferences, event listeners and main-loop timers.
  void setup() override;
#ifdef USE_WISP_LEASE_CACHE
  /// Sleep between one-shot renewal checks. Only the application task queues reconciliation.
  void loop() override;
#ifdef WISP_STABLE_FIRST
  /// Best-effort final checkpoint while preferences are still available.
  void on_safe_shutdown() override;
#endif
#endif
  /// @return An independent JSON copy under web_mutex_, or a startup placeholder.
  std::string web_snapshot();
  /// Queue one HTTP edit by value. Call only after validating request fields.
  /// @param action Either save or delete. A delete uses only the old key.
  /// @param old_proto Existing protocol number, or zero for creation.
  /// @param old_port Existing external port, or zero for creation.
  /// @param proto Proposed protocol number.
  /// @param port Proposed WAN port.
  /// @param target Destination IPv4 or MAC text, at most 17 characters.
  /// @param dest Destination service port.
  /// @param enabled Requested administrative state.
  /// @return False if disabled, busy or oversized. True means queued for web_tick_().
  bool web_command(const std::string &action, uint8_t old_proto, uint16_t old_port, uint8_t proto, uint16_t port, const std::string &target, uint16_t dest, bool enabled);
  /// Request API registration during setup in a web-enabled build.
#ifdef USE_WISP_WEB_RESERVATIONS
  /// Queue a bounded reservation edit in the same single slot as forwarding commands.
  bool web_reservation(const std::string &action, const std::string &mac, const std::string &ip,
                       const std::string &label, uint32_t revision);
#endif
  void enable_web() { web_enabled_ = true; }
  /// Log the configured component summary without modifying installed rules.
  void dump_config() override;
  /// Run after native WiFi setup. Interface readiness is checked again at runtime.
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

 protected:
  // Runtime only. Keep the aggregate initializer prefix through owned stable.
  // observed_ip is the last reported candidate. installed_ip/port identify
  // the mapping we own even if a new destination is awaiting validation.
  /// One vector slot. Distinguish the requested endpoint from the installed mapping during edits.
  struct Rule {
    uint8_t protocol;
    uint16_t external_port;
    uint32_t internal_ip;
    uint16_t internal_port;
    bool owned{false};
    uint8_t mac[6]{};
    bool mac_bound{false};
    uint16_t installed_port{0};
    bool dynamic{false};
    bool enabled{true};
    bool deleted{false};
    bool report{false};
#ifdef USE_WISP_LEASE_CACHE
    bool interrupted{false}, renewing{false};
    uint8_t renewal_checks{0};
    const char *renewal_probe{"NONE"};
#ifdef WISP_STABLE_FIRST
    enum class Presence : uint8_t { NEW, ONLINE, RETRY_ONE, RETRY_FIVE, OFFLINE };
    Presence presence{Presence::NEW};
    uint8_t manual_host_hint{0};  // Probe only. Survives ARP ageing before the next checkpoint.
    uint32_t presence_ms{0};  // Last probe or first live validation, unsigned uptime.
#endif
#endif
#ifdef USE_WISP_PROBE_MISSING_ARP
    bool probed{false};
#endif
#ifdef USE_WISP_ETH_LAN
    uint32_t ambiguous_a{0}, ambiguous_b{0};
#endif
    uint32_t installed_ip{0};
    const char *reason{"PENDING"};
    uint32_t observed_ip{0}, lease{0}, changed_ms{0};
#ifdef USE_WISP_LEASE_CACHE
    // First loss is latched until the next gap. Totals cover this instance.
    // These are static reason strings, never references into a live ARP row.
    const char *gap_reason{"NONE"}, *ack_neighbor{"UNKNOWN"}, *ack_probe{"UNKNOWN"};
    int32_t ack_age_ms{-1};
    uint32_t gap_ip{0}, gap_lease{0}, recovered_ms{0};
    uint32_t lost_ms{0}, gaps{0}, gap_ms{0}, longest_ms{0};
#endif
#ifdef USE_WISP_PROBE_MISSING_ARP
    uint32_t probe_ms{0};
#endif
  };
  // Reservations are immutable after code generation and safe to read from lwIP.
  std::vector<uint32_t> reserved_ports_;
  /// @return Whether this protocol/port pair belongs to a configured local listener.
  bool is_reserved_(uint8_t protocol, uint16_t port) const;
  bool restoring_{false};
  std::string validation_error_;
  /// Submit at most one outstanding TCP/IP callback. A failed submission leaves work dirty.
  void reconcile_();
  /// Copy changed rows under the rule lock and log from the application task.
  void report_changes_();
  /// With rules_mutex_ held, compact unowned tombstones and shift both status masks.
  void reclaim_deleted_();
#ifdef USE_WISP_PROBE_MISSING_ARP
  uint32_t last_probe_ms_{0};
  bool sent_probe_{false};
#endif
  /// Publish changed counters and optional rule text on the application task.
  void publish_forward_status_();
  /// Publish inventory count and optional text from the last application-side sample.
  void publish_clients_();
  /// Consume available downstream observations and resolve MAC rules without waiting for lwIP.
  void refresh_targets_();
#ifdef USE_WISP_LEASE_CACHE
  /// Consume coalesced ARP events and drive bounded follow-up checks on 100 ms ticks.
  void fast_poll_();
  /// Try to enqueue an Ethernet ARP copy. Keep retries bounded on queue saturation.
  void request_snapshot_();
  uint8_t snapshot_retries_{0}, fast_ticks_{0};
#ifdef WISP_STABLE_FIRST
  /// Main task only. Stored hints never enter the DHCP allocator or rule destinations.
  void load_manual_();
  void checkpoint_manual_();
  ESPPreferenceObject manual_pref_;
  wisp_ethernet_lan::Table manual_saved_{};
  // TCP/IP task only. Space ARP requests across all manual clients.
  uint32_t manual_last_ms_{0};
  bool manual_sent_{false};
  std::atomic<uint16_t> manual_probe_report_{0};  // Host octet and send failure bit.
#endif
  uint32_t snapshot_errors_{0};
  wisp_ethernet_lan::QueueBackoff<100> inventory_queue_;
  wisp_ethernet_lan::QueueBackoff<200> mapping_queue_;
  // Coalesce rules sharing a renewed client. Only the TCP/IP task sets this flag.
  std::atomic<bool> renewal_pending_{false}, renewal_active_{false};
  uint8_t renewal_ticks_{0};  // Application task only. The existing timer consumes it.

#endif
  /// TCP/IP producer. @p arg is the live parent. Copy downstream rows before releasing pending.
  static void capture_arp_(void *arg);
  // Single producer (lwIP), single consumer (ESPHome). The pending flag
  // protects the fixed snapshot until the callback has finished writing.
  /// Value copy of an ARP row. No pointer into the lwIP table crosses tasks.
  struct ArpEntry { uint8_t mac[6]; uint32_t ip; };
  // Snapshot size is independent of the 32 forwarding slots. One ARP row
  // may serve many ports. Do not retain more rows than lwIP can expose.
  static constexpr size_t ARP_CAPACITY = ARP_TABLE_SIZE < 32 ? ARP_TABLE_SIZE : 32;
  ArpEntry arp_entries_[ARP_CAPACITY]{};
  size_t arp_count_{0};
  std::atomic<bool> arp_pending_{false};
  std::atomic<bool> arp_ready_{false};
  std::vector<uint8_t> client_sources_;  // 0 unknown, 1 DHCP, 2 ARP, 3 ambiguous

  bool web_enabled_{false};
  // HTTP handlers copy a finished snapshot or enqueue one command. The
  // main task builds in web_buffer_ and swaps only when complete. Never
  // hold web_mutex_ while invoking a command or taking rules_mutex_.
  std::mutex web_mutex_;
  std::string web_snapshot_;
  std::function<void()> web_pending_;
  std::string web_result_;
  /// Take the pending edit under web_mutex_, execute it outside that lock and publish dirty JSON.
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
  /// Resolve ESP-IDF interface keys and flag handle changes for reconciliation.
  void refresh_interfaces_();
  std::atomic<esp_netif_t *> upstream_handle_{nullptr};
  std::atomic<esp_netif_t *> downstream_handle_{nullptr};
  std::vector<esp_netif_pair_mac_ip_t> clients_;
  std::atomic<bool> reconcile_pending_{false};
  /// Serialize surviving dynamic rules into ESPHome preferences when restoration is enabled.
  void save_dynamic_();
  bool preferences_dirty_{false};
  std::atomic<bool> diagnostics_dirty_{true};
  bool web_dirty_{true};
  std::string web_buffer_;
  /// Replay compatible v1 entries through runtime validation after YAML rules are present.
  void load_dynamic_();
  bool dynamic_enabled_{false};
  bool restore_dynamic_{true};
  ESPPreferenceObject dynamic_pref_;
  // Persist this separate v1 representation, never Rule or raw pointers.
  // flags bits 0/1 mean MAC-bound/enabled. A MAC target stores zero IPv4.
  /// One persisted destination. Changes to byte layout require a format migration.
  struct StoredRule {
    uint32_t ip;
    uint16_t external_port, internal_port;
    uint8_t protocol, flags, mac[6];
  };
  /// Fixed preference envelope. Only the first count elements are meaningful.
  struct StoredRules {
    uint32_t version;
    uint32_t count;
    StoredRule rules[32];
  };
  static_assert(sizeof(StoredRules) == 520, "Review NVS format before changing StoredRules");
  /// Replace both masks under rules_mutex_. Bit i corresponds to rules_[i] in this generation.
  void set_status_snapshot_(uint32_t active, uint32_t conflict);
  /// TCP/IP consumer. @p arg is the parent. Try-lock rules, verify route and targets,
  /// update owned lwIP mappings and publish masks. Defer on contention without blocking lwIP.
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
  /// Publish @p count only when a configured entity at @p index has changed value.
  void publish_count_(uint8_t index, unsigned count) {
    if (count_sensors_[index] && last_counts_[index] != static_cast<int>(count)) {
      last_counts_[index] = count;
      count_sensors_[index]->publish_state(count);
    }
  }
#endif
};

}  // namespace esphome::wisp_port_forwarding
