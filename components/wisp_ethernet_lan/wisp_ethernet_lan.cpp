// SPDX-License-Identifier: GPL-3.0-only
// WiFi WAN and isolated Ethernet LAN test for ESPHome 2026.11.2 / ESP-IDF 5.5.6.
#include "wisp_ethernet_lan.h"
#include "queue_backoff.h"
#ifdef USE_WISP_LEASE_CACHE
#include "lease_cache.h"
#ifdef USE_WISP_RESERVATIONS
#include "reservations.h"
#include <mutex>
#endif
#include "esphome/core/preferences.h"
#include "lwip/etharp.h"
#endif
#include "esphome/core/hal.h"
#include <atomic>
#include <cstring>
#include <cstdint>
#include "esphome/core/log.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "lwip/netif.h"
#include "lwip/dns.h"
#include "lwip/lwip_napt.h"
#include "lwip/tcpip.h"
#include "dhcpserver/dhcpserver.h"

#if !CONFIG_LWIP_DHCPS || CONFIG_LWIP_DHCPS_ADD_DNS
#error "Ethernet LAN requires DHCP server support without automatic DNS advertisement"
#endif

namespace esphome::wisp_ethernet_lan {
namespace {
// ESPHome permits one Ethernet interface and one instance of this component.
static constexpr const char *TAG = "wisp_ethernet_lan";
static std::atomic<bool> pending{false};
static std::atomic<unsigned> acks{0}, mismatches{0};

static dhcps_t *server = nullptr;
static netif *bound = nullptr;

#ifdef USE_WISP_LEASE_CACHE
// Only the TCP/IP thread changes cache after setup. snapshot crosses to the
// application loop under the same pending flag as Sample.
static Cache cache;
#ifdef USE_WISP_RESERVATIONS
static ReservationTable reservations;
static uint16_t reservation_revision = 0;
#ifdef USE_WISP_WEB_RESERVATIONS
static std::mutex reservation_mutex;
static ESPPreferenceObject reservation_pref;
#endif
#endif
// Indexed exactly like cache.table. No NVS changes or pointers to live ARP rows.
/// Static diagnostic labels for the corresponding cache slot. Age comes from Cache::observed.
struct AckTrace {
  const char *neighbor;
  const char *probe;
  const char *retry{nullptr};
};
static AckTrace traces[SLOTS]{};
static Table snapshot, saved;
static ESPPreferenceObject pref;
static uint32_t last_checkpoint;
static unsigned probes, hints_skipped;
static std::atomic<bool> arp_event{false};
static std::atomic<unsigned> ack_probes{0}, ack_probe_errors{0};
static uint32_t last_ack_probe;
static bool ack_sent;

static std::atomic<unsigned> rejected{0};
static uint8_t pool;
constexpr unsigned WIDTH = 16;
static_assert(CONFIG_LWIP_DHCPS_MAX_STATION_NUM <= WIDTH);
static_assert(DHCPS_LEASE_UNIT == 60 && DHCPS_LEASE_TIME_DEF == 120);

/// @return Last octet of a network-order address in 192.168.77.0/24, otherwise zero.
static uint8_t local_host(uint32_t addr) {
  const uint32_t ip = lwip_ntohl(addr);
  return (ip >> 8) == 0xC0A84D ? uint8_t(ip) : 0;
}

#ifndef WISP_STABLE_FIRST
/// TCP/IP task. Exclude cached hosts and visible LAN neighbors at startup.
/// @return First host of a free WIDTH-sized range, or zero if none fits.
static uint8_t choose_pool(netif *lan) {
  bool busy[256]{};
  for (auto &row : cache.table.rows) busy[row.host] = true;
  for (unsigned j = 0; j < ARP_TABLE_SIZE; ++j) {
    ip4_addr_t *ip = nullptr;
    netif *iface = nullptr;
    eth_addr *mac = nullptr;
    if (etharp_get_entry(j, &ip, &iface, &mac) && iface == lan && ip)
      busy[local_host(ip->addr)] = true;
  }
  return pool_start(busy, WIDTH);
}

#endif
/// Avoid probing a restored address when this MAC is already visible elsewhere
/// on the isolated /24. No ownership decision or persistent edit is made here.
/// Called only for a missing hint that would otherwise consume a probe slot.
static bool visible_elsewhere(netif *lan, const Binding &hint) {
  for (size_t j = 0; j < ARP_TABLE_SIZE; ++j) {
    ip4_addr_t *ip = nullptr;
    netif *iface = nullptr;
    eth_addr *mac = nullptr;
    if (!etharp_get_entry(j, &ip, &iface, &mac) || iface != lan || !ip || !mac) continue;
    const auto host = local_host(ip->addr);
    if (host > 1 && host < 255 && host != hint.host && hint.matches(mac->addr)) return true;
  }
  return false;
}

/// Age restored hints and verify current rows against the live server on the TCP/IP task.
/// Probe missing neighbors in round-robin order. Borrow @p lan only for this call.
static void refresh(netif *lan) {
  static unsigned cursor;
  static uint32_t last_probe;
  static bool sent;
  // Bound startup by completed LAN polls. A quiet boot must not leave the
  // one-second burst available hours later. Only restored slots can defer.
  static unsigned startup_left = SLOTS;
  static uint8_t defer_hint[SLOTS]{};
  const uint32_t spacing = startup_left ? 1000U : 30000U;
  if (startup_left) --startup_left;
  const uint32_t now = millis();
  bool requested = false;
  const unsigned start = cursor;
  for (unsigned n = 0; n < SLOTS; ++n) {
    const unsigned i = (start + n) % SLOTS;
    auto &b = cache.table.rows[i];
    if (!b.host) continue;
    ip4_addr_t address{};
    IP4_ADDR(&address, 192, 168, 77, b.host);
    if (cache.current[i] && lookup_lease(lan, b.mac) != address.addr) {
      cache.erase(i);
      continue;
    }
    if (!cache.current[i] && now - cache.observed[i] >= HINT_MS) {
      cache.erase(i);
      continue;
    }
    struct eth_addr *owner = nullptr;
    const ip4_addr_t *found = nullptr;
    if (etharp_find_addr(lan, &address, &owner, &found) >= 0 && owner) {
      if (!cache.current[i] && !b.matches(owner->addr)) cache.erase(i);
      continue;
    }
    // Keep lease validation and expiry above the cooldown. Live DHCP rows
    // bypass it immediately. This only throttles background hint recovery.
    if (!cache.current[i] && defer_hint[i]) {
      --defer_hint[i];
      continue;
    }
    // Give the ACK path exclusive use of this binding for its bounded retry.
    if (cache.current[i] && now - cache.observed[i] <= 1000U && traces[i].probe &&
        std::strcmp(traces[i].probe, "SENT") == 0) continue;
    // One directed request per second during boot, then at most one per
    // 30 seconds overall. A missing reply never frees an address.
    if (requested || (sent && now - last_probe < spacing)) continue;
    if (!cache.current[i] && visible_elsewhere(lan, b)) {
      defer_hint[i] = 29;  // Check again on the 30th completed poll.
      ++hints_skipped;
      continue;
    }
    requested = sent = true;
    last_probe = now;
    cursor = (i + 1) % SLOTS;
    ++probes;
    if (etharp_request(lan, &address) == ERR_OK) arp_event.store(true);
  }
}

/// Application task with pending claimed. Save only a changed, completed snapshot.
/// @param shutdown Bypass the time gate. Failed writes leave the saved baseline unchanged.
static void checkpoint(bool shutdown) {
  const uint32_t now = millis();
  if (!shutdown && now - last_checkpoint < CHECKPOINT_MS) return;
  last_checkpoint = now;
  if (snapshot == saved) return;
  Record r{};
  r.table = snapshot;
  r.checksum = r.digest();
  if (pref.save(&r) && global_preferences->sync()) {
    saved = snapshot;
    ESP_LOGI(TAG, "E11.13 NVS saved=%u", saved.count());
  } else {
    ESP_LOGW(TAG, "E11.13 NVS write failed, retry next checkpoint");
  }
}
#endif

// IDF calls this on every successful ACK. Do not retain packet pointers.
// In IDF 5.5.6 send_ack() can remove the temporary static ARP row before
// this callback. Sample first, then probe. A successful send is not a reply.
// Only cache.current rows are eligible for trace lookup, so a restored
// hint cannot inherit an ACK timestamp or evidence from a previous boot.
/// TCP/IP ACK callback. Check the borrowed @p ip and @p mac against the server in @p arg
/// before updating hints, recording neighbor evidence or requesting an ARP refresh.
static void leased(void *arg, uint8_t ip[4], uint8_t mac[6]) {
  ip4_addr_t result{};
  if (!dhcp_search_ip_on_mac(static_cast<dhcps_t *>(arg), mac, &result) ||
      memcmp(&result.addr, ip, 4) != 0)
    ++mismatches;
#ifdef USE_WISP_LEASE_CACHE
  else {
    Binding b{};
    b.host = local_host(result.addr);
    std::memcpy(b.mac, mac, 6);
    const uint32_t now = millis();
    if (!cache.ack(b, now)) {
      ++rejected;
    } else if (bound && arg == server && netif_is_up(bound) && netif_is_link_up(bound)) {
      struct eth_addr *owner = nullptr;
      const ip4_addr_t *found = nullptr;
      const bool seen = etharp_find_addr(bound, &result, &owner, &found) >= 0 && owner;
      const char *neighbor = !seen ? "MISSING" : b.matches(owner->addr) ? "MATCH" : "OTHER";
      const char *probe = "THROTTLED";
      // IDF may have just removed the unicast ACK's temporary ARP entry.
      // No blocking, allocation of application objects or flash writes here.
      // Limit bursts globally. Normal cache recovery covers skipped probes.
      if (!ack_sent || now - last_ack_probe >= 250U) {
        ack_sent = true;
        last_ack_probe = now;
        ++ack_probes;
        const bool sent_ok = etharp_request(bound, &result) == ERR_OK;
        probe = sent_ok ? "SENT" : "ERROR";
        if (!sent_ok) ++ack_probe_errors;
      }
      for (unsigned i = 0; i < SLOTS; ++i) {
        if (cache.table.rows[i].matches(mac)) {
          traces[i] = {neighbor, probe};
          break;
        }
      }
      arp_event.store(true);
    } else {
      for (unsigned i = 0; i < SLOTS; ++i)
        if (cache.table.rows[i].matches(mac)) traces[i] = {};
    }
  }
#endif
  ++acks;
}

#if !IP_FORWARD || !IP_NAPT
#error "Ethernet LAN requires IPv4 forwarding and NAPT"
#endif

/// One LAN poll handoff. Handles belong to IDF. WAN and DNS addresses are in network order.
struct Sample {
  esp_netif_t *eth{}, *sta{};
  bool client_stopped{};
  uint32_t wan{}, dns{}, global_dns{};
  unsigned dns_restores{};
  bool lan{}, route{}, nat{}, dhcp{};
  unsigned starts{};
  const char *status{"BOOT"};
};
static Sample sample;

/// @return First global resolver in network order, or zero when absent or IPv6.
static uint32_t global_ipv4_dns() {
  const ip_addr_t *current = dns_getserver(0);
  return current && IP_IS_V4(current) ? ip_2_ip4(current)->addr : 0;
}

// IDF 5.5.6 clears global DNS when applying static Ethernet IP settings.
// The WiFi interface can still hold its DHCP-provided resolver. Only restore
// an empty slot while WiFi owns the default route, never from an old offer.
/// Try to repair the global resolver from STA and update @p s. Exclude the downstream subnet.
static void restore_dns(Sample &s, const ip4_addr_t &lan_ip, const ip4_addr_t &mask) {
  const ip_addr_t *current = dns_getserver(0);
  if (current && !ip_addr_isany_val(*current)) return;
  esp_netif_dns_info_t info{};
  if (esp_netif_get_dns_info(s.sta, ESP_NETIF_DNS_MAIN, &info) != ESP_OK ||
      info.ip.type != ESP_IPADDR_TYPE_V4 || !info.ip.u_addr.ip4.addr)
    return;
  ip_addr_t saved{};
  ip_addr_set_ip4_u32_val(saved, info.ip.u_addr.ip4.addr);
  if (ip4_addr_netcmp(ip_2_ip4(&saved), &lan_ip, &mask)) return;
  dns_setserver(0, &saved);
  s.global_dns = global_ipv4_dns();
  if (s.global_dns == info.ip.u_addr.ip4.addr) ++s.dns_restores;
}

// The main loop reads the previous result only after the TCP/IP callback
// releases pending. The server and its lease table stay on that thread.
/// Advance LAN readiness on the TCP/IP task. Write the outcome to @p s on every path.
/// Enable NAPT, start DHCP once and update advertised DNS as interfaces become ready.
static void update(Sample &s) {
  auto *lan = s.eth ? static_cast<netif *>(esp_netif_get_netif_impl(s.eth)) : nullptr;
  auto *wan = s.sta ? static_cast<netif *>(esp_netif_get_netif_impl(s.sta)) : nullptr;
  ip4_addr_t ip{}, mask{};
  IP4_ADDR(&ip, 192, 168, 77, 1);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  s.global_dns = global_ipv4_dns();
  s.lan = lan && netif_is_up(lan) && netif_is_link_up(lan);
  s.wan = wan && netif_is_up(wan) && netif_is_link_up(wan) ? netif_ip4_addr(wan)->addr : 0;
  s.route = s.wan && netif_default == wan;
  s.nat = s.lan && lan->napt;
  s.dhcp = server != nullptr;
  if (server && lan != bound) {
    s.status = "NETIF_CHANGED_REBOOT";
    return;
  }
  if (!s.lan) {
    // A cable pull leaves this board's netif allocated. Stopping dhcps
    // would discard active leases on clients behind the switch.
    s.status = "WAIT_LINK";
    return;
  }
  if (!s.client_stopped || netif_ip4_addr(lan)->addr != ip.addr ||
      netif_ip4_netmask(lan)->addr != mask.addr || netif_ip4_gw(lan)->addr != ip.addr) {
    s.status = "WAIT_LAN_CONFIG";
    return;
  }
  if (!s.wan || !netif_ip4_netmask(wan)->addr || !netif_ip4_gw(wan)->addr) {
    s.status = "WAIT_WIFI";
    return;
  }
  const uint32_t common = mask.addr & netif_ip4_netmask(wan)->addr;
  if ((ip.addr & common) == (s.wan & common)) {
    s.status = "SUBNET_OVERLAP";
    return;
  }
  if (!s.route) {
    s.status = "WAIT_WIFI_ROUTE";
    return;
  }
  if (!s.global_dns) restore_dns(s, ip, mask);
  const ip_addr_t *resolver = dns_getserver(0);
  if (!resolver || !IP_IS_V4(resolver) || !ip_2_ip4(resolver)->addr ||
      ip4_addr_netcmp(ip_2_ip4(resolver), &ip, &mask)) {
    s.status = "WAIT_IPV4_DNS";
    return;
  }
  if (!s.nat) {
    if (!ip_napt_enable_netif(lan, 1) || !lan->napt) {
      s.status = "NAPT_ERROR";
      return;
    }
    s.nat = true;
  }
  if (!server) {
#ifdef USE_WISP_LEASE_CACHE
#ifdef WISP_STABLE_FIRST
    pool = WISP_STABLE_FIRST;
#else
    pool = choose_pool(lan);
#endif
    if (!pool) {
      s.status = "NO_SAFE_POOL";
      return;
    }
    dhcps_lease_t range{};
    range.enable = true;
    IP4_ADDR(&range.start_ip, 192, 168, 77, pool);
    IP4_ADDR(&range.end_ip, 192, 168, 77, (pool + WIDTH - 1));
#endif
    auto *d = dhcps_new();
    // IDF 5.5.6 uses DHCP option IDs 1 (mask) and 6 (DNS offer flag).
    // Gateway option 3 is taken from the Ethernet netif's gateway.
    dhcps_offer_t offer = OFFER_DNS;
    if (!d || dhcps_set_new_lease_cb(d, leased, d) != ERR_OK ||
#ifdef USE_WISP_LEASE_CACHE
        dhcps_set_option_info(d, 50, &range, sizeof(range)) != ERR_OK ||
#endif
        dhcps_set_option_info(d, 1, &mask, sizeof(mask)) != ERR_OK ||
        dhcps_set_option_info(d, 6, &offer, sizeof(offer)) != ERR_OK ||
        dhcps_dns_setserver(d, resolver) != ERR_OK ||
        dhcps_start(d, lan, ip) != ERR_OK) {
      if (d) dhcps_delete(d);
      s.status = "DHCP_ERROR";
      return;
    }
    server = d;
    bound = lan;
    s.dhcp = true;
    ++s.starts;
  } else if (s.dns != ip_2_ip4(resolver)->addr &&
             dhcps_dns_setserver(server, resolver) != ERR_OK) {
    s.status = "DNS_UPDATE_ERROR";
    return;
  }
  s.dns = ip_2_ip4(resolver)->addr;
  s.status = "READY";
}

// Single writer per peak. Only the application loop resets window values.
/// Timing maxima for the component lifetime and the current serial reporting window.
struct Peak {
  std::atomic<uint32_t> high{0}, window{0};
  /// Record elapsed @p us from this metric's single producer.
  void record(uint32_t us) {
    if (us > high.load()) high.store(us);
    auto prev = window.load();
    while (us > prev && !window.compare_exchange_weak(prev, us)) {}
  }
};
static Peak poll_time, queue_time, work_time;
static std::atomic<uint32_t> submitted{0}, busy{0}, failed{0};

/// lwIP queue entry. Resolve interfaces anew, update the sample and release pending last.
static void reconcile(void *) {
  const uint32_t start = micros();
  queue_time.record(start - submitted.load());
  // IDF dispatches these lookups inline on the TCP/IP task. Keep the
  // result scoped to this pass so interface recreation needs no invalidation.
  auto &s = sample;
  s.eth = esp_netif_get_handle_from_ifkey("ETH_DEF");
  s.sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  esp_netif_dhcp_status_t status{};
  s.client_stopped = s.eth && esp_netif_dhcpc_get_status(s.eth, &status) == ESP_OK &&
                     status == ESP_NETIF_DHCP_STOPPED;
  update(sample);
#ifdef USE_WISP_LEASE_CACHE
  if (sample.lan && sample.dhcp && std::strcmp(sample.status, "READY") == 0) refresh(bound);
  snapshot = cache.table;
#endif
  work_time.record(micros() - start);
  pending.store(false);
}

// LAN monitoring retains its one-second cadence after an isolated rejection.
static QueueBackoff<1000> lan_queue;

/// Main-loop timer. Consume the last completed sample and submit at most one callback.
/// Count busy and enqueue failure separately. Never wait for the TCP/IP task to finish.
static void poll() {
  const uint32_t start = micros();
  struct Timer {
    uint32_t start;
    ~Timer() { poll_time.record(micros() - start); }
  } timer{start};
  static unsigned intervals = 0;
  if (++intervals == 60) {
    intervals = 0;
    ESP_LOGI(TAG, "E11.13 LAN peaks_us poll=%u wait=%u work=%u total_busy=%u total_failed=%u",
             unsigned(poll_time.window.exchange(0)), unsigned(queue_time.window.exchange(0)),
             unsigned(work_time.window.exchange(0)), unsigned(busy.load()), unsigned(failed.load()));
  }
  if (!lan_queue.ready(millis())) return;
  if (pending.exchange(true)) {
    ++busy;
    return;
  }
#ifdef USE_WISP_LEASE_CACHE
  checkpoint(false);
#endif
  static Sample last;
  static unsigned ticks = 0, old_acks = 0, old_errors = 0;
  const unsigned total = acks.load(), errors = mismatches.load();
  auto &s = sample;
  if (++ticks >= 60 || s.status != last.status || s.wan != last.wan ||
      s.route != last.route || s.lan != last.lan || s.dns != last.dns ||
      s.global_dns != last.global_dns || s.dns_restores != last.dns_restores ||
      s.nat != last.nat || total != old_acks || errors != old_errors) {
    ip4_addr_t w{}, d{}, g{};
    w.addr = s.wan;
    d.addr = s.dns;
    g.addr = s.global_dns;
    char wan_text[16]{}, dns_text[16]{}, global_text[16]{};
    ip4addr_ntoa_r(&w, wan_text, sizeof(wan_text));
    ip4addr_ntoa_r(&d, dns_text, sizeof(dns_text));
    ip4addr_ntoa_r(&g, global_text, sizeof(global_text));
    ESP_LOGI(TAG, "%s LAN=%d WAN=%s WiFiRoute=%d NAPT=%d DHCP=%d starts=%u GlobalDNS=%s "
                  "OfferedDNS=%s restores=%u ACK=%u MAC_mismatch=%u",
             s.status, s.lan, wan_text, s.route, s.nat, s.dhcp, s.starts, global_text,
             dns_text, s.dns_restores, total, errors);
#ifdef USE_WISP_LEASE_CACHE
    ESP_LOGI(TAG, "E11.13 cache=%u pool_start=%u probes=%u rejected=%u dirty=%d ack_probes=%u ack_probe_errors=%u hint_skips=%u",
             snapshot.count(), unsigned(pool), probes, rejected.load(), !(snapshot == saved),
             ack_probes.load(), ack_probe_errors.load(), hints_skipped);
#endif
    last = s;
    old_acks = total;
    old_errors = errors;
    ticks = 0;
  }
  submitted.store(micros());
  const auto rc = tcpip_try_callback(reconcile, nullptr);
  if (rc != ERR_OK) {
    ++failed;
    pending.store(false);
    lan_queue.reject(millis());
    ESP_LOGW(TAG, "LAN enqueue rc=%d streak=%u retry_ms=%u at_ms=%u", int(rc),
             unsigned(lan_queue.streak), unsigned(lan_queue.delay_ms()), unsigned(lan_queue.last_ms));
  } else if (lan_queue.streak) {
    const auto count = lan_queue.streak;
    const auto elapsed = lan_queue.recover(millis());
    ESP_LOGI(TAG, "LAN enqueue recovered failures=%u elapsed_ms=%u max_streak=%u max_recovery_ms=%u",
             unsigned(count), unsigned(elapsed), unsigned(lan_queue.peak_streak), unsigned(lan_queue.peak_recovery_ms));
  }
}

}  // namespace

uint32_t lookup_lease(const void *interface, const uint8_t mac[6]) {
  if (!server || !interface || interface != bound) return 0;
  uint8_t key[6];
  std::memcpy(key, mac, sizeof(key));
  ip4_addr_t result{};
  return dhcp_search_ip_on_mac(server, key, &result) ? result.addr : 0;
}

#ifdef USE_WISP_LEASE_CACHE
bool take_arp_event() { return arp_event.exchange(false); }

int32_t ack_context(const uint8_t mac[6], uint32_t lease, uint32_t now,
                    const char *&neighbor, const char *&probe) {
  neighbor = probe = "UNKNOWN";
  const auto host = local_host(lease);
  if (!host) return -1;
  for (unsigned i = 0; i < SLOTS; ++i) {
    const auto &row = cache.table.rows[i];
    if (!cache.current[i] || row.host != host || !row.matches(mac)) continue;
    const auto age = now - cache.observed[i];
    if (age >= HINT_MS || !traces[i].neighbor) return -1;
    neighbor = traces[i].neighbor;
    probe = traces[i].probe;
    return static_cast<int32_t>(age);
  }
  return -1;
}

const char *retry_renewal(const uint8_t mac[6], uint32_t lease, uint32_t ack_ms, uint32_t now) {
  // The caller already checked route, live lease and absence of conflicting rows.
  // Never send on behalf of an old ACK or an expired/restored cache entry.
  const auto host = local_host(lease);
  if (!bound || host < 2 || host == 255 || now - ack_ms > 1000U) return "STALE";
  for (unsigned i = 0; i < SLOTS; ++i) {
    const auto &row = cache.table.rows[i];
    if (!cache.current[i] || row.host != host || !row.matches(mac)) continue;
    auto &trace = traces[i];
    if (cache.observed[i] != ack_ms || !trace.probe || std::strcmp(trace.probe, "SENT") != 0)
      return "STALE";
    if (trace.retry) return trace.retry;
    if (now - ack_ms < 250U) return "WAIT";
    // A retry never delays a new client's original ACK probe.
    static uint32_t last_retry;
    static bool sent;
    if (sent && now - last_retry < 250U) return "WAIT";
    sent = true;
    last_retry = now;
    ip4_addr_t address{};
    address.addr = lease;
    trace.retry = etharp_request(bound, &address) == ERR_OK ? "SENT" : "ERROR";
    return trace.retry;
  }
  return "STALE";
}

void remember_arp_target(const void *interface, const uint8_t mac[6], uint32_t previous) {
  const uint8_t old = local_host(previous);
  if (!bound || interface != bound || old < 2 || old == 255) return;
  for (unsigned i = 0; i < SLOTS; ++i) {
    const auto &row = cache.table.rows[i];
    if (!cache.current[i] || !row.matches(mac)) continue;
    // A native offer can appear in the server table before ACK. Only an
    // accepted ACK creates a current row. Preserve known DHCP history.
    if (!cache.previous[i] && row.host != old && local_host(lookup_lease(interface, mac)) == row.host)
      cache.previous[i] = old;
    return;
  }
}

bool superseded(const void *interface, const uint8_t *mac, uint32_t ip) {
  const uint8_t host = local_host(ip);
  return interface == bound && host && cache.superseded(mac, host);
}

void EthernetLanRouter::on_safe_shutdown() {
  if (!pending.exchange(true)) checkpoint(true);
}
#endif

LanTiming lan_timing() {
  return {poll_time.high.load(), queue_time.high.load(), work_time.high.load(), busy.load(), failed.load()};
}

#ifdef USE_WISP_RESERVATIONS
void EthernetLanRouter::add_reservation(const char *mac, const char *ip, const char *hostname) {
  if (const char *error = reservations.change("yaml", mac, ip, hostname))
    ESP_LOGE(TAG, "Invalid generated reservation: %s", error);
}

#ifdef USE_WISP_WEB_RESERVATIONS
const char *edit_reservation(const std::string &action, const std::string &mac,
                             const std::string &ip, const std::string &label, uint32_t revision) {
  if (revision != reservation_revision) return "Reservations changed. Refresh and retry";
  if (action == "yaml") return "Invalid action";
  // Single writer on the application task. Keep validation, serialization
  // and flash operations outside the short lock used by the DHCP reader.
  auto next = reservations;
  if (const char *error = next.change(action, mac, ip, label)) return error;
  if (std::memcmp(&next.data, &reservations.data, sizeof(next.data)) == 0) return "Reservation unchanged";
  for (unsigned i = 0; i < 16; ++i)
    if (next.fixed & (1U << i)) next.data.rows[i] = {};
  if (!reservation_pref.save(&next.data)) return "Reservation storage failed";
  for (unsigned i = 0; i < 16; ++i)
    if (next.fixed & (1U << i)) next.data.rows[i] = reservations.data.rows[i];
  {
    std::lock_guard<std::mutex> lock(reservation_mutex);
    reservations = next;
  }
  ++reservation_revision;
  return action == "unreserve" ? "Reservation removed" : "Reservation saved for next DHCP exchange";
}
#endif

void append_reservations(std::string &json) {
  char line[160];
  std::snprintf(line, sizeof(line), ",\"pool_first\":%u,\"reservation_revision\":%u,\"reservation_editable\":",
                unsigned(WISP_STABLE_FIRST), unsigned(reservation_revision));
  json += line;
#ifdef USE_WISP_WEB_RESERVATIONS
  json += "true";
#else
  json += "false";
#endif
  json += ",\"reservations\":[";
  bool first = true;
  for (unsigned i = 0; i < 16; ++i) {
    const auto &row = reservations.data.rows[i];
    if (row.empty()) continue;
    const auto *m = row.mac;
    std::snprintf(line, sizeof(line),
                  "%s{\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"ip\":\"192.168.77.%u\",\"hostname\":\"%s\",\"yaml\":%s}",
                  first ? "" : ",", m[0], m[1], m[2], m[3], m[4], m[5], WISP_STABLE_FIRST + i, row.label,
                  (reservations.fixed & (1U << i)) ? "true" : "false");
    json += line;
    first = false;
  }
  json += ']';
}
#endif

void EthernetLanRouter::setup() {
#ifdef USE_WISP_WEB_RESERVATIONS
  reservation_pref = global_preferences->make_preference<ReservationRecord>(0x57525331U);
  ReservationRecord web{};
  if (reservation_pref.load(&web)) {
    const auto ignored = reservations.restore(web);
    if (ignored) ESP_LOGW(TAG, "Ignored %u incompatible or conflicting web reservations", ignored);
  }
#endif
#ifdef USE_WISP_RESERVATIONS
  unsigned configured = 0;
  for (const auto &row : reservations.data.rows) configured += !row.empty();
  ESP_LOGI(TAG, "E11.13 DHCP reservations=%u", configured);
#endif
#ifdef USE_WISP_LEASE_CACHE
#ifdef WISP_STABLE_FIRST
  ESP_LOGI(TAG, "E11.13 stable DHCP pool %u-%u", unsigned(WISP_STABLE_FIRST), unsigned(WISP_STABLE_FIRST + WIDTH - 1));
#endif
  pref = global_preferences->make_preference<Record>(0x574C414EU);
  Record r{};
  if (pref.load(&r)) {
    if (r.valid()) cache.table = snapshot = saved = r.table;
    else ESP_LOGW(TAG, "E11.13 incompatible or damaged lease hints ignored");
  }
  last_checkpoint = millis();
  ESP_LOGI(TAG, "E11.13 NVS hints=%u checkpoint=15min T1=300 T2=600 lease=7200", saved.count());
#endif
  // WiFi, Ethernet and DNS can become ready in any order.
  this->set_interval("lan", 1000, []() { poll(); });
}

}  // namespace esphome::wisp_ethernet_lan

#ifdef USE_WISP_LEASE_CACHE
extern "C" int wisp_lan_server(const void *value) {
  return value == esphome::wisp_ethernet_lan::server;
}
#endif

#ifdef WISP_STABLE_FIRST
// Called from the IDF post-state hook, on the TCP/IP thread only.
extern "C" uint8_t wisp_pick_host(const uint8_t *mac, uint16_t occupied, uint8_t proposed,
                                  int discover, int use_arp) {
  using namespace esphome::wisp_ethernet_lan;
  uint8_t observed = 0;
  bool ambiguous = false;
  for (unsigned j = 0; j < ARP_TABLE_SIZE; ++j) {
    ip4_addr_t *ip = nullptr;
    netif *iface = nullptr;
    eth_addr *owner = nullptr;
    if (!etharp_get_entry(j, &ip, &iface, &owner) || iface != bound || !ip || !owner) continue;
    const uint8_t host = local_host(ip->addr);
    if (std::memcmp(owner->addr, mac, 6) == 0) {
      // Count distinct addresses even outside the pool. Repeated copies
      // of one row are harmless. Never change a valid native ACK via ARP.
      if (!host || (observed && observed != host)) ambiguous = true;
      observed = host;
      continue;
    }
    if (host >= WISP_STABLE_FIRST && host < WISP_STABLE_FIRST + WIDTH)
      occupied |= 1U << (host - WISP_STABLE_FIRST);
  }
  const uint8_t candidate = use_arp && !ambiguous ? observed : 0;
#ifdef USE_WISP_RESERVATIONS
#ifdef USE_WISP_WEB_RESERVATIONS
  std::lock_guard<std::mutex> lock(reservation_mutex);
#endif
  return reservations.pick(cache.table, mac, occupied, proposed, discover, candidate);
#else
  return select_host(cache.table, WISP_STABLE_FIRST, mac, occupied, proposed, discover, candidate);
#endif
}
#endif
