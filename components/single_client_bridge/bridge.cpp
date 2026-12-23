#include "bridge.h"
#ifdef BRIDGE_PINNED
#include "nvs.h"
#include "esp_mac.h"
#endif

#include <atomic>
#include <cstdlib>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_eth.h"
#include "esp_eth_mac_spi.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esphome/core/defines.h"
#include "esphome/core/hal.h"
#include "esphome/core/log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "learning.h"
#include "tx_pipe.h"
#ifdef BRIDGE_AUTO_MAC
#include "esphome/components/wifi/wifi_component.h"
#include "esphome/core/preferences.h"
#endif

#if ESP_IDF_VERSION != ESP_IDF_VERSION_VAL(5, 5, 6) || !CONFIG_IDF_TARGET_ESP32S3
#error E12.7.3 requires ESP-IDF 5.5.6 on ESP32-S3
#endif

namespace esphome::single_client_bridge {
using namespace e12;
static const char *const TAG = "bridge1273";
static constexpr IP management = E122_IP;
#ifdef BRIDGE_AUTO_MAC
static portMUX_TYPE mac_lock = portMUX_INITIALIZER_UNLOCKED;
static Learning learner{};
#ifdef BRIDGE_PINNED
static Pin pin;
static std::atomic<bool> enabled{}, durable{}, matched{}, mismatch{};
// Distinguish an empty slot from failures reading a previously pinned client.
static esp_err_t pin_store(Mac &value, bool write) {
  nvs_handle_t handle;
  esp_err_t rc = nvs_open("scbridge", NVS_READWRITE, &handle);
  if (rc != ESP_OK) return rc == ESP_ERR_NVS_NOT_FOUND ? ESP_FAIL : rc;
  size_t size = value.size();
  if (write) {
    rc = nvs_set_blob(handle, "pin", value.data(), size);
    if (rc == ESP_OK) rc = nvs_commit(handle);
  } else {
    rc = nvs_get_blob(handle, "pin", value.data(), &size);
    if (rc == ESP_OK && (size != value.size() || (!unicast(value) && value != Mac{}))) rc = ESP_FAIL;
  }
  nvs_close(handle);
  return rc;
}
#else
static ESPPreferenceObject mac_pref;
#endif
static Mac saved_mac{};
static Mac selected() {
  portENTER_CRITICAL(&mac_lock);
  Mac mac = learner.current;
  portEXIT_CRITICAL(&mac_lock);
  return mac;
}
#else
static constexpr Mac selected() { return E122_MAC; }
#endif
static std::atomic<esp_netif_t *> sta{nullptr};
static esp_eth_handle_t eth{};
static std::atomic<unsigned> link_losses{};
static std::atomic<bool> ready{}, cable{}, online{}, conflict{};
static std::atomic<unsigned> generation{}, up{}, down{}, stale{}, rejected{}, wrong_mac{};
static std::atomic<unsigned> arp_up{}, arp_down{}, dhcp_up{}, dhcp_down{};
static std::atomic<uint32_t> bytes_up{}, bytes_down{};
static std::atomic<unsigned> queue_up{}, queue_down{}, errors_up{}, errors_down{}, oversized{};
using Pipe = TxPipe<BRIDGE_BUFFERS>;
static Pipe to_wifi, to_eth;
static uint32_t now_us() { return static_cast<uint32_t>(esp_timer_get_time()); }

static void change(std::atomic<bool> &state, bool value) {
  if (state.exchange(value) != value) ++generation;
}
static bool active() {
#ifdef BRIDGE_PINNED
  if (!enabled || !durable || !matched || mismatch) return false;
#endif
  return ready && cable && online && !conflict;
}

#ifdef BRIDGE_PINNED
void ModeSwitch::write_state(bool state) {
  portENTER_CRITICAL(&mac_lock);
  change(enabled, state);
  if (!state) {
    learner.pending = {};
    learner.locked = false;
    pin.matched = false;
    change(matched, false);
  }
  portEXIT_CRITICAL(&mac_lock);
  publish_state(state);
}
void MacButton::press_action() { bridge_->pairing(); }

void Bridge::pairing() {
  if (!ready) return;
  portENTER_CRITICAL(&mac_lock);
  pin.request(learner);
  const bool waiting = pin.phase == Pin::Phase::WAIT_DOWN;
  portEXIT_CRITICAL(&mac_lock);
  if (waiting) report_mac_("Waiting for cable disconnect");
}
#endif

static Out receive(In from, const uint8_t *p, size_t n) {
  const unsigned epoch = generation.load();
  const Split split{selected(), management, E122_BROADCAST};
  if (from == In::WIRE && n >= 14 && !same(p + 6, split.client)) ++wrong_mac;
  Out out = split.decide(from, p, n, active());
  if (out == Out::CONFLICT) change(conflict, true);
  if (out == Out::DROP) ++rejected;
  if (out == Out::PEER || out == Out::BOTH) {
    auto &pipe = from == In::WIRE ? to_wifi : to_eth;
    if (n > 1514)
      ++oversized;
    else if (!pipe.push(p, n, epoch, now_us()))
      ++(from == In::WIRE ? queue_up : queue_down);
  }
  return out;
}

extern "C" esp_err_t __real_esp_wifi_start();
extern "C" esp_err_t __wrap_esp_wifi_start() {
  // The driver must be initialized and the STA disabled at this point.
  change(online, false);
  auto mac = selected();
#ifdef BRIDGE_PINNED
  if (!unicast(mac) && esp_read_mac(mac.data(), ESP_MAC_WIFI_STA) != ESP_OK) return ESP_FAIL;
#endif
  esp_err_t rc = unicast(mac) ? esp_wifi_set_mac(WIFI_IF_STA, mac.data()) : ESP_OK;
  if (rc != ESP_OK) ESP_LOGE(TAG, "MAC setup failed: %s. Management only", esp_err_to_name(rc));
  sta.store(esp_netif_get_handle_from_ifkey("WIFI_STA_DEF"));
  return __real_esp_wifi_start();
}

extern "C" esp_err_t __real_esp_netif_receive(esp_netif_t *, void *, size_t, void *);
extern "C" esp_err_t __wrap_esp_netif_receive(esp_netif_t *net, void *data, size_t len, void *eb) {
  if (!ready || !online || net != sta.load() || !data || !eb)
    return __real_esp_netif_receive(net, data, len, eb);
  auto out = receive(In::STA, static_cast<uint8_t *>(data), len);
  if (out == Out::LOCAL || out == Out::BOTH) return __real_esp_netif_receive(net, data, len, eb);
  esp_netif_free_rx_buffer(net, eb);
  return ESP_OK;
}

static esp_err_t wire_rx(esp_eth_handle_t, uint8_t *buf, uint32_t len, void *) {
#ifdef BRIDGE_AUTO_MAC
  if (cable) {
    const auto src = candidate(buf, len);
    portENTER_CRITICAL(&mac_lock);
#ifdef BRIDGE_PINNED
    if (enabled && unicast(src) && (!pin.matched || learner.current != src)) {
      pin.observe(learner, src);
      change(matched, pin.matched);
      change(mismatch, pin.mismatch);
    }
#else
    learner.observe(src);
#endif
    const bool waiting = learner.pending != Mac{} || learner.current == Mac{};
    portEXIT_CRITICAL(&mac_lock);
    if (waiting) {
      free(buf);
      return ESP_OK;
    }
  }
#endif
  receive(In::WIRE, buf, len);
  free(buf);
  return ESP_OK;
}
static void transmit(void *arg) {
  auto &pipe = *static_cast<Pipe *>(arg);
  const bool to_sta = &pipe == &to_wifi;
  const auto from = to_sta ? In::WIRE : In::STA;
  for (;;) {
    Frame *f = pipe.pop();
    if (!f) continue;
    if (!active() || f->epoch != generation.load()) {
      ++stale;
      pipe.release(f);
      continue;
    }
    const auto start = now_us();
    auto rc =
        to_sta ? esp_netif_transmit(sta.load(), f->bytes, f->len) : esp_eth_transmit(eth, f->bytes, f->len);
    const auto end = now_us();
    if (rc != ESP_OK) {
      ++(to_sta ? errors_up : errors_down);
    } else {
      ++(to_sta ? up : down);
      (to_sta ? bytes_up : bytes_down).fetch_add(f->len, std::memory_order_relaxed);
      if (be16(f->bytes + 12) == 0x0806) ++(to_sta ? arp_up : arp_down);
      if (dhcp(f->bytes, f->len, from)) ++(to_sta ? dhcp_up : dhcp_down);
    }
    pipe.complete(f, start, end);
  }
}
static void event(void *, esp_event_base_t base, int32_t id, void *data) {
  if (base == WIFI_EVENT) {
    if (id == WIFI_EVENT_STA_DISCONNECTED || id == WIFI_EVENT_STA_STOP) change(online, false);
  } else if (base == ETH_EVENT && data && *static_cast<esp_eth_handle_t *>(data) == eth) {
    if (id == ETHERNET_EVENT_CONNECTED || id == ETHERNET_EVENT_DISCONNECTED || id == ETHERNET_EVENT_STOP) {
      const bool connected = id == ETHERNET_EVENT_CONNECTED;
#ifdef BRIDGE_AUTO_MAC
      portENTER_CRITICAL(&mac_lock);
#ifdef BRIDGE_PINNED
      pin.link(learner, connected);
      change(matched, pin.matched);
      change(mismatch, pin.mismatch);
#else
      learner.link(connected);
#endif
      portEXIT_CRITICAL(&mac_lock);
#endif
      if (id == ETHERNET_EVENT_DISCONNECTED && cable.load()) ++link_losses;
      change(cable, connected);
    }
  }
}
#define CHECK(call)                                        \
  do {                                                     \
    esp_err_t rc = (call);                                 \
    if (rc != ESP_OK) {                                    \
      ESP_LOGE(TAG, "%s: %s", #call, esp_err_to_name(rc)); \
      return false;                                        \
    }                                                      \
  } while (0)
static bool init_wire() {
  if (!to_wifi.init() || !to_eth.init()) return false;
#if E122_INTERRUPT_PIN >= 0
  auto isr = gpio_install_isr_service(0);
  if (isr != ESP_OK && isr != ESP_ERR_INVALID_STATE) return false;
#endif
#ifndef E122_SHARED
  spi_bus_config_t bus{};
  bus.mosi_io_num = E122_MOSI_PIN;
  bus.miso_io_num = E122_MISO_PIN;
  bus.sclk_io_num = E122_CLK_PIN;
  bus.quadwp_io_num = bus.quadhd_io_num = -1;
  bus.data4_io_num = bus.data5_io_num = bus.data6_io_num = bus.data7_io_num = -1;
  CHECK(spi_bus_initialize(E122_HOST, &bus, SPI_DMA_CH_AUTO));
#endif
  spi_device_interface_config_t dev{};
  dev.clock_speed_hz = E122_CLOCK;
  dev.spics_io_num = E122_CS_PIN;
  dev.queue_size = 20;
  eth_w5500_config_t chip = ETH_W5500_DEFAULT_CONFIG(E122_HOST, &dev);
  chip.int_gpio_num = E122_INTERRUPT_PIN;
  chip.poll_period_ms = E122_POLL_MS;
  eth_mac_config_t mc = ETH_MAC_DEFAULT_CONFIG();
  eth_phy_config_t pc = ETH_PHY_DEFAULT_CONFIG();
  pc.reset_gpio_num = E122_RESET_PIN;
  pc.phy_addr = 1;
  auto *mac = esp_eth_mac_new_w5500(&chip, &mc);
  auto *phy = esp_eth_phy_new_w5500(&pc);
  if (!mac || !phy) return false;
  esp_eth_config_t cfg = ETH_DEFAULT_CONFIG(mac, phy);
#ifdef BRIDGE_PINNED
  cfg.check_link_period_ms = 100;  // Observe short cable swaps during the reset delay.
#endif
  cfg.stack_input = wire_rx;
  CHECK(esp_eth_driver_install(&cfg, &eth));
  auto addr = selected();
  addr[0] |= 2;
  addr[5] ^= 1;
  CHECK(esp_eth_ioctl(eth, ETH_CMD_S_MAC_ADDR, addr.data()));
  bool yes = true;
  CHECK(esp_eth_ioctl(eth, ETH_CMD_S_PROMISCUOUS, &yes));
  CHECK(esp_eth_ioctl(eth, ETH_CMD_S_ALL_MULTICAST, &yes));
  CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, event, nullptr));
  CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, event, nullptr));
  CHECK(esp_eth_start(eth));
  TaskHandle_t first = nullptr;
  if (xTaskCreate(transmit, "e125_wifi", 4096, &to_wifi, 5, &first) != pdPASS) return false;
  if (xTaskCreate(transmit, "e125_eth", 4096, &to_eth, 5, nullptr) != pdPASS) {
    vTaskDelete(first);
    return false;
  }
  return true;
}
#undef CHECK

void Bridge::report_flags_() {
#ifdef BRIDGE_PINNED
  alarm_->publish_state(mismatch.load());
#endif
  flags_[BRIDGE_IDX_ACTIVE]->publish_state(active());
  auto *losses = metrics_[BRIDGE_IDX_LINK_LOSSES];
  const unsigned count = link_losses.load();
  if (!losses->has_state() || losses->state != count) losses->publish_state(count);
  flags_[BRIDGE_IDX_CABLE]->publish_state(cable.load());
  flags_[BRIDGE_IDX_ONLINE]->publish_state(online.load());
  flags_[BRIDGE_IDX_CONFLICT]->publish_state(conflict.load());
}

void Bridge::report_() {
  // Publish from the ESPHome loop only, never from a network callback.
  auto publish = [this](unsigned index, float value) {
    auto *s = metrics_[index];
    if (!s->has_state() || s->state != value) s->publish_state(value);
  };
  if (rates_.sample(millis(), bytes_up.load(), bytes_down.load())) {
    publish(BRIDGE_IDX_UPLOAD, rates_.upload);
    publish(BRIDGE_IDX_DOWNLOAD, rates_.download);
  }
  const auto u = to_wifi.sample(), d = to_eth.sample();
  publish(BRIDGE_IDX_PEAK_UP, u.buffers);
  publish(BRIDGE_IDX_PEAK_DOWN, d.buffers);
  publish(BRIDGE_IDX_WAIT_UP, u.wait_us);
  publish(BRIDGE_IDX_WAIT_DOWN, d.wait_us);
  publish(BRIDGE_IDX_TX_UP, u.tx_us);
  publish(BRIDGE_IDX_TX_DOWN, d.tx_us);
  ESP_LOGI(TAG, "Peaks up/down: buffers=%u/%u (limit %d each) wait_us=%u/%u driver_us=%u/%u", u.buffers,
           d.buffers, BRIDGE_BUFFERS, u.wait_us, d.wait_us, u.tx_us, d.tx_us);
  publish(BRIDGE_IDX_HEAP_FREE, heap_caps_get_free_size(MALLOC_CAP_8BIT));
  publish(BRIDGE_IDX_HEAP_MIN, heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));
  publish(BRIDGE_IDX_HEAP_LARGEST, heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
  publish(BRIDGE_IDX_RESET_REASON, static_cast<unsigned>(esp_reset_reason()));
  publish(BRIDGE_IDX_FRAMES_UP, up.load());
  publish(BRIDGE_IDX_FRAMES_DOWN, down.load());
  publish(BRIDGE_IDX_ARP_UP, arp_up.load());
  publish(BRIDGE_IDX_ARP_DOWN, arp_down.load());
  publish(BRIDGE_IDX_DHCP_UP, dhcp_up.load());
  publish(BRIDGE_IDX_DHCP_DOWN, dhcp_down.load());
  publish(BRIDGE_IDX_QUEUE_UP, queue_up.load());
  publish(BRIDGE_IDX_QUEUE_DOWN, queue_down.load());
  publish(BRIDGE_IDX_ERRORS_UP, errors_up.load());
  publish(BRIDGE_IDX_ERRORS_DOWN, errors_down.load());
  publish(BRIDGE_IDX_OVERSIZED, oversized.load());
  publish(BRIDGE_IDX_STALE, stale.load());
  publish(BRIDGE_IDX_FILTERED, rejected.load());
  publish(BRIDGE_IDX_WRONG_MAC, wrong_mac.load());
}

void Bridge::report_mac_(const char *source) {
  auto mac = selected();
  char text[18] = "Unknown";
  if (unicast(mac))
    snprintf(text, sizeof(text), "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4],
             mac[5]);
  mac_->publish_state(text);
  source_->publish_state(source);
  ESP_LOGI(TAG, "Client MAC %s (%s)", text, source);
}

#ifdef BRIDGE_AUTO_MAC
// Changes to the radio, preferences and ESPHome entities run on the main loop.
// No blocking calls inside the cross-core lock or in the Ethernet RX callback.
void Bridge::learn_tick_() {
  auto *wifi_sta = wifi::global_wifi_component;
  if (!ready || !wifi_sta->is_ready()) return;
  const uint32_t now = millis();
  if (restarting_) {
    if (uint32_t(now - stopped_at_) < 300) return;
    restarting_ = false;
    wifi_sta->enable();
    return;
  }

#ifdef BRIDGE_PINNED
  // The event handler latches link loss even if the client reconnects
  // before the next tick. Only the main loop writes flash or cycles WiFi.
  portENTER_CRITICAL(&mac_lock);
  const auto phase = pin.phase;
  if (phase == Pin::Phase::CLEAR) {
    change(durable, false);
    change(online, false);
    change(matched, false);
  }
  portEXIT_CRITICAL(&mac_lock);
  if (phase == Pin::Phase::WAIT_DOWN) return;
  if (phase == Pin::Phase::CLEAR) {
    Mac empty{};
    const bool ok = pin_store(empty, true) == ESP_OK;
    const uint32_t cleared_at = millis();
    portENTER_CRITICAL(&mac_lock);
    pin.cleared(learner, ok, cleared_at);
    portEXIT_CRITICAL(&mac_lock);
    waiting_ = false;
    if (!ok) {
      report_mac_("Reset failed - blocked");
      return;
    }
    saved_mac = {};
    // Keep management connected through the delay. Forwarding is gated by
    // durable=false. A ready replacement needs just one radio restart.
    report_flags_();
    report_mac_("Ethernet disconnected - relearning in 7s");
    return;
  }
#endif
  portENTER_CRITICAL(&mac_lock);
#ifdef BRIDGE_PINNED
  const bool elapsed = pin.finish_delay(now);
  if (pin.phase != Pin::Phase::IDLE) {
    portEXIT_CRITICAL(&mac_lock);
    return;
  }
#endif
  if (learner.pending != Mac{}) change(online, false);
  const bool changed = learner.apply();
#ifdef BRIDGE_PINNED
  if (changed) {
    pin.matched = true;
    change(matched, true);
  }
#endif
  const bool fallback = waiting_ && learner.fallback_due(now, started_);
  portEXIT_CRITICAL(&mac_lock);
#ifdef BRIDGE_PINNED
  if (elapsed && !changed) {
    report_mac_("Waiting for new client");
    // No candidate yet. Return management to the board STA address.
    wifi_sta->disable();
    stopped_at_ = millis();
    restarting_ = true;
    return;
  }
#endif
  if (!changed && !fallback) return;
  waiting_ = false;
  if (fallback) {
    ESP_LOGI(TAG, "No wired client after 30s, starting management with factory STA MAC");
    wifi_sta->enable();
    return;
  }
  change(online, false);
  ++generation;
#ifdef BRIDGE_PINNED
  Mac next = selected();
  if (pin_store(next, true) != ESP_OK) {
    status_ = "Save failed - blocked";
    report_mac_(status_);
    if (wifi_sta->is_disabled()) wifi_sta->enable();
    return;
  }
  saved_mac = next;
  change(durable, true);
  status_ = "Learned";
#endif
  if (!wifi_sta->is_disabled()) {
    wifi_sta->disable();
    stopped_at_ = millis();
    restarting_ = true;
  }
  report_mac_("Learned");
  if (!restarting_) wifi_sta->enable();
}

#ifndef BRIDGE_PINNED
static void persist_verified(const Mac &mac) {
  if (mac == saved_mac || !unicast(mac)) return;
  static uint32_t last_attempt;
  static bool attempted;
  const uint32_t now = millis();
  if (attempted && uint32_t(now - last_attempt) < 10000) return;
  attempted = true;
  last_attempt = now;
  if (mac_pref.save(&mac) && global_preferences->sync()) {
    saved_mac = mac;
    ESP_LOGI(TAG, "Verified client MAC saved");
  } else {
    ESP_LOGW(TAG, "Cannot save client MAC, retrying later");
  }
}
#endif
#endif

void Bridge::setup() {
#ifdef BRIDGE_PINNED
  if (reset_button_ != nullptr) {
    reset_button_->setup();
    set_interval(20, [this] {
      if (hold_button_.sample(reset_button_->digital_read(), millis(), reset_hold_ms_)) {
        ESP_LOGI(TAG, "Physical MAC reset button held");
        pairing();
      }
    });
  }
  mode_->write_state(mode_->get_initial_state_with_restore_mode().value_or(true));
  const auto rc = pin_store(saved_mac, false);
  if (rc != ESP_OK) saved_mac = {};
  pin.restore(learner, saved_mac, rc == ESP_ERR_NVS_NOT_FOUND);
  if (rc == ESP_OK && unicast(saved_mac)) {
    durable = true;
    status_ = "Restored";
  } else if (rc != ESP_ERR_NVS_NOT_FOUND) {
    status_ = rc == ESP_OK ? "Press Reset client MAC" : "Storage error - blocked";
  }
  waiting_ = rc == ESP_ERR_NVS_NOT_FOUND && enabled;
  report_mac_(status_);
#elif defined(BRIDGE_AUTO_MAC)
  mac_pref = global_preferences->make_preference<Mac>(0x53434201U, true);
  if (mac_pref.load(&saved_mac) && unicast(saved_mac)) {
    learner.current = saved_mac;
    waiting_ = false;
  } else {
    saved_mac = {};
  }
  report_mac_(waiting_ ? "Waiting" : "Restored");
#else
  report_mac_("Manual");
#endif
  rates_ = {millis(), bytes_up.load(), bytes_down.load()};
  report_flags_();
  report_();
  set_interval(BRIDGE_SAMPLE_MS, [this] { report_(); });
  if (!init_wire()) {
    ESP_LOGE(TAG, "W5500 initialization failed, management only");
    mark_failed();
    return;
  }
#ifdef BRIDGE_AUTO_MAC
  started_ = millis();
  if (waiting_) wifi::global_wifi_component->set_enable_on_boot(false);
  set_interval(100, [this] { learn_tick_(); });
#endif
  ready = true;
  ESP_LOGI(TAG, "E12.7.3 W5500 SPI%d clock=%d Hz CS=%d INT=%d poll=%d ms reset=%d", int(E122_HOST) + 1,
           E122_CLOCK, E122_CS_PIN, E122_INTERRUPT_PIN, E122_POLL_MS, E122_RESET_PIN);
  set_interval(1000, [this] {
    auto *net = sta.load();
    Mac driver{}, iface{};
    esp_netif_ip_info_t info{};
    const Mac client = selected();
    bool ok = unicast(client) && net && esp_netif_is_netif_up(net) &&
              esp_wifi_get_mac(WIFI_IF_STA, driver.data()) == ESP_OK && driver == client &&
              esp_netif_get_mac(net, iface.data()) == ESP_OK && iface == client &&
              esp_netif_get_ip_info(net, &info) == ESP_OK && !memcmp(&info.ip.addr, management.data(), 4);
    change(online, ok);
#if defined(BRIDGE_AUTO_MAC) && !defined(BRIDGE_PINNED)
    if (ok && cable && !conflict) persist_verified(client);
#endif
  });
  // Publish link transitions independently of the slower STA verification.
  set_interval(50, [this] {
    static unsigned previous = ~0U;
    const unsigned epoch = generation.load();
    if (previous == epoch) return;
    previous = epoch;
    report_flags_();
    ESP_LOGI(TAG, "Ethernet link=%s losses=%u STA verified=%d active=%d",
             cable.load() ? "UP" : "DOWN", link_losses.load(), int(online.load()), int(active()));
    if (conflict) ESP_LOGE(TAG, "Management IP conflict. Fix address and reboot.");
  });
  set_interval(15000, [] {
    ESP_LOGI(TAG, "queue drops up/down=%u/%u TX errors up/down=%u/%u oversized=%u", queue_up.load(),
             queue_down.load(), errors_up.load(), errors_down.load(), oversized.load());
    ESP_LOGI(TAG, "ARP up/down=%u/%u DHCP up/down=%u/%u", arp_up.load(), arp_down.load(), dhcp_up.load(),
             dhcp_down.load());
    ESP_LOGI(TAG,
             "active=%d to_wifi=%u to_eth=%u full=%u tx_error=%u stale=%u filtered=%u wrong_mac=%u heap=%u",
             int(active()), up.load(), down.load(), queue_up.load() + queue_down.load(),
             errors_up.load() + errors_down.load(), stale.load(), rejected.load(), wrong_mac.load(),
             unsigned(esp_get_free_heap_size()));
  });
}
void Bridge::on_shutdown() { change(ready, false); }
}  // namespace esphome::single_client_bridge
