#pragma once
#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/core/component.h"
#include "esphome/core/defines.h"
#include "rate.h"
#ifdef BRIDGE_PINNED
#include "esphome/components/switch/switch.h"
#include "esphome/components/button/button.h"
#include "esphome/core/gpio.h"
#include "pin.h"
#endif

namespace esphome::single_client_bridge {
#ifdef BRIDGE_PINNED
class Bridge;
class ModeSwitch : public switch_::Switch {
 public:
  void write_state(bool state) override;
};
class MacButton : public button::Button {
 public:
  explicit MacButton(Bridge *bridge) : bridge_(bridge) {}
 protected:
  void press_action() override;
  Bridge *bridge_;
};
#endif
class Bridge : public Component {
 public:
  float get_setup_priority() const override {
#ifdef BRIDGE_AUTO_MAC
    // After network/event loop creation, before WiFiComponent::setup().
    return setup_priority::WIFI + 1.0f;
#else
    return setup_priority::AFTER_WIFI;
#endif
  }
  void set_mac_text(text_sensor::TextSensor *mac, text_sensor::TextSensor *source) {
    mac_ = mac;
    source_ = source;
  }
#ifdef BRIDGE_PINNED
  void set_controls(ModeSwitch *mode, binary_sensor::BinarySensor *alarm) {
    mode_ = mode;
    alarm_ = alarm;
  }
  void set_reset_button(InternalGPIOPin *pin, uint32_t hold_ms) {
    reset_button_ = pin;
    reset_hold_ms_ = hold_ms;
  }
  void pairing();
#endif
  void setup() override;
  void on_shutdown() override;
  void set_metric(unsigned i, sensor::Sensor *s) { metrics_[i] = s; }
  void set_flag(unsigned i, binary_sensor::BinarySensor *s) { flags_[i] = s; }

 protected:
  sensor::Sensor *metrics_[BRIDGE_METRIC_COUNT]{};
  binary_sensor::BinarySensor *flags_[BRIDGE_FLAG_COUNT]{};
#ifdef BRIDGE_PINNED
  InternalGPIOPin *reset_button_{};
  uint32_t reset_hold_ms_{};
  e12::HoldButton hold_button_{};
  ModeSwitch *mode_{};
  binary_sensor::BinarySensor *alarm_{};
  const char *status_{"Waiting"};
#endif
  Rates rates_{};
  text_sensor::TextSensor *mac_{}, *source_{};
  void report_mac_(const char *source);
#ifdef BRIDGE_AUTO_MAC
  void learn_tick_();
  uint32_t started_{}, stopped_at_{};
  bool restarting_{}, waiting_{true};
#endif
  void report_();
  void report_flags_();
};
}  // namespace esphome::single_client_bridge
