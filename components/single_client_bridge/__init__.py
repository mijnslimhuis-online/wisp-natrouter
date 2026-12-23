"""E12.7.3, W5500 on ESP32-S3."""
from ipaddress import IPv4Network, IPv4Address
import esphome.codegen as cg
import esphome.config_validation as cv
import esphome.final_validate as fv
from esphome import pins
from esphome.components import esp32, spi, sensor, binary_sensor, text_sensor, button, switch
from esphome.core import CORE

DEPENDENCIES = ["esp32", "wifi"]
CONFLICTS_WITH = ["ethernet", "wisp_port_forwarding", "wisp_ethernet_lan"]
Bridge = cg.esphome_ns.namespace("single_client_bridge").class_("Bridge", cg.Component)
# Keep the original wiring when using an unmodified E12.1 YAML.
WAVESHARE = {
    "clk_pin": 13, "mosi_pin": 11, "miso_pin": 12, "cs_pin": 14,
    "interrupt_pin": 10, "reset_pin": 9,
}
BUS_PINS = ("clk_pin", "mosi_pin", "miso_pin")


def validate_bus(hw):
    if "spi_id" in hw:
        if any(key in hw for key in (*BUS_PINS, "interface")):
            raise cv.Invalid("spi_id supplies interface, clk_pin, mosi_pin and miso_pin")
    else:
        for key in BUS_PINS:
            if key not in hw:
                raise cv.Invalid(f"Missing {key} for dedicated W5500 bus")
        hw.setdefault("interface", "spi2")
    if "interrupt_pin" in hw and "polling_interval" in hw:
        raise cv.Invalid("Choose interrupt_pin or polling_interval, never both")
    if "interrupt_pin" not in hw:
        period = hw.get("polling_interval", cv.positive_time_period_milliseconds("10ms"))
        if not 1 <= period.total_milliseconds <= 4294967:
            raise cv.Invalid("Polling interval must be 1..4294967 ms")
        hw["polling_interval"] = period
    used = [hw[k] for k in WAVESHARE if k in hw]
    if len(set(used)) != len(used):
        raise cv.Invalid("Use distinct GPIOs for W5500 signals")
    return hw


HW_SCHEMA = cv.All(cv.Schema({
    cv.Optional("type", default="W5500"): cv.one_of("W5500", upper=True),
    cv.Optional("interface"): cv.one_of("spi2", "spi3", lower=True),
    cv.Optional("spi_id"): cv.use_id(spi.SPIComponent),
    cv.Optional("clk_pin"): pins.internal_gpio_output_pin_number,
    cv.Optional("mosi_pin"): pins.internal_gpio_output_pin_number,
    cv.Optional("miso_pin"): pins.internal_gpio_input_pin_number,
    cv.Required("cs_pin"): pins.internal_gpio_output_pin_number,
    cv.Optional("interrupt_pin"): pins.internal_gpio_input_pin_number,
    cv.Optional("reset_pin"): pins.internal_gpio_output_pin_number,
    cv.Optional("polling_interval"): cv.positive_time_period_milliseconds,
    cv.Optional("clock_speed", default="20MHz"): cv.All(
        cv.frequency, cv.int_range(min=8000000, max=80000000)),
}), validate_bus)


def bus_host(hw, full):
    buses = full.get("spi", [])
    if "spi_id" in hw:
        for bus in buses:
            if bus["id"] == hw["spi_id"]:
                if spi.CONF_INTERFACE_INDEX not in bus:
                    raise cv.Invalid("W5500 requires hardware SPI")
                return spi.get_spi_interface(bus[spi.CONF_INTERFACE_INDEX])
        raise cv.Invalid("Unknown spi_id")
    host = hw["interface"].upper() + "_HOST"
    if any(spi.CONF_INTERFACE_INDEX in bus and
           spi.get_spi_interface(bus[spi.CONF_INTERFACE_INDEX]) == host for bus in buses):
        raise cv.Invalid("SPI host already in use. Reference it with spi_id or select another host")
    return host


AUTO_LOAD = ["sensor", "binary_sensor", "text_sensor", "button", "switch"]

# Name, native unit, HA device class. Counters start again at boot.
METRICS = {
    "peak_up": ("Peak buffers to WiFi", "frames", None),
    "peak_down": ("Peak buffers to Ethernet", "frames", None),
    "wait_up": ("Max queue wait to WiFi", "µs", None),
    "wait_down": ("Max queue wait to Ethernet", "µs", None),
    "tx_up": ("Max driver time to WiFi", "µs", None),
    "tx_down": ("Max driver time to Ethernet", "µs", None),
    "upload": ("Bridge upload", "Mbit/s", "data_rate"),
    "download": ("Bridge download", "Mbit/s", "data_rate"),
    "heap_free": ("Free heap", "B", "data_size"),
    "heap_min": ("Minimum free heap", "B", "data_size"),
    "heap_largest": ("Largest free block", "B", "data_size"),
    "link_losses": ("Ethernet link losses", "events", None),
    "reset_reason": ("Reset reason code", None, None),
}
COUNTERS = {
    "frames_up": "Frames to WiFi", "frames_down": "Frames to Ethernet",
    "arp_up": "ARP to WiFi", "arp_down": "ARP to Ethernet",
    "dhcp_up": "DHCP to WiFi", "dhcp_down": "DHCP to Ethernet",
    "queue_up": "Queue drops to WiFi", "queue_down": "Queue drops to Ethernet",
    "errors_up": "TX errors to WiFi", "errors_down": "TX errors to Ethernet",
    "oversized": "Oversized frames", "stale": "Stale frames",
    "filtered": "Filtered frames", "wrong_mac": "Unexpected client MAC",
}
FLAGS = {
    "active": ("Bridge active", "connectivity"),
    "online": ("WiFi MAC and IP verified", "connectivity"),
    "cable": ("Ethernet link", "connectivity"),
    "conflict": ("Management IP conflict", "problem"),
}
DIAGNOSTICS = cv.Schema({
    cv.Optional("mac_address", default={"name": "Client MAC"}):
        text_sensor.text_sensor_schema(entity_category="diagnostic"),
    cv.Optional("mac_source", default={"name": "Client MAC source"}):
        text_sensor.text_sensor_schema(entity_category="diagnostic"),
    cv.Optional("update_interval", default="15s"): cv.All(
        cv.positive_time_period_milliseconds,
        cv.Range(min=cv.TimePeriodMilliseconds(milliseconds=1000),
                 max=cv.TimePeriodMilliseconds(milliseconds=60000))),
    **{cv.Optional(key, default={"name": name}): sensor.sensor_schema(
        accuracy_decimals=3 if device == "data_rate" else 0,
        entity_category="diagnostic",
        **({"device_class": device} if device else {}),
        **({"unit_of_measurement": unit, "state_class": "measurement"} if unit else {}))
       for key, (name, unit, device) in METRICS.items()},
    **{cv.Optional(key, default={"name": name}): sensor.sensor_schema(
        accuracy_decimals=0, entity_category="diagnostic",
        state_class="total_increasing", unit_of_measurement="frames")
       for key, name in COUNTERS.items()},
    **{cv.Optional(key, default={"name": name}): binary_sensor.binary_sensor_schema(
        device_class=device, entity_category="diagnostic")
       for key, (name, device) in FLAGS.items()},
})

ns = cg.esphome_ns.namespace("single_client_bridge")
ModeSwitch = ns.class_("ModeSwitch", switch.Switch)
MacButton = ns.class_("MacButton", button.Button)


def reset_button_pin(value):
    """Short form is a normally open switch to ground. False releases the pin."""
    if value is False:
        return False
    if value is True:
        raise cv.Invalid("Specify a GPIO or false for reset_button_pin")
    if not isinstance(value, dict):
        value = {"number": value}
    return pins.internal_gpio_input_pullup_pin_schema(
        {"inverted": True, **value}
    )


CONTROLS = cv.Schema({
    cv.Optional("reset_button_pin", default="GPIO0"): reset_button_pin,
    cv.Optional("reset_hold_time", default="3s"): cv.All(
        cv.positive_time_period_milliseconds,
        cv.Range(min=cv.TimePeriodMilliseconds(milliseconds=500),
                 max=cv.TimePeriodMilliseconds(milliseconds=30000))),
    cv.Optional("enabled", default={"name": "Bridge enabled"}):
        switch.switch_schema(ModeSwitch, block_inverted=True, entity_category="config",
                             default_restore_mode="RESTORE_DEFAULT_ON"),
    cv.Optional("reset", default={"name": "Reset client MAC"}):
        button.button_schema(MacButton, entity_category="config"),
    cv.Optional("mismatch", default={"name": "Unexpected client MAC"}):
        binary_sensor.binary_sensor_schema(device_class="problem", entity_category="diagnostic"),
})


def controls(config):
    if config["client_mac"] == "learn_once":
        if "controls" not in config:
            config["controls"] = CONTROLS({})
    elif "controls" in config:
        raise cv.Invalid("controls requires client_mac: learn_once")
    return config


CONFIG_SCHEMA = cv.All(cv.Schema({
    cv.Optional("controls"): CONTROLS,
    cv.GenerateID(): cv.declare_id(Bridge),
    cv.Optional("ethernet", default=lambda: WAVESHARE.copy()): HW_SCHEMA,
    cv.Optional("diagnostics", default={}): DIAGNOSTICS,
    cv.Optional("buffers_per_direction", default=16): cv.int_range(min=4, max=24),
    cv.Required("client_mac"): cv.Any(cv.one_of("auto", "learn_once", lower=True), cv.mac_address),
}).extend(cv.COMPONENT_SCHEMA), controls)


def validate(config):
    full = fv.full_config.get()
    wifi = full["wifi"]
    if str(esp32.get_esp32_variant()) != "ESP32S3" or full["esp32"]["framework"]["type"] != "esp-idf":
        raise cv.Invalid("E12.7.3 requires ESP32-S3 and ESP-IDF")
    if "ap" in wifi or "manual_ip" not in wifi or len(wifi["networks"]) != 1 or "manual_ip" in wifi["networks"][0]:
        raise cv.Invalid("Use one STA network with wifi.manual_ip and no AP")
    if config["client_mac"] == "learn_once":
        if "web_server" in full and not full["web_server"].get("auth", {}).get("password"):
            raise cv.Invalid("learn_once requires web_server.auth with a password")
        if "api" in full and not full["api"].get("encryption", {}).get("key"):
            raise cv.Invalid("learn_once requires api.encryption.key")
        if "api" not in full and "web_server" not in full:
            raise cv.Invalid("Enable API or web_server for pairing controls")
    hw = config["ethernet"]
    key_pin = config.get("controls", {}).get("reset_button_pin", False)
    if key_pin is not False and key_pin["number"] in [hw[k] for k in WAVESHARE if k in hw]:
        raise cv.Invalid("reset_button_pin conflicts with W5500 wiring")
    if "spi_id" in hw:
        spi.final_validate_device_schema("W5500", require_mosi=True, require_miso=True)(hw)
    bus_host(hw, full)
    if config["client_mac"] in ("auto", "learn_once"):
        if not wifi.get("enable_on_boot", True):
            raise cv.Invalid("Automatic learning manages WiFi startup. Leave enable_on_boot enabled")
    else:
        m = config["client_mac"].parts
        if not any(m) or m[0] & 1 or any(x < 0 or x > 255 for x in m):
            raise cv.Invalid("Specify the wired client's unicast MAC, auto or learn_once")
    ip = wifi["manual_ip"]
    local = IPv4Address(str(ip["static_ip"]))
    router = IPv4Address(str(ip["gateway"]))
    try:
        lan = IPv4Network(f"{local}/{ip['subnet']}", strict=False)
    except ValueError as exc:
        raise cv.Invalid("Invalid IPv4 subnet") from exc
    if local == router or router not in lan or any(
        x in (lan.network_address, lan.broadcast_address) or x.is_multicast or x.is_loopback
        for x in (local, router)
    ):
        raise cv.Invalid("Use distinct management and gateway addresses in the same subnet")
    return config


FINAL_VALIDATE_SCHEMA = validate


async def to_code(config):
    var = cg.new_Pvariable(config["id"])
    await cg.register_component(var, config)
    hw = config["ethernet"]
    cg.add_define("E122_HOST", cg.RawExpression(bus_host(hw, CORE.config)))
    if "spi_id" in hw:
        cg.add_define("E122_SHARED")
    for key in WAVESHARE:
        cg.add_define("E122_" + key.upper(), hw.get(key, -1))
    cg.add_define("E122_CLOCK", int(hw["clock_speed"]))
    period = hw.get("polling_interval")
    cg.add_define("E122_POLL_MS", period.total_milliseconds if period else 0)
    esp32.include_builtin_idf_component("esp_eth")
    esp32.add_idf_sdkconfig_option("CONFIG_ETH_USE_SPI_ETHERNET", True)
    esp32.add_idf_sdkconfig_option("CONFIG_ETH_SPI_ETHERNET_W5500", True)
    for symbol in ("esp_wifi_start", "esp_netif_receive"):
        cg.add_build_flag(f"-Wl,--wrap={symbol}")
    ip = CORE.config["wifi"]["manual_ip"]
    lan = IPv4Network(f"{ip['static_ip']}/{ip['subnet']}", strict=False)
    automatic = config["client_mac"] in ("auto", "learn_once")
    if "controls" in config:
        cg.add_define("BRIDGE_PINNED")
        c = config["controls"]
        mode = await switch.new_switch(c["enabled"])
        mismatch = await binary_sensor.new_binary_sensor(c["mismatch"])
        cg.add(var.set_controls(mode, mismatch))
        await button.new_button(c["reset"], var)
        if c["reset_button_pin"] is not False:
            key = await cg.gpio_pin_expression(c["reset_button_pin"])
            cg.add(var.set_reset_button(key, c["reset_hold_time"].total_milliseconds))
    if automatic:
        cg.add_define("BRIDGE_AUTO_MAC")
    for name, values in (("MAC", [0] * 6 if automatic else config["client_mac"].parts),
                         ("IP", IPv4Address(str(ip["static_ip"])).packed),
                         ("BROADCAST", lan.broadcast_address.packed)):
        cg.add_define("E122_" + name, cg.RawExpression("{" + ",".join(map(str, values)) + "}"))

    diag = config["diagnostics"]
    cg.add_define("BRIDGE_BUFFERS", config["buffers_per_direction"])
    cg.add_define("BRIDGE_SAMPLE_MS", diag["update_interval"].total_milliseconds)
    for index, key in enumerate([*METRICS, *COUNTERS]):
        cg.add_define("BRIDGE_IDX_" + key.upper(), index)
        cg.add(var.set_metric(index, await sensor.new_sensor(diag[key])))
    for index, key in enumerate(FLAGS):
        cg.add_define("BRIDGE_IDX_" + key.upper(), index)
        cg.add(var.set_flag(index, await binary_sensor.new_binary_sensor(diag[key])))
    cg.add_define("BRIDGE_METRIC_COUNT", len(METRICS) + len(COUNTERS))
    cg.add_define("BRIDGE_FLAG_COUNT", len(FLAGS))

    cg.add(var.set_mac_text(await text_sensor.new_text_sensor(diag["mac_address"]),
                            await text_sensor.new_text_sensor(diag["mac_source"])))
