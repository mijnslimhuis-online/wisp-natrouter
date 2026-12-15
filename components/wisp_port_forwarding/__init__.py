"""Static IPv4 port forwarding for ESPHome's native WISP access point."""
import gzip
from pathlib import Path
import ipaddress
import re

import esphome.codegen as cg
import esphome.config_validation as cv
import esphome.final_validate as fv
from esphome.components import switch, text_sensor, web_server
from esphome.components.esp32 import add_idf_sdkconfig_option
from esphome.const import CONF_ID

DEPENDENCIES = ["wifi", "esp32"]
AUTO_LOAD = ["switch", "text_sensor"]
CONF_FORWARD_STATUS = "forward_status"
CONF_CLIENT_STATUS = "client_status"
CONF_RULES = "rules"
CONF_PROTOCOL = "protocol"
CONF_EXTERNAL_PORT = "external_port"
CONF_INTERNAL_IP = "internal_ip"
CONF_INTERNAL_MAC = "internal_mac"
CONF_PORT = "port"

ns = cg.esphome_ns.namespace("wisp_port_forwarding")
WispPortForwarding = ns.class_("WispPortForwarding", cg.Component)
WispLocalIndex = ns.class_("WispLocalIndex", cg.Component)
WispAPSwitch = ns.class_("WispAPSwitch", switch.Switch)

def normalize_rule(rule):
    if (CONF_INTERNAL_IP in rule) == (CONF_INTERNAL_MAC in rule):
        raise cv.Invalid("Specify exactly one of internal_ip or internal_mac")
    if CONF_INTERNAL_MAC in rule:
        mac = rule[CONF_INTERNAL_MAC].upper()
        if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", mac) or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            raise cv.Invalid("Expected a unicast MAC address")
        rule[CONF_INTERNAL_MAC] = mac
    # Preserve the destination service port unless explicitly translated.
    rule.setdefault(CONF_EXTERNAL_PORT, rule[CONF_PORT])
    return rule


RULE_SCHEMA = cv.All(cv.Schema({
    cv.Required(CONF_PROTOCOL): cv.one_of("TCP", "UDP", upper=True),
    cv.Optional(CONF_EXTERNAL_PORT): cv.int_range(min=1, max=65535),
    cv.Optional(CONF_INTERNAL_IP): cv.ipv4address,
    cv.Optional(CONF_INTERNAL_MAC): cv.string,
    cv.Required(CONF_PORT): cv.int_range(min=1, max=65535),
}), normalize_rule)


def validate_rules(rules):
    external = set()
    internal = set()
    for rule in rules:
        proto = rule[CONF_PROTOCOL]
        address = rule.get(CONF_INTERNAL_MAC)
        if CONF_INTERNAL_IP in rule:
            address = ipaddress.IPv4Address(str(rule[CONF_INTERNAL_IP]))
            if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local or int(address) == 0xFFFFFFFF:
                raise cv.Invalid("Destination must be a unicast client IPv4 address")
        source = (proto, rule[CONF_EXTERNAL_PORT])
        target = (proto, address, rule[CONF_PORT])
        if source in external or target in internal:
            raise cv.Invalid("Duplicate external port or internal endpoint for this protocol")
        external.add(source)
        internal.add(target)
    return rules


CONFIG_SCHEMA = cv.All(
    cv.Schema({
        cv.GenerateID(): cv.declare_id(WispPortForwarding),
        cv.GenerateID("local_index_id"): cv.declare_id(WispLocalIndex),
        cv.Optional("reserved_ports", default=[]): cv.ensure_list(cv.Schema({
            cv.Required("protocol"): cv.one_of("TCP", "UDP", upper=True),
            cv.Required("port"): cv.int_range(min=1, max=65535),
        })),
        cv.Optional("hidden_ssid", default=False): cv.boolean,
        cv.Optional("web_management", default=False): cv.boolean,
        cv.Optional("offline_index"): cv.boolean,
        cv.Optional("performance_diagnostics", default=False): cv.boolean,
        cv.Optional("reconciliation_interval", default="30s"): cv.positive_time_period_milliseconds,
        cv.Optional("client_update_interval", default="3s"): cv.positive_time_period_milliseconds,
        cv.Optional("dynamic_configuration"): cv.Schema({
            cv.Optional("enabled", default=True): cv.boolean,
            cv.Optional("restore", default=True): cv.boolean,
        }),
        cv.Optional(CONF_RULES, default=[]): cv.All(
            cv.ensure_list(RULE_SCHEMA), cv.Length(max=32), validate_rules
        ),
    }).extend(cv.COMPONENT_SCHEMA),
    cv.only_on_esp32,
)


def local_reserved_ports(full, config):
    """Protect local listeners, not outgoing client connections."""
    ports = {(entry["protocol"], entry["port"]) for entry in config["reserved_ports"]}
    for component, default in (("web_server", 80), ("api", 6053)):
        if component in full:
            ports.add(("TCP", full[component].get("port", default)))
    for entry in full.get("ota", []):
        if entry.get("platform") == "esphome":
            ports.add(("TCP", entry.get("port", 3232)))
    return ports


def use_offline_index(config, web):
    """Automatically supply the offline frontend when native URLs are disabled."""
    compatible = (
        config["web_management"]
        and web.get("local") is False
        and web.get("js_url") == ""
        and web.get("css_url") == ""
    )
    return config.get("offline_index", compatible)


def final_validate(config):
    if not config[CONF_RULES] and not config.get('dynamic_configuration', {}).get('enabled'):
        raise cv.Invalid('Configure static rules or enable dynamic_configuration')
    full = fv.full_config.get()
    if config["web_management"] and (full.get("web_server", {}).get("version") != 3 or not config.get("dynamic_configuration", {}).get("enabled")):
        raise cv.Invalid("web_management requires web_server version 3 and dynamic_configuration enabled")
    web = full.get("web_server", {})
    if use_offline_index(config, web):
        if not config["web_management"] or web.get("local") is not False or web.get("js_url") != "" or web.get("css_url") != "":
            raise cv.Invalid("offline_index requires web_management, web_server local: false, js_url: '', css_url: ''")
    if config["web_management"] and not web.get("local") and web.get("js_url") == "" and not use_offline_index(config, web):
        raise cv.Invalid("WISP web management requires an offline index or a native frontend JavaScript URL")
    reserved = local_reserved_ports(full, config)
    for rule in config[CONF_RULES]:
        if (rule[CONF_PROTOCOL], rule[CONF_EXTERNAL_PORT]) in reserved:
            raise cv.Invalid(f"External {rule[CONF_PROTOCOL]} port {rule[CONF_EXTERNAL_PORT]} is reserved by a local service")
    wifi = full.get("wifi", {})
    if wifi.get("ap", {}).get("ap_mode") != "WISP":
        raise cv.Invalid("wisp_port_forwarding requires wifi.ap.ap_mode: wisp")
    if not (wifi.get("networks") or wifi.get("ssid")):
        raise cv.Invalid("This version requires a WiFi station upstream")
    if "ethernet" in full or "modem" in full:
        raise cv.Invalid("This version supports WiFi upstream only")
    # A single physical AP must have exactly one controlling switch at most.
    platform_switches = [
        entry for entry in full.get("switch", [])
        if entry.get("platform") == "wisp"
    ]
    if len(platform_switches) > 1:
        raise cv.Invalid("Configure only one WISP AP switch")
    for key in (CONF_FORWARD_STATUS, CONF_CLIENT_STATUS):
        count = sum(
            key in entry for entry in full.get("text_sensor", [])
            if entry.get("platform") == "wisp"
        )
        if count > 1:
            raise cv.Invalid(f"Configure only one WISP {key} sensor")
    return config


FINAL_VALIDATE_SCHEMA = final_validate


async def to_code(config):
    # ESPHome already enables IPv4 forwarding and NAPT for WISP.
    # Both ESP32 frameworks use the ESP-IDF build and native WISP backend.
    # Port mapping is an additional lwIP build-time feature.
    add_idf_sdkconfig_option("CONFIG_LWIP_IPV4_NAPT_PORTMAP", True)
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    from esphome.core import CORE
    if config["hidden_ssid"]:
        # WiFi code generation runs at COMMUNICATION priority, before this
        # component. Update its native AP object before App.setup() so every
        # subsequent AP start uses the hidden SSID without restarting the driver.
        wifi_var = await cg.get_variable(CORE.config["wifi"][CONF_ID])
        cg.add(cg.RawExpression(
            f"[&]() {{ auto ap = {wifi_var}->get_ap(); "
            f"ap.set_hidden(true); {wifi_var}->set_ap(ap); }}()"
        ))
    for protocol, port in sorted(local_reserved_ports(CORE.config, config)):
        cg.add(var.reserve_port(6 if protocol == "TCP" else 17, port))
    cg.add(var.set_client_interval(config['client_update_interval'].total_milliseconds))
    if config["performance_diagnostics"]:
        cg.add_define("USE_WISP_PERFORMANCE")
    cg.add(var.set_reconciliation_interval(config['reconciliation_interval'].total_milliseconds))
    if config["web_management"]:
        from esphome.core import CORE
        web = CORE.config["web_server"]
        # Resolve assets relative to the loaded component, including Git sources.
        # Explicit native includes remain supported for existing configurations.
        for key, resource, filename in (
            ("css_include", "CSS_INCLUDE", "wisp.css"),
            ("js_include", "JS_INCLUDE", "wisp.js"),
        ):
            if not web.get(key):
                asset = Path(__file__).resolve().parent / "web" / filename
                cg.add_define(f"USE_WEBSERVER_{resource}")
                web_server.add_resource_as_progmem(resource, asset.read_text(encoding="utf-8"))
        if web.get("local") or use_offline_index(config, web):
            # Reuse the installed ESPHome frontend, not a separately maintained copy.
            # The gzip variant is available even when native compression is Brotli.
            source = Path(web_server.__file__).with_name("server_index_v3.h").read_text()
            match = re.search(r"INDEX_GZ\[\]\s+PROGMEM\s*=\s*\{([^}]+)\}", source)
            if not match:
                raise cv.Invalid("Cannot locate the native ESPHome V3 local index")
            page = gzip.decompress(bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{2}", match.group(1)))).decode("utf-8")
            if "</head>" not in page.lower():
                raise cv.Invalid("Native ESPHome V3 index has no closing head tag")
            # Native ESPHome already gzip-compresses both include resources.
            assets = '<link rel="stylesheet" href="/0.css"><script defer src="/0.js"></script>'
            page = re.sub(r"</head>", lambda m: assets + m.group(0), page, count=1, flags=re.IGNORECASE)
            data = gzip.compress(page.encode("utf-8"), mtime=0)
            array = cg.extern_progmem_array("WISP_LOCAL_INDEX_DATA", cg.uint8, list(data))
            index = cg.new_Pvariable(config["local_index_id"])
            await cg.register_component(index, {})
            cg.add(index.set_page(array, len(data)))
        elif not web.get("css_include") or not web.get("js_include"):
            # Native hosted index was generated without the automatic include tags.
            # Reuse its HTML builder with a copy of the configuration.
            hosted = dict(web)
            hosted.setdefault("css_include", "wisp.css")
            hosted.setdefault("js_include", "wisp.js")
            data = gzip.compress(web_server.build_index_html(hosted).encode("utf-8"), mtime=0)
            array = cg.extern_progmem_array("WISP_LOCAL_INDEX_DATA", cg.uint8, list(data))
            index = cg.new_Pvariable(config["local_index_id"])
            await cg.register_component(index, {})
            cg.add(index.set_page(array, len(data)))
        cg.add_define("USE_WISP_WEB")
        cg.add(var.enable_web())
    dynamic = config.get('dynamic_configuration', {})
    if dynamic.get('enabled'):
        cg.add(var.enable_dynamic(dynamic['restore']))
    for rule in config[CONF_RULES]:
        address = rule.get(CONF_INTERNAL_MAC) or str(rule[CONF_INTERNAL_IP])
        method = var.add_mac_rule if CONF_INTERNAL_MAC in rule else var.add_rule
        cg.add(method(
            6 if rule[CONF_PROTOCOL] == "TCP" else 17,
            rule[CONF_EXTERNAL_PORT],
            str(address),
            rule[CONF_PORT],
        ))
