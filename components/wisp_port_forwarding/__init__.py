"""IPv4 port forwarding for WISP and explicitly configured Ethernet LANs."""
import gzip
from pathlib import Path
import ipaddress
import re

import esphome.codegen as cg
import esphome.config_validation as cv
import esphome.final_validate as fv
from esphome.components import switch, text_sensor, web_server
from esphome.components.esp32 import add_idf_sdkconfig_option, idf_version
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
    """Normalize a schema-checked YAML rule in place and return the same mapping.

    Require exactly one target, uppercase a valid unicast MAC and default the
    external port to the service port. Raise cv.Invalid on target errors.
    """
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
    """Return normalized rules after checking unicast IPv4 and endpoint uniqueness.

    Raise cv.Invalid on repeated external or internal keys within one protocol.
    A MAC and an IP can converge later, so runtime arbitration is still required.
    """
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
        cv.Optional("probe_missing_arp", default=False): cv.boolean,
        cv.Optional("hidden_ssid", default=False): cv.boolean,
        cv.Optional("web_management", default=False): cv.boolean,
        cv.Optional("web_reservations"): cv.boolean,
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
    """Return protocol and port pairs unavailable for forwarding.

    Merge explicit reservations from config with web, native API and ESPHome
    OTA listeners from the validated full device configuration.
    """
    ports = {(entry["protocol"], entry["port"]) for entry in config["reserved_ports"]}
    for component, default in (("web_server", 80), ("api", 6053)):
        if component in full:
            ports.add(("TCP", full[component].get("port", default)))
    for entry in full.get("ota", []):
        if entry.get("platform") == "esphome":
            ports.add(("TCP", entry.get("port", 3232)))
    return ports


def use_offline_index(config, web):
    """Return the explicit index choice or infer it from the web frontend settings.

    An explicit false overrides inference. The final validator rejects incompatible
    combinations before asset generation.
    """
    compatible = (
        config["web_management"]
        and web.get("local") is False
        and web.get("js_url") == ""
        and web.get("css_url") == ""
    )
    return config.get("offline_index", compatible)


def validate_management(full):
    """Protect configured listeners even when only native entities are exposed."""
    if "web_server" in full:
        auth = full["web_server"].get("auth", {})
        if not all(auth.get(field, "").strip() for field in ("username", "password")):
            raise cv.Invalid("WISP requires web_server.auth with a username and password")

    api_key = full.get("api", {}).get("encryption", {}).get("key")
    if "api" in full and not api_key:
        raise cv.Invalid("WISP requires api.encryption.key when the native API is enabled")

    for ota in full.get("ota", []):
        if ota.get("platform") != "esphome":
            continue
        # An API key alone offers encryption. Require it explicitly on OTA
        # unless a password already authenticates the native uploader.
        enc = ota.get("encryption")
        if not ota.get("password", "").strip() and not (
            enc is not None and (enc.get("key") or api_key)
        ):
            raise cv.Invalid("WISP requires a password or encryption for each ESPHome OTA listener")


def ap_pool_first(full):
    # ESPHome wifi_ap_ip_config_ starts 99 above the AP and adds ten.
    manual = full["wifi"]["ap"].get("manual_ip", {})
    server = ipaddress.IPv4Address(str(manual.get("static_ip", "192.168.4.1")))
    subnet = ipaddress.IPv4Network(f"{server}/{manual.get('subnet', '255.255.255.0')}", strict=False)
    if int(server) + 109 >= int(subnet.broadcast_address) or int(server) % 256 + 109 > 254:
        return None
    return int(server) + 99


def use_ap_reservations(config, full):
    if "wisp_ethernet_lan" in full or not config["web_management"]:
        return False
    return (config.get("web_reservations", True) and idf_version() == cv.Version(5, 5, 6)
            and ap_pool_first(full) is not None)


def final_validate(config):
    """Check this component against the complete ESPHome device configuration.

    Return config unchanged or raise cv.Invalid for incompatible interfaces,
    address ranges, local listeners, AP controls or web options. Runtime checks
    remain necessary for uplink addresses acquired via DHCP.
    """
    if not config[CONF_RULES] and not config.get('dynamic_configuration', {}).get('enabled'):
        raise cv.Invalid('Configure static rules or enable dynamic_configuration')
    full = fv.full_config.get()
    validate_management(full)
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
    station = bool(wifi.get("networks") or wifi.get("ssid"))
    wired_lan = "wisp_ethernet_lan" in full
    if wired_lan and "web_reservations" in config:
        raise cv.Invalid("Configure web_reservations under wisp_ethernet_lan for Ethernet LAN")
    if config.get("web_reservations") and not config["web_management"]:
        raise cv.Invalid("AP web_reservations requires web_management")
    if "modem" in full or not full.get("network", {}).get("enable_ipv4", True):
        raise cv.Invalid("WISP requires IPv4 and does not support modem routing")
    if config["probe_missing_arp"] and not wired_lan:
        raise cv.Invalid("probe_missing_arp requires wisp_ethernet_lan")
    if wired_lan:
        # wisp_ethernet_lan independently validates priority and static addressing.
        if "ethernet" not in full or not station or "ap" in wifi:
            raise cv.Invalid("Ethernet LAN requires Ethernet and only a WiFi station")
        if config["hidden_ssid"]:
            raise cv.Invalid("hidden_ssid is AP-only. Use wifi.hidden for a station")
    else:
        if wifi.get("ap", {}).get("ap_mode") != "WISP":
            raise cv.Invalid("Use wifi.ap.ap_mode: wisp or explicitly configure wisp_ethernet_lan")
        if config["web_management"] and config.get("web_reservations", True) and not use_ap_reservations(config, full):
            reason = "AP reservations require ESP-IDF 5.5.6 and room for the AP DHCP pool (+99 through +109)"
            if config.get("web_reservations"):
                raise cv.Invalid(reason)
            import logging
            logging.getLogger(__name__).warning("%s. Reservation editor disabled", reason)
        if "ethernet" in full:
            from esphome.components.wifi import wifi_stays_ap_only
            if not wifi_stays_ap_only(wifi, full):
                raise cv.Invalid("Ethernet WAN requires AP-only WiFi without station provisioning")
        elif not station:
            raise cv.Invalid("Configure one upstream, WiFi station or Ethernet")
    if "ethernet" in full:
        wan = wifi if wired_lan else full["ethernet"]
        lan = full["ethernet"] if wired_lan else wifi["ap"]
        def subnet(section):
            """Return the configured IPv4 network or None for a dynamically addressed section."""
            details = section.get("manual_ip")
            if details:
                return ipaddress.ip_network(f"{details['static_ip']}/{details['subnet']}", strict=False)
        local = subnet(lan)
        for candidate in [wan, *wan.get("networks", [])]:
            remote = subnet(candidate)
            if local and remote and local.overlaps(remote):
                raise cv.Invalid("WISP upstream and downstream subnets overlap")
    # A single physical AP must have exactly one controlling switch at most.
    platform_switches = [
        entry for entry in full.get("switch", [])
        if entry.get("platform") == "wisp"
    ]
    if wired_lan and platform_switches:
        raise cv.Invalid("The WISP AP switch requires a WiFi AP")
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
    """Emit build options, frontend assets and parent initialization from validated YAML.

    Register the component, configure optional features and reserve rule storage
    before emitting the static entries. Runtime setup loads dynamic rules later.
    """
    # ESPHome already enables IPv4 forwarding and NAPT for WISP.
    # Both ESP32 frameworks use the ESP-IDF build and native WISP backend.
    # Port mapping is an additional lwIP build-time feature.
    add_idf_sdkconfig_option("CONFIG_LWIP_IPV4_NAPT_PORTMAP", True)
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    from esphome.core import CORE
    if "wisp_ethernet_lan" in CORE.config:
        cg.add_define("USE_WISP_ETH_LAN")
        if config["probe_missing_arp"]:
            cg.add_define("USE_WISP_PROBE_MISSING_ARP")
    elif "ethernet" in CORE.config:
        cg.add_define("USE_WISP_ETH_WAN")
    if use_ap_reservations(config, CORE.config):
        cg.add_define("USE_WISP_AP_RESERVATIONS")
        cg.add_define("USE_WISP_WEB_RESERVATIONS")
        cg.add_define("WISP_AP_FIRST", ap_pool_first(CORE.config))
        hook = CORE.relative_src_path("esphome/components/wisp_port_forwarding/ap_dhcp_hook.h")
        cg.add_build_flag(f"'-DESP_IDF_LWIP_HOOK_FILENAME=\"{hook}\"'")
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
    # Reserve once before the first push, including when restoring from NVS.
    # Static builds cannot add runtime rules and only need the YAML count.
    cg.add(var.reserve_rules(32 if dynamic.get("enabled") else len(config[CONF_RULES])))
    for rule in config[CONF_RULES]:
        address = rule.get(CONF_INTERNAL_MAC) or str(rule[CONF_INTERNAL_IP])
        method = var.add_mac_rule if CONF_INTERNAL_MAC in rule else var.add_rule
        cg.add(method(
            6 if rule[CONF_PROTOCOL] == "TCP" else 17,
            rule[CONF_EXTERNAL_PORT],
            str(address),
            rule[CONF_PORT],
        ))
