"""Experimental IPv4 router with WiFi STA uplink and an isolated Ethernet LAN."""

import re

import esphome.codegen as cg
import esphome.config_validation as cv
import esphome.final_validate as fv
from esphome.components.esp32 import add_idf_sdkconfig_option
from esphome.const import CONF_ID
from esphome.core import CORE

DEPENDENCIES = ["esp32", "ethernet", "wifi"]
ns = cg.esphome_ns.namespace("wisp_ethernet_lan")
EthernetLanRouter = ns.class_("EthernetLanRouter", cg.Component)
def reservation_mac(value):
    """Normalize a nonzero unicast Ethernet address for C++ code generation."""
    value = cv.string_strict(value).upper()
    if (not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", value)
            or int(value[:2], 16) & 1 or value == "00:00:00:00:00:00"):
        raise cv.Invalid("Expected a nonzero unicast reservation MAC")
    return value


def reservation_label(value):
    """Limit optional display names to one ASCII label, matching the web API."""
    value = cv.string_strict(value)
    if value and not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,29}[a-zA-Z0-9])?", value):
        raise cv.Invalid("Invalid reservation hostname (1-31 letters, digits or internal hyphens)")
    return value


RESERVATION = cv.Schema({
    cv.Required("mac_address"): reservation_mac,
    cv.Required("ip_address"): cv.ipv4address,
    cv.Optional("hostname", default=""): reservation_label,
})
CONFIG_SCHEMA = cv.Schema(
    {cv.GenerateID(): cv.declare_id(EthernetLanRouter), cv.Optional("lease_cache", default=False): cv.boolean,
     cv.Optional("stable_pool_start"): cv.ipv4address,
     cv.Optional("reservations", default=[]): cv.ensure_list(RESERVATION),
     cv.Optional("web_reservations", default=False): cv.boolean}
).extend(cv.COMPONENT_SCHEMA)


def final_validate(config):
    """Return config after checking the fixed Ethernet LAN topology against full YAML.

    Raise cv.Invalid if WiFi cannot be the IPv4 uplink or if the static LAN
    settings differ from the C++ constants. A stable 16-host window requires
    the cache and must end no later than host 254.
    """
    full = fv.full_config.get()
    if "stable_pool_start" in config:
        ip = str(config["stable_pool_start"])
        if not config["lease_cache"] or not ip.startswith("192.168.77.") or not 2 <= int(ip.split(".")[-1]) <= 239:
            raise cv.Invalid("stable_pool_start requires lease_cache and 192.168.77.2 through 192.168.77.239")
    if config["reservations"] or config["web_reservations"]:
        if "stable_pool_start" not in config:
            raise cv.Invalid("Reservations require stable_pool_start and lease_cache")
        first = int(ip.split(".")[-1])
        addresses, clients = set(), set()
        for row in config["reservations"]:
            addr = str(row["ip_address"])
            if not addr.startswith("192.168.77.") or not first <= int(addr.split(".")[-1]) < first + 16:
                raise cv.Invalid("Reservation outside the stable DHCP pool")
            if addr in addresses or row["mac_address"] in clients:
                raise cv.Invalid("Duplicate reservation IP or MAC")
            addresses.add(addr)
            clients.add(row["mac_address"])
        if config["web_reservations"] and not (
            full.get("wisp_port_forwarding", {}).get("web_management")
            and full.get("web_server", {}).get("auth")
        ):
            raise cv.Invalid("web_reservations requires web_management and web_server auth")
    wifi = full.get("wifi", {})
    if not wifi.get("networks") or "ap" in wifi or "modem" in full:
        raise cv.Invalid("Ethernet LAN requires a WiFi station without an AP or modem")
    network = full.get("network", {})
    order = [item["interface"] for item in network.get("priority", [])]
    if order != ["wifi", "ethernet"] or not network.get("enable_ipv4", True):
        raise cv.Invalid("Use IPv4 and network.priority: [wifi, ethernet]")
    # Stable-pool selection, cache validation and gateway advertisement
    # share this fixed /24. Changing only the YAML checks would be unsafe.
    lan = full["ethernet"].get("manual_ip", {})
    for key, value in (("static_ip", "192.168.77.1"), ("gateway", "192.168.77.1"),
                       ("subnet", "255.255.255.0")):
        if str(lan.get(key)) != value:
            raise cv.Invalid(f"Ethernet LAN test requires ethernet.manual_ip.{key}: {value}")
    return config


FINAL_VALIDATE_SCHEMA = final_validate


async def to_code(config):
    """Register the router and emit lwIP settings for the validated Ethernet LAN.

    With lease_cache enabled, inject the hook header into the separate IDF C build.
    Pass only the host octet of an explicitly configured stable pool.
    """
    for name in ("IP_FORWARD", "IPV4_NAPT", "DHCPS"):
        add_idf_sdkconfig_option(f"CONFIG_LWIP_{name}", True)
    # Advertise only the upstream resolver. This component has no DNS proxy.
    add_idf_sdkconfig_option("CONFIG_LWIP_DHCPS_ADD_DNS", False)
    add_idf_sdkconfig_option("CONFIG_LWIP_DHCP_COARSE_TIMER_SECS", 1)
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    if config["lease_cache"]:
        cg.add_define("USE_WISP_LEASE_CACHE")
        # IDF builds dhcpserver.c separately from the ESPHome component.
        hook = CORE.relative_src_path("esphome/components/wisp_ethernet_lan/wisp_dhcp_hook.h")
        cg.add_build_flag(f"'-DESP_IDF_LWIP_HOOK_FILENAME=\"{hook}\"'")
        if "stable_pool_start" in config:
            first = int(str(config["stable_pool_start"]).split(".")[-1])
            cg.add_build_flag(f"-DWISP_STABLE_FIRST={first}")
    if config["reservations"] or config["web_reservations"]:
        cg.add_define("USE_WISP_RESERVATIONS")
        if config["web_reservations"]:
            cg.add_define("USE_WISP_WEB_RESERVATIONS")
        for row in config["reservations"]:
            cg.add(var.add_reservation(row["mac_address"], str(row["ip_address"]), row["hostname"]))
