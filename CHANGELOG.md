# Changelog

## 1.1.0

- Added persistent DHCP reservations to the WiFi AP web editor for both WiFi and Ethernet uplinks. Reservations survive reboot independently of dynamic forwarding rules.
- Added experimental Ethernet WAN → WiFi AP and WiFi station → Ethernet LAN routing on ESP32-S3 with W5500.
- Added optional wired LAN lease hints, a 16-address stable pool, YAML and web DHCP reservations, and ARP presence checks.
- Added an experimental Single Client Bridge with a separate management IP, fixed or learned client MAC, optional persistent pairing, link diagnostics and configurable physical reset. In `learn_once`, hold BOOT for three seconds and disconnect the cable to start the seven-second wait. See [pairing instructions](components/single_client_bridge/README.md#replace-a-paired-client).
- **Migration required for unsecured services.** WISP builds now validate web credentials, a static native API encryption key and authentication on each ESPHome OTA listener. See the [upgrade guide](README.md#upgrading-from-v100).
- The bridge and stable DHCP pool require ESP-IDF 5.5.6. Use ESPHome 2026.11.2 for the examples.

## 1.0.0

Initial release: static and dynamic TCP/UDP forwarding, MAC-bound rules, DHCP/ARP discovery, port reservations and conflict handling, offline V3 web management with automatic bundled asset registration, persistent rules, AP control, hidden SSID and optional diagnostics.
