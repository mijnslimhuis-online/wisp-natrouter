# WISP NAT Router

An ESPHome external component by MijnSlimHuis for managing IPv4 port forwarding on ESP32 devices using native WiFi WISP mode. No ESPHome or lwIP fork is required.

## Development and AI collaboration

WISP NAT Router was developed by MijnSlimHuis in collaboration with ChatGPT (OpenAI). Artificial intelligence was used to complement human development, contributing to architecture, implementation, code review, troubleshooting, optimization and documentation.

The human developer provided the practical requirements, directed technical decisions, performed hardware testing and retained responsibility for release approval. The project demonstrates how human expertise and AI-assisted development can work together to create and validate embedded software.

The validated ESPHome version is 2026.11.2. Compatibility with other versions is not yet established.

## Features

- TCP and UDP port forwarding to downstream IPv4 addresses, with optional MAC-based identification and automatic destination IP resolution.
- Static port forwarding rules defined in the ESPHome YAML configuration.
- Optional persistent dynamic port forwarding configuration managed through the integrated ESPHome V3 web interface.
- Dynamic configuration with local service port protection, input validation and forwarding conflict detection. Static rules are also validated and included in conflict detection.
- Connected-client discovery using DHCP and passive ARP information.
- Optional hidden access point SSID.
- Native ESPHome switch for enabling and disabling the WISP access point.
- Optional Home Assistant diagnostic sensors and performance diagnostics.
- Fully local web management without external frontend dependencies when configured as below.

## Requirements and installation

Use an ESP32 with WiFi upstream and `wifi.ap.ap_mode: wisp`. ESP-IDF and ESPHome's ESP-IDF-backed Arduino framework are supported, standalone Arduino builds are not. WISP NAT Router uses a WiFi station connection as its upstream network interface and a WiFi access point for downstream clients. Ethernet and modem components cannot be configured alongside this component in the current version.

### Option 1 — GitHub repository (recommended)

```yaml
external_components:
  - source:
      type: git
      url: https://github.com/mijnslimhuis-online/wisp-natrouter
      ref: v1.0.0
    components: [wisp_port_forwarding, wisp]
```

### Option 2 — Local components

Copy both `components/wisp_port_forwarding` and `components/wisp` into a directory named `local_components` alongside your device YAML, or create a symbolic link named `local_components` to the `components` directory of a locally cloned repository.

```yaml
external_components:
  - source:
      type: local
      path: local_components
    components: [wisp_port_forwarding, wisp]
```

Both installation methods require both components. The `wisp` component provides the native switch and sensor platforms.

### Basic configuration

The following examples are additions to an existing ESPHome device configuration. Merge them into existing YAML sections rather than duplicating keys.

```yaml
wifi:
  ssid: !secret upstream_ssid
  password: !secret upstream_password
  ap:
    ssid: "WISP Network"
    password: !secret wisp_password
    ap_mode: wisp

wisp_port_forwarding:
  rules:
    - protocol: TCP
      internal_ip: 192.168.4.10
      port: 16053
```

Connect to the WISP device's upstream station IP on port 16053 to reach the downstream service. Use a stable downstream address or a MAC-bound rule.

## Configuration reference

| Option | Default | Description |
| --- | --- | --- |
| `rules` | Empty | Static forwarding rules. |
| `hidden_ssid` | `false` | Hide the WISP access point SSID. |
| `dynamic_configuration` | Not enabled | Enable runtime rule management and optional restoration. |
| `web_management` | `false` | Add the WISP management panel to web server V3. Requires dynamic configuration. |
| `offline_index` | Automatic | Supply the local V3 frontend when local is false and both frontend URLs are empty. |
| `reserved_ports` | Empty | Additional protocol-specific external port reservations. |
| `client_update_interval` | `3s` | Connected-client inventory refresh interval. |
| `reconciliation_interval` | `30s` | Periodic safety reconciliation interval, in addition to change-driven reconciliation. |
| `performance_diagnostics` | `false` | Compile in performance counters, logs and web diagnostics. |

Configure at least one static rule or enable dynamic configuration.

### Static forwarding rules

Each rule requires:

- `protocol`: TCP or UDP.
- Exactly one of `internal_ip` (IPv4 address) or `internal_mac` (unicast MAC address).
- `port`: destination listening port, 1–65535.
- `external_port`: optional upstream port, defaults to `port`.

```yaml
wisp_port_forwarding:
  rules:
    - protocol: TCP
      internal_ip: 192.168.4.20
      port: 80
      external_port: 18081
    - protocol: UDP
      internal_mac: "02:12:34:56:78:9A"
      port: 5000
```

ESPHome API, OTA and web server port settings determine the actual listening ports of the downstream device. The internal port of a forwarding rule must match the destination service's listening port. The external port may differ.

IP-bound rules do not depend on client presence. MAC-bound rules resolve the current client address and become inactive when the client cannot be resolved. DHCP information takes precedence over passive ARP discovery. Static-IP clients may need to generate traffic before their address can be learned; ARP entries may expire, and ambiguous addresses are not selected automatically.

### Port reservations and conflicts

To prevent forwarding rules from interfering with services running on the WISP router itself, its configured web server, native API and ESPHome OTA TCP listening ports are automatically reserved. These reservations apply only to external forwarding ports, not to internal destination ports. Additional reservations can be configured:

```yaml
wisp_port_forwarding:
  reserved_ports:
    - protocol: UDP
      port: 5353
  dynamic_configuration:
    enabled: true
    restore: true
```

Reservations are protocol-specific. Static rules using reserved ports fail validation; conflicting restored dynamic rules remain visible but inactive.

The native lwIP port mapping implementation supports only one external mapping per protocol and resolved internal IP/port endpoint. Two external ports targeting the same internal endpoint cannot reliably coexist, even when one rule uses a MAC and the other an IP. Static rules take precedence over dynamic rules; conflicting rules are not installed. Disabling or deleting the winning dynamic rule allows an eligible conflicting rule to become active.

The total rule capacity is 32, including static and dynamic rules.

## Web management and persistent rules

For a fully offline ESPHome V3 frontend with the WISP panel, use the configuration below. The bundled WISP CSS and JavaScript are registered automatically when `web_management: true`, for both GitHub and local component installations. No manual asset downloads or include paths are required.

```yaml
web_server:
  version: 3
  local: false
  css_url: ""
  js_url: ""
  auth:
    username: !secret web_username
    password: !secret web_password

wisp_port_forwarding:
  web_management: true
  dynamic_configuration:
    enabled: true
    restore: true
```

Although `local: false` is intentional, this configuration is offline: the component automatically embeds the installed ESPHome V3 frontend with the local WISP assets. No CDN is needed. This avoids embedding two copies of the frontend. The component also supports the native `local: true` configuration, but that may increase firmware size.

The WISP panel allows adding, editing, enabling, disabling and deleting dynamic rules. Select a connected client or enter its IP or MAC manually. The destination port follows the external port until explicitly changed. Save adds or updates a rule; Cancel exits editing. Static YAML rules are visible but cannot be edited or deleted from the panel.

With `restore: true` (default when dynamic configuration is enabled), dynamic rules are stored using ESPHome preferences and restored after reboot. Storage follows ESPHome's preference write scheduling; allow time for persistence before removing power. With `restore: false`, dynamic changes are not persisted by this component.

The panel displays connected clients, rule status and optional performance diagnostics. Client names and persistent aliases are not currently implemented.

## Optional hidden SSID

```yaml
wisp_port_forwarding:
  hidden_ssid: true
  dynamic_configuration:
    enabled: true
```

The option defaults to false. ESPHome 2026.11.2 does not accept `hidden` inside `wifi.ap`; use the component option above instead. It updates ESPHome's native AP configuration before setup using public WiFi methods. No driver reconfiguration, extra polling or event handler is required. Native AP restarts retain the setting.

Downstream clients must know the SSID and credentials in advance. For ESPHome station clients, configure `hidden: true` in the appropriate `wifi.networks` entry if needed.

A hidden SSID is not a security feature. It makes manual discovery and captive portal access less convenient; leave it disabled when easy recovery or provisioning is important.

## Optional access point switch

```yaml
switch:
  - platform: wisp
    name: "WISP Access Point"
    id: wisp_ap
    restore_mode: ALWAYS_ON
```

Configure at most one WISP AP switch. The platform automatically resolves the parent component ID.

ESPHome owns initial AP configuration and station connectivity. The switch waits for native AP startup and changes the AP bit of the WiFi mode. Its requested state is checked every second. Turning it off disconnects downstream clients; turning it on permits native NAPT and forwarding reconciliation to restore service. Native recovery may briefly start the AP before the next check. Control the switch from the upstream network.

The switch is not a security isolation mechanism or a guarantee that the AP never starts during boot.

## Home Assistant diagnostics

Numeric sensors are recommended for Home Assistant history, dashboards and automations. All are optional.

```yaml
sensor:
  - platform: wisp
    connected_clients:
      name: "WISP Connected Clients"
    configured_forwards:
      name: "WISP Configured Forwards"
    active_forwards:
      name: "WISP Active Forwards"
    inactive_forwards:
      name: "WISP Inactive Forwards"
    disabled_forwards:
      name: "WISP Disabled Forwards"
    conflicting_forwards:
      name: "WISP Conflicting Forwards"
    reserved_forwards:
      name: "WISP Reserved Forwards"
```

Alternatively, compact text summaries are available:

```yaml
text_sensor:
  - platform: wisp
    forward_status:
      name: "WISP DNAT Forwards"
    client_status:
      name: "WISP Clients"
```

Text sensors provide compact diagnostic summaries. Detailed forwarding rules and connected-client information are available in the WISP web panel.

Rule status meanings:

| Status | Meaning |
| --- | --- |
| ACTIVE | Mapping installed or confirmed; not a service reachability test. |
| INACTIVE | Mapping is not currently active. |
| OFFLINE | MAC-bound destination has no resolved IP. Counted as inactive. |
| DISABLED | Dynamic rule is disabled. |
| CONFLICT | Another mapping prevents this rule from being installed. |
| RESERVED PORT | External port is reserved by a local service or manual reservation. |

## Performance diagnostics

Set `performance_diagnostics: true` under `wisp_port_forwarding` to enable 60-second diagnostic snapshots. Logs and the optional web panel provide heap statistics, processing times and reconciliation counts; the web panel also exposes skipped reconciliations, queue failures, JSON snapshot statistics, uptime and reset reason.

When disabled, performance instrumentation is excluded at compile time. Changing this option requires rebuilding and flashing.

The default 3-second client inventory and 30-second safety reconciliation are intended for normal use. Network events and rule changes can trigger additional reconciliations.

## Router availability and automatic recovery

ESPHome's native API defaults to a `reboot_timeout` of 15 minutes. If no API client connects within the configured timeout, ESPHome may restart the device even though WISP routing is functioning normally.

For a router that must remain independent of Home Assistant availability, disable the API reboot timeout:

```yaml
api:
  reboot_timeout: 0s
```

Alternatively, retain automatic recovery with a timeout longer than the expected Home Assistant maintenance or outage window. For example:

```yaml
api:
  reboot_timeout: 30min
```

The native WiFi reboot timeout provides recovery when WiFi connectivity is lost. However, a WiFi connection can remain associated while data traffic stalls. In that situation, the API reboot timeout can provide an additional recovery mechanism if no API client can connect. It is not a direct test of routing or Internet connectivity.

Choose the timeout according to your availability and recovery requirements. Disabling the API timeout avoids restarts caused solely by API client unavailability, but also removes this additional recovery mechanism. For uninterrupted stability testing, account for both native reboot timeouts and any planned upstream or Home Assistant outages.

## Security and limitations

Forwarded services become accessible from the upstream network. Keep native API encryption, OTA authentication and web server authentication enabled where applicable. Do not expose the management interface or forwarded services to the public Internet. Web management uses the native web server handler infrastructure; do not treat HTTP authentication as encrypted transport.

Only IPv4, TCP and UDP over WiFi upstream are supported. No source-address filtering is provided. A hidden SSID is not access control. MAC addresses can be spoofed; MAC-bound forwarding is an address resolution convenience, not client authentication.

## Validation and compatibility

WISP NAT Router has been compiled successfully for ESP32-S3 Mini and ESP32-C3 using both ESP-IDF and ESPHome's ESP-IDF-backed Arduino framework with ESPHome 2026.11.2.

Hardware validation covers static and dynamic TCP/UDP forwarding, outbound NAT, MAC-bound destinations, DHCP and passive ARP discovery, conflict handling, local web management, persistent configuration, hidden SSID operation, Home Assistant diagnostics and recovery after network interruptions. All 20 functional Arduino regression checks passed on ESP32-C3.

Both platforms passed 24-hour stability tests under ESP-IDF. Validate the component on your own hardware and network before relying on it in production.

### ESP32-C3 stability benchmark

An ESP32-C3 running ESPHome’s ESP-IDF-backed Arduino framework exceeded the 72-hour uptime target in daily use. The final snapshot recorded **77 h 59 min 05 s of continuous device uptime**. The exact firmware revision was not recorded, so this run serves as a reference for future regression tests.

| Metric | Recorded value |
|---|---:|
| Port mapping reconciliations | 9,381 |
| Skipped reconciliations | 0 |
| Reconciliation queue failures | 0 |
| ARP queue failures | 0 |
| Maximum DHCP lookup time | 1 ms |
| Maximum reconciliation time | 1.155 ms |
| JSON snapshots | 4,693 |
| Maximum JSON build time | 3.548 ms |
| Free heap at final snapshot | 149,892 bytes |
| Minimum free heap | 94,840 bytes |
| Largest free block at final snapshot | 114,688 bytes |

During the run, the router’s web interface was temporarily unreachable. A forwarded web service and ESPHome logs remained accessible during the check. Web access recovered after the device moved to a closer upstream access point, without a reboot. The cause was not isolated.

## Development roadmap

Future development aims to extend routing capabilities beyond WiFi-based upstream connections. Planned features, in priority order:

1. **Ethernet upstream support** — routing and NAT between a wired Ethernet connection and the downstream WiFi access point.
2. **Basic firewall and traffic filtering** — optional access control for routed traffic, forwarded services and the router itself, designed for the resource constraints of ESP32 devices. This is a prerequisite for cellular support.
3. **Cellular modem upstream support** — routing and NAT between a cellular data connection and the downstream WiFi access point, with secure defaults for inbound traffic.

These extensions aim to retain existing WiFi routing, forwarding, client identification, persistence, web management and diagnostics. Ethernet is the first development target for v1.1.0; subsequent features depend on feasibility and validation. No release dates are promised.

## License and contributions

WISP NAT Router is licensed under [GNU GPL version 3](LICENSE) (GPL-3.0-only). See [copyright](COPYRIGHT.md), [trademark guidance](TRADEMARKS.md), [third-party notices](THIRD_PARTY_NOTICES.md) and [contribution guidelines](CONTRIBUTING.md).
