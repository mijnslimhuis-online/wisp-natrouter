# Single Client Bridge · v1.1.0

Connect one Ethernet device directly to the Waveshare W5500. The ESP32-S3
connects to the upstream WiFi network using the selected client's MAC.
The client can obtain an IPv4 address from the upstream DHCP server.
The Waveshare keeps a separate static management IP.

**Open the management interface from another device on the upstream network.**
The Ethernet client can reach the LAN and internet while the Waveshare's own
management IP remains unreachable from that client. The bridge deliberately
drops wired ARP requests and IPv4 packets addressed to its management IP.
This applies to the web interface, native API and OTA. Switching the same
laptop from WiFi to the bridge cable can therefore break an open management
session even when forwarding works correctly.

## Configuration

Start with the [Waveshare example](../../config/single-client-bridge.yaml).
It uses ESP32-S3, ESP-IDF 5.5.6, one WiFi station and IPv4. The example
selects persistent pairing with the following setting

```yaml
single_client_bridge:
  client_mac: learn_once
```

Keep your W5500 settings under `single_client_bridge.ethernet`. The bridge
owns the W5500 directly. Omit the top-level `ethernet:` component.
In the example, `bridge_management_ip` is an unused address reserved for
the board, `bridge_gateway_ip` is the upstream router and `bridge_netmask`
is the prefix length, for example `"24"`. Keep the management address
outside the DHCP pool and distinct from the client's address.

| `client_mac` | Selection and replacement |
| --- | --- |
| `"AA:BB:CC:DD:EE:FF"` | Fixed in YAML. Change the configuration and rebuild to replace it. |
| `auto` | Restores a cached address. The first valid sender after boot or a new link can replace it. |
| `learn_once` | Saves one address across restarts and cable changes. Use **Reset client MAC** to replace it. |

The two learning modes use separate storage. On first use of `learn_once`,
connect only the intended client. A valid untagged ARP or IPv4 frame, including
DHCP Discover, supplies the source MAC. A quiet device may need to send
traffic. Without an initial candidate, management WiFi starts after about
30 seconds on the board MAC. A MAC match alone does not authenticate a device.

For `learn_once`, enable the web server with `web_server.auth`, the native
API with `api.encryption.key`, or both. Each enabled service must meet its
own requirement. Keep management access restricted to trusted devices.

## Home Assistant and diagnostics

Add the ESPHome integration using the Waveshare management IP and the
encryption key stored as `wisp_api_key`. The example also uses that key for
encrypted OTA. Keep the existing uploader credentials for the first update.

Check **Bridge uptime** from the upstream network. In the paired state,
unplugging the client should change **Ethernet link** while Home Assistant
stays connected. A deliberate MAC reset can briefly interrupt WiFi when the
board adopts a different MAC. Reconnect at the same management IP.

**Bridge upload** and **Bridge download** show traffic in Mbit/s. Check
**Frames to WiFi**, **Frames to Ethernet** and **Ethernet link losses**
to distinguish idle traffic from a lost link. If the wired client needs
a reserved IP, configure its MAC on the upstream DHCP server.

## Physical MAC reset button

In `learn_once`, hold **BOOT** on the running Waveshare ESP32-S3-ETH for
three seconds, then release it. This starts the same procedure as **Reset
client MAC**. If the cable is connected, unplug it to start the seven-second
delay. If already disconnected, the delay starts after the long press.
A short press does nothing. Holding the button longer cannot trigger another
reset until it has been released. The button never erases WiFi credentials.

The [board schematic](https://files.waveshare.com/wiki/ESP32-S3-ETH/ESP32-S3-ETH-Schematic.pdf)
shows BOOT on GPIO0. ESPHome may warn about this strapping pin. Release BOOT
before powering up or resetting the board to avoid entering download mode.

To move the function to another normally open momentary button, connect a
free input to GND through the button. The short pin form enables the internal
pull-up and treats low as pressed. Example with a two-second hold:

```yaml
single_client_bridge:
  client_mac: learn_once
  controls:
    reset_button_pin: GPIO4
    reset_hold_time: 2s
```

Choose an unused GPIO for your wiring. A full input pin schema can override
`mode` and `inverted`. The hold time accepts 500 ms through 30 s. Use
`reset_button_pin: false` to disable physical pairing or free GPIO0 for
another component. Web and Home Assistant controls stay available. Anyone
with physical access to the button and cable can change the binding.
The W5500 hardware reset pin under `ethernet.reset_pin` is unrelated.

## Replace a paired client

1. Hold the physical button as described above, or press **Reset client MAC**
   once in Home Assistant or the upstream web interface. **Client MAC source** shows
   `Waiting for cable disconnect`. The current client keeps working.
   There is no deadline. Any link loss, including a client powering off,
   triggers the reset. A reboot before link loss cancels the request.
2. Unplug the Ethernet cable. If it was already out, this step starts
   immediately. The board clears the binding and blocks forwarding.
   **Only now does the seven-second delay start.** Management WiFi stays
   associated during the delay.
3. Connect the replacement directly, during the delay or later. An early
   candidate is retained while its link stays up. If no candidate is ready
   at seven seconds, the board reconnects on its own MAC and reports
   `Waiting for new client`. No second press is needed.
4. With **Bridge enabled** on, the board saves the new MAC and reconnects
   WiFi. The web session may briefly drop. Reopen the same management IP
   from the upstream side. Verify **Client MAC**, `Learned` and **Bridge
   active**. After reboot, expect `Restored` and matching client traffic.

If power fails after clearing but before saving, press **Reset client MAC**
again. A storage error blocks forwarding. One button starts the entire procedure.

## Troubleshooting

| Observation | What to check |
| --- | --- |
| Client has internet but cannot open the management IP | Use a separate upstream device. This is expected on the wired side. |
| **Bridge enabled** is on but **Bridge active** is off | Check **Ethernet link**, matching traffic, **WiFi MAC and IP verified** and **Management IP conflict**. Turning the switch off pauses forwarding and preserves the binding. |
| **Unexpected client MAC** is on | A different source was seen. Forwarding stays blocked until link loss. Reconnect the original client or follow the replacement procedure. |
| Still waiting for disconnect | Unplug at the W5500. An intermediate switch can keep the physical link up. **Ethernet link losses** counts disconnects since boot, including short ones the browser missed. |

In `learn_once` the driver checks the link every 100 ms. The main loop checks
for status changes every 50 ms. Browser delivery can take longer.
