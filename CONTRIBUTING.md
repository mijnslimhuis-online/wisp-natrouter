# Contributing

We welcome bug reports, fixes and improvements. Describe the hardware, ESPHome version, framework, reproduction steps and relevant test results. Never include credentials or private network details. Keep changes focused and preserve existing license notices.

Before a contribution is accepted, the contributor must explicitly agree to the [CLA](CLA.md) in the pull request. For example: `I have read and agree to the Contributor License Agreement in CLA.md for this contribution.` Employers or other rights holders must authorize submissions where applicable. Maintainers should record the agreement before merging.

## Community testing

Reports on the following v1.1.0 scenarios are especially useful. Use a test network and keep a working configuration and recovery image. For each report, include the release tag, network mode, expected behaviour and actual result. Remove credentials, MAC addresses and other identifying details from logs and YAML.

- **WiFi NAT** — Try a second DHCP client, remove a reservation and check a MAC-bound forward. Test a v1.0.0 configuration after applying the [migration steps](README.md#upgrading-from-v100).
- **Ethernet WAN** — Check DNS, outbound traffic and inbound forwarding before and after unplugging the uplink.
- **Ethernet LAN** — On an isolated segment, mix DHCP and static clients outside the pool. Check whether a MAC-bound forward returns after reboot and stays with the intended device.
- **Single Client Bridge** — Check upstream DHCP, management access from each side, unexpected MAC handling and the link-loss counter. Try connecting the replacement before or after seven seconds, starting with the cable unplugged, changing the button GPIO and disabling the physical button.
- **Management and recovery** — Check the login prompt from a new browser session and confirm that a known working image can be restored over USB.

See the [validation summary](README.md#validation-and-compatibility) for the checks already completed.
