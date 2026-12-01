# Airlink

<p>
  <a href="https://github.com/areebahmeddd/airlink/releases"><img src="https://img.shields.io/github/v/release/areebahmeddd/airlink?style=flat-square" alt="release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="license" /></a>
  <a href="https://github.com/espressif/esp-idf/releases/tag/v6.1.1"><img src="https://img.shields.io/badge/ESP--IDF-v6.1.1-red?style=flat-square" alt="ESP-IDF" /></a>
  <a href="https://github.com/areebahmeddd/airlink/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/areebahmeddd/airlink/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <a href="https://codecov.io/gh/areebahmeddd/airlink"><img src="https://img.shields.io/codecov/c/github/areebahmeddd/airlink?style=flat-square" alt="coverage" /></a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/areebahmeddd/airlink"><img src="https://api.securityscorecards.dev/projects/github.com/areebahmeddd/airlink/badge?style=flat-square" alt="OpenSSF Scorecard" /></a>
</p>

Relay node firmware for [Airhop](https://github.com/areebahmeddd/airhop) and [bitchat](https://github.com/permissionlesstech/bitchat). It turns an ESP32 board into a fixed node in a Bluetooth mesh of phones and forwards their packets unchanged, so two phones out of each other's range still reach each other. A board with an SX1262 LoRa radio also links to another node kilometers away, with no phone in between.

It implements the bitchat protocol as [Airhop's specification](docs/PROTOCOL.md) defines it. Private messages and mail stay end-to-end encrypted between the phones, so the node cannot read them. It holds no key but its own and does not advertise which phones are near it.

Read the [Airlink whitepaper](https://areeb.dev/airlink-whitepaper.pdf) for the full design.

## What It Does

| Feature                                     | Description                                                                                                                                                       |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Relay](docs/PROTOCOL.md#relay-behavior)    | Forwards each packet once to every neighbor under the phones' TTL and timing rules, with live voice and video kept on time                                        |
| [Catch-up](docs/PROTOCOL.md#gossip-sync)    | Keeps recent public, location channel, group and board messages, and sends a returning phone what it missed                                                       |
| [Mailbox](docs/PROTOCOL.md#courier-mailbox) | Holds end-to-end encrypted mail for an absent phone across reboots, and hands it over once that phone proves who it is                                            |
| [LoRa trunk](docs/LORA.md)                  | Carries text between nodes kilometers apart, authenticated per node pair, acknowledged and retried, within each region's power and airtime limits                 |
| [Updates](docs/OTA.md)                      | Takes a newer image signed with the fleet's key from a neighboring node, and keeps the old one until the new one runs                                             |
| In the apps                                 | Airhop lists the node as equipment, with a radio tower icon and no Message or Send ecash action. A bitchat user who messages it gets a reply saying it is a relay |

## Boards

| Board                               | Chip     | LoRa   | Display | PSRAM |
| ----------------------------------- | -------- | ------ | ------- | ----- |
| Heltec WiFi LoRa 32 V4              | ESP32-S3 | SX1262 | OLED    | 2 MiB |
| Heltec WiFi LoRa 32 V4-R8           | ESP32-S3 | SX1262 | OLED    | 8 MiB |
| Heltec WiFi LoRa 32 V3              | ESP32-S3 | SX1262 | OLED    | None  |
| LilyGO T-Beam Supreme               | ESP32-S3 | SX1262 | OLED    | 8 MiB |
| Seeed XIAO ESP32-S3 with Wio-SX1262 | ESP32-S3 | SX1262 | None    | 8 MiB |
| ESP32-C6-DevKitC-1                  | ESP32-C6 | None   | None    | None  |
| Seeed XIAO ESP32-C6                 | ESP32-C6 | None   | None    | None  |

> [!TIP]
> Use the Heltec V4 for LoRa nodes: its front end transmits up to 28 dBm where the region allows it, and its PSRAM keeps more history and mail than a board without (see [docs/MEMORY.md](docs/MEMORY.md)). Flash the V4 or the V4-R8 image to match its chip marking (ESP32-S3R2 or ESP32-S3R8). See the [board notes](docs/BOARDS.md) for pin maps and per-board details.

## Getting Started

1. **Flash it** from the [web flasher](https://areebahmeddd.github.io/airlink) in Chrome or Edge, or build it yourself (below). A board flashed from the web flasher takes only signed updates over the air (see [docs/RELEASE.md](docs/RELEASE.md)).
2. **Set the LoRa region** at the serial console (115200 baud), on a board with LoRa. The node stays silent on LoRa until a region is set, since no single setting is legal everywhere:

   ```text
   region eu
   reboot
   status
   ```

   The regions are `us`, `eu`, `in`, `anz` and `sea`, each with [the rule behind it](docs/LORA.md#regions).

3. **Name it**, optionally (`nickname relay-west`).
4. **Provision and lock it** before it leaves your hands. Give it the fleet's update key and fingerprint, from the line the [key tool](docs/OTA.md#one-time-setup) printed or the one the web flasher shows:

   ```text
   owner <key> <fingerprint>
   status
   lock yes
   reboot
   ```

> [!WARNING]
> The lock cannot be undone, and fixes the region and name too. Until then, anyone with a USB cable can set their own update key and lock the node to it.

## Building and Testing

Everything builds in one pinned Docker image with ESP-IDF and the host tools, so a build comes out the same on every machine:

```bash
scripts/docker.sh 'scripts/build.sh heltec_v4 dev'   # one board, in the dev or release profile
scripts/check.sh                                     # the checks CI runs
```

With ESP-IDF v6.1.1 installed locally, `scripts/build.sh heltec_v4 dev flash monitor` builds, flashes and opens the console. The protocol core is plain C with no ESP-IDF dependency, so its [tests, simulations and fuzzers](docs/TESTING.md) run on the host under AddressSanitizer and UndefinedBehaviorSanitizer. The [release process](docs/RELEASE.md) covers signing and the one-time eFuse changes a release image makes. To contribute, read the [contributing guide](CONTRIBUTING.md).

## Documentation

| Document                                  | Description                                                                  |
| ----------------------------------------- | ---------------------------------------------------------------------------- |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md)   | The layers, the tasks, how a packet moves through the node and what persists |
| [PROTOCOL.md](docs/PROTOCOL.md)           | Each protocol rule the node follows, where it is implemented and its test    |
| [LORA.md](docs/LORA.md)                   | What crosses the trunk, its link layer, airtime and the region profiles      |
| [OTA.md](docs/OTA.md)                     | Node-to-node updates: the keys, the packets and publishing an update         |
| [BOARDS.md](docs/BOARDS.md)               | Pin maps, RF paths, per-board notes and adding a board                       |
| [MEMORY.md](docs/MEMORY.md)               | Flash layout, flash wear and the RAM tables per board                        |
| [TESTING.md](docs/TESTING.md)             | The host checks, the on-device tests and the hardware test plan              |
| [RELEASE.md](docs/RELEASE.md)             | Cutting a release, the two signing keys and what a release image burns in    |
| [CHANGELOG.md](CHANGELOG.md)              | What each release shipped                                                    |
| [DESIGN-REVIEW.md](docs/DESIGN-REVIEW.md) | What review found, the decisions taken and the risks kept on purpose         |
| [CONTRIBUTING.md](CONTRIBUTING.md)        | Setting up, testing, commits and pull requests                               |
| [AGENTS.md](AGENTS.md)                    | The rules and conventions for changing the code                              |
| [SECURITY.md](SECURITY.md)                | Security policy and vulnerability reporting                                  |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)  | Community standards and expectations                                         |

## Acknowledgments

- Forked from [Bitle](https://github.com/bitleproject/bitle) by Mark Soares, with the LoRa trunk frame, its reliability state machine and the Heltec V3 support by [callebtc](https://github.com/callebtc), which this builds on.
- [bitchat](https://github.com/permissionlesstech/bitchat), public domain: the protocol, and the recorded packets the codec is tested against.
- [Monocypher](https://monocypher.org) and [miniz](https://github.com/richgel999/miniz), vendored with their licenses.
- The [Meshtastic](https://meshtastic.org) board variants, for cross-checking pin maps and the Heltec V4 front end.
