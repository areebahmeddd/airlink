# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-11-08

### Added

- **[Relay](https://github.com/areebahmeddd/airlink/blob/main/docs/PROTOCOL.md#relay-behavior):** each packet forwarded once per neighbor with only its TTL changed, under the phones' TTL, jitter and priority rules, with signatures checked wherever the phones check them.
- **[Catch-up](https://github.com/areebahmeddd/airlink/blob/main/docs/PROTOCOL.md#gossip-sync):** gossip sync of public, location channel, group and board messages for phones that were away, over Bluetooth only. Forged replies are dropped, so they cannot hide the genuine message.
- **[Mailbox](https://github.com/areebahmeddd/airlink/blob/main/docs/PROTOCOL.md#courier-mailbox):** end-to-end encrypted courier mail, kept across reboots and delivered only to the phone that proves it is the recipient.
- **[LoRa trunk](https://github.com/areebahmeddd/airlink/blob/main/docs/LORA.md):** text between nodes over the SX1262, authenticated per node pair, with selective-repeat ARQ and a duty budget that survives resets.
- **[Regions](https://github.com/areebahmeddd/airlink/blob/main/docs/LORA.md#regions):** US, EU, India, Australia and New Zealand, and Southeast Asia. No default; the trunk stays silent until one is set.
- **[Clock](https://github.com/areebahmeddd/airlink/blob/main/docs/PROTOCOL.md#time):** wall time from nearby phones, one vote each, slewed rather than stepped. Mail expires only once two phones agree.
- **[Updates](https://github.com/areebahmeddd/airlink/blob/main/docs/OTA.md):** node-to-node OTA signed with a per-fleet owner key. A new image boots on trial and rolls back on a fault. Link-local, so phones never carry it.
- **[Security](https://github.com/areebahmeddd/airlink/blob/main/docs/RELEASE.md):** Secure Boot, flash and settings encryption on release builds, a provisioning lock that closes the serial loader, pinned signing keys and per-link limits on verification work.
- **[Boards](https://github.com/areebahmeddd/airlink/blob/main/docs/BOARDS.md):** Heltec WiFi LoRa 32 V4, V4-R8 and V3, LilyGO T-Beam Supreme, Seeed XIAO ESP32-S3 with Wio-SX1262, and two ESP32-C6 boards for Bluetooth-only nodes.
- **[Tooling](https://github.com/areebahmeddd/airlink/blob/main/docs/TESTING.md):** serial console, web flasher, host tests under ASan and UBSan, fuzzing, on-device tests and reproducible release builds with SBOMs and build provenance.
