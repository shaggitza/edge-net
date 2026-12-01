# Changelog

All notable changes to Edge Net are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) with
pre-release identifiers while it remains a developer preview.

## [Unreleased]

_Nothing yet._

## [0.1.0-alpha.1] - 2026-12-01

First developer preview. The protocol, storage format and Home Assistant entity
surface may still change without a migration path.

### Added

- Home Assistant custom integration `edge_net` (hub, `local_push`) with a
  single-instance config flow and translations.
- Mesh rule model: Home Assistant owns the desired rules, the firmware keeps an
  acknowledged derived snapshot, and rules are executed locally by the mesh's
  elected always-powered keepers.
- Rule return-to-Home-Assistant logic driven by per-node epochs and a guard
  condition on every managed automation.
- ESPHome-based node runtime with bounded rule validation and persisted
  keeper state, plus a native test suite.
- HACS metadata, brand icon, and developer-preview project scaffolding.

### Known limitations

- Firmware has been compiled and exercised in the simulation/lab harness; it is
  **not** validated on arbitrary real hardware. Generic ESP32 configuration is
  compile-only until a specific board profile is reviewed.
- The legacy `edge_rules` native entry and `edge_net` must not be active on the
  same installation at the same time; the config flow refuses to activate while
  the legacy entry is loaded.
- Mesh topology, failover timing and recovery are verified in the isolated lab
  only. No upgrade path from a pre-release snapshot is guaranteed.
- Only a single Home Assistant instance per mesh is supported.
