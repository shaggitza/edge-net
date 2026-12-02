# Compatibility

Phase 4 evidence includes host/simulator tests under ASan/UBSan and an earlier
live Docker Home Assistant 2026.10.2 E2E pass with ESPHome Host nodes. The physical
targets in the build matrix are compile-only. The complete G1 rerun and physical
bench validation (G2) are pending. See [Limits](limits.md#what-is-verified-where).

## Version matrix

| Dimension | Value |
| --- | --- |
| Release | `v0.2.0-beta.1` (developer preview) |
| Mesh wire version | **3** (`PROTOCOL_VERSION = 3`; sent as the packet's version byte) |
| Component version | `COMPONENT_VERSION = "0.2.0-beta.1"` (reported in the full status only) |
| Member version | **1** |
| Bundle format | `ENU1` |
| Catalog format | `ENM1` (also the member HKDF label) |
| Action rule format | `ENR2` |
| State rule format | `ENR3` (`ENR2` + mode byte) |
| Credential record format | `ENK2` |
| Management JSON schema | **2** |
| Private store | `.storage/edge_rules_net`, envelope v2, `schema: 3` |
| Home Assistant domain | `edge_net` |
| Sidebar panel | `/edge-mesh` (admin, canonical; no alias), static path `/edge_net_static` |
| WebSocket namespace | `edge_net/*` |
| ESPHome | **2026.9.x** (CI-tested) |
| Home Assistant | **>= 2026.10.2** minimum in `hacs.json`. Live Docker E2E uses **2026.10.2**. |
| `aioesphomeapi` | `>= 46.2.0` (pinned requirement) |

### ESPHome

- 2026.9.x is the tested line. The package compiles on it in CI for every supported
  platform.
- **2026.11 and newer are not supported yet.** The known removal of
  `API_USER_ACTION_STRINGS_SCRATCH_SIZE` is guarded, so the package does not depend on it,
  but nothing on that line is tested. The pin stays at 2026.9.x until CI covers the newer
  release.
- Older lines (2026.7 and earlier) drop the user-service translation unit unless the YAML
  declares API actions, which the component works around — but they are not tested here and
  are not supported.

### Home Assistant

- The integration is a HACS custom integration, in-process, with no add-on.
- It requires `automation`, `frontend`, `http`, `persistent_notification`,
  `websocket_api`, and loads after `esphome`.
- The guard is written into `automations.yaml` through the automation editor's registered
  view. A future Home Assistant that changes that internal causes a warning and a
  compare-before-write fallback; it is not a supported integration point to rely on.

### Wire compatibility rules

| Situation | Behaviour |
| --- | --- |
| Node holds protocol 3 | Base packet framing matches. Phase 4 command, grant and handoff extensions require peers with matching support. |
| Node holds protocol 2 (P-256 identity) | Refused; it keeps its boot counter and must be re-enrolled from scratch |
| Node runs firmware with a 16-entry neighbour table | A mesh keeps 16 neighbours per link until **every** node reads the larger table |
| Node runs firmware with 32 node slots | A mesh stays at 32 nodes until **every** node runs 40-slot firmware. The older 32-slot node refuses a longer HELLO/LSA list, so the larger limit only becomes usable once no such node is enrolled. |
| Catalog epoch below the node's durable `retired_epoch` or older than its active epoch | Refused |
| Catalog epoch newer | Fetched from a neighbour; the node pulls the catalog, then the missing rules |
| Rule bytes do not hash to the catalog digest | Dropped |
| Management JSON schema 2 | Full status and compact mutation ACKs remain schema 2. Updated clients support 128-bit client correlation. |

Upgrade order matters: update Home Assistant first, then nodes, then rely on the larger
limits. Raising the node or neighbour limits before every node supports them is rejected by
the older peers, not silently tolerated.

The outer protocol byte alone establishes no Phase 4 compatibility. The
`v0.2.0-beta.1` test results apply to the tested peer set. Authenticated
member-side CAPS negotiation and mixed-revision activation need qualification
before a physical rollout.

## Platform matrix

| Platform | Mode | Compiles | Runs in lab | Physical hardware |
| --- | --- | --- | --- | --- |
| Host (Linux) | node | yes | **yes** | not applicable |
| Host (Linux) | member | yes | **yes** | not applicable |
| ESP32, ESP-IDF | node | yes | no | **never run** |
| ESP32, Arduino | node | yes | no | **never run** |
| ESP32-C3 | node | yes | no | **never run** |
| ESP32-Zigbee | gateway node | yes | no | **never run** |
| BK7231T (LibreTiny) | node | yes | no | **never run** |
| RTL87xx / LN882x | node | schema-accepted | no | **never run, unvalidated** (10-entry ARP table) |
| ESP8266 1 MB | **member only** | yes | no | **never run** |
| ESP8266 `mode: node` | — | **rejected at validation** | — | — |

"Compiles" means the example YAML builds and links. G2 requires at least four
always-powered nodes and a member on owner-supplied hardware to qualify runtime
memory, power-cut flash endurance, RF timing, hardware clock drift and member-side
CAPS negotiation. The ESP32-Zigbee build covers the Zigbee2MQTT gateway profile.

## Feature availability by platform

| Feature | Host | ESP32 | BK72xx | ESP8266 member |
| --- | --- | --- | --- | --- |
| Routing, rules, executor | yes | yes (compiled) | yes (compiled) | no (by design) |
| Flash-persisted keeper bundle | file store | NVS | FlashDB | member credential only |
| UDP scopes | yes | yes | yes | lwIP raw UDP |
| Emulated BLE scope (UDP, 27 B MTU) | yes | yes | yes | no |
| Real BLE advertisements | no | compiled, **unverified** | no | no |
| Thread (`ieee802154`) | IPv4-backed adapter only | IPv4-backed adapter only | IPv4-backed adapter only | no |
| Zigbee2MQTT gateway | yes (lab, against an emulated bridge) | compiled, **unverified** | compiled, **unverified** | no |
| Foreign (plain BLE) topics | yes | compiled | compiled | no |
| Panic report (RTC memory) | no | Arduino framework only | no | no |

## Store compatibility

| Situation | Result |
| --- | --- |
| Existing `schema: 3` store from the legacy `edge_rules` native backend | Adopted in place: anchor, epoch, nodes, members, modes, bundle preserved ([migration.md](migration.md)) |
| `schema: 2` or older (P-256 anchor) | Replaced; every node must be re-enrolled |
| Corrupt or unreadable store | The integration refuses to deploy and logs; restore a backup rather than deleting the anchor |
| Node record pinned to another anchor | Left alone; reset the node to enrol it here |

## Reporting incompatibilities

Include the release tag, ESPHome version, Home Assistant version, platform, the node's
`status` JSON and the panel's Network tab. Those four fields explain almost every
compatibility failure.
