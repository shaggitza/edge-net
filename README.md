# Edge Net

Autonomous local automation for Home Assistant and ESPHome.

Home Assistant keeps owning the rules. A mesh of ESPHome nodes keeps running them when
Home Assistant is not there: the rules sit in the mesh's RAM, the mesh elects its own
executors and its own keepers, and control returns to Home Assistant only when it is safe
for it to run again.

> **Developer preview — `v0.1.0-alpha.1`**
>
> Verified in simulation (host C++ with lossy links) and in an ESPHome Host container lab
> (real UDP, real encrypted API, Home Assistant started and stopped). Compile-verified for
> ESP32 (ESP-IDF and Arduino), ESP32-C3, ESP8266 members and BK7231T. Protocol safety
> hardening (Phase 4) and physical hardware bench validation (Phase 5) are in progress.
> Nothing here has run on real radios or physical devices yet, and the open protocol
> limitations in [docs/limits.md](docs/limits.md) are real. **Not for production.**

## What it is

- **One HA integration** (`edge_net`, installed with HACS) that plans automations onto the
  mesh, signs the rule catalogs, and shows what runs where in the **Edge mesh** panel at
  `/edge-mesh`. From the panel you can switch a rule between **Keep state** and action
  mode, **Revoke** a lost node and **Refresh network**.
- **One firmware package** (`components/edge_net`, `edge_net_core`, `edge_native_core`)
  added with ESPHome's `external_components:` — no per-device YAML beyond `edge_net:`.
- **A link-state mesh** between the nodes: HELLO/LSA neighbour discovery, Dijkstra routing,
  per-hop fragmentation to the link MTU, and an Ed25519 certificate per node.
- **Optional bridges**: a Zigbee2MQTT gateway and plain BLE devices can be exported as
  mesh topics, and small ESP8266 boards can join as *members* through a full node.

## How autonomy works

1. **Home Assistant owns desired rules.** Each enabled automation the mesh can run is
   compiled to a bounded program (`ENR2` action rule / `ENR3` state rule) and shipped as
   one signed `ENU1` bundle with an `ENM1` catalog that carries an epoch.
2. **Firmware holds an acknowledged derived snapshot.** A node acknowledges what it holds
   and reports the epoch it has. Home Assistant never enables its own copy because a device
   *looks* offline; a rule returns to Home Assistant only after **every** enrolled node that
   could run it (its candidates, or every always-powered node for an open rule) reports a
   later epoch.
3. **Every node holds the catalog and rules in RAM**, and rules create the subscriptions and
   command destinations themselves. Flash copies exist only on the elected keepers.
4. **The mesh elects three keepers itself** — the steadiest relaying nodes, ties broken by
   lowest node ID. Only the elected keepers keep the bundle in flash; a node that is handed a
   bundle persists it before acknowledging and drops it again if it is not elected. A node
   that reboots fetches the catalog and the rules it is missing from its neighbours.
5. **The mesh elects the executor itself** — the willing, live node with the shortest
   critical path between the rule's trigger and the actuator it commands. Failover happens
   only inside the mesh; Home Assistant never takes a mesh rule back because a node is
   offline, and actuators drop duplicate actions during an overlap.
6. **Home Assistant guards prevent double execution.** Every managed automation gets one
   extra first condition on `sensor.edge_guard_<automation id>`, which is only `in_ha`
   while no node can hold the rule. While a deploy or handback is in flight the guard reads
   `pending` and neither side runs it.

## Install in five minutes

### 1. Home Assistant (HACS)

Add `https://github.com/shaggitza/edge-net` as a HACS custom repository of type
**Integration**, install **Edge Net**, restart Home Assistant, then add the **Edge Net**
integration. It creates one config entry and the **Edge mesh** panel at `/edge-mesh`.

Details, manual install and guard/label semantics: [docs/install-ha.md](docs/install-ha.md).

### 2. ESPHome nodes

```yaml
external_components:
  - source: github://shaggitza/edge-net@v0.1.0-alpha.1
    components: [edge_net, edge_net_core, edge_native_core]

api:
  encryption:
    key: !secret api_key
  batch_delay: 0ms        # required: see docs/install-firmware.md

edge_net:                 # no topics, ports or subscriptions to write
```

Then add the device with Home Assistant's **ESPHome** integration as usual; the Edge Net
integration enrols it on first contact (trust on first use).

Platform support, required options and the self-contained examples: [docs/install-firmware.md](docs/install-firmware.md).

## Documentation

| Document | What it covers |
| --- | --- |
| [docs/install-firmware.md](docs/install-firmware.md) | `external_components`, platform support, required `api:` options, examples |
| [docs/install-ha.md](docs/install-ha.md) | HACS/manual install, config flow, `/edge-mesh` panel, guards and labels |
| [docs/migration.md](docs/migration.md) | Moving off the legacy `edge_rules` native integration without losing state |
| [docs/security.md](docs/security.md) | Trust anchor, enrolment, signed catalogs, revocation, MQTT caveat |
| [docs/limits.md](docs/limits.md) | Exact protocol bounds and what is simulated, lab-verified or compile-only |
| [docs/compatibility.md](docs/compatibility.md) | Protocol/format/version matrix and platform matrix |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Common setup failures and what they mean |

## Requirements

- Home Assistant `2026.10.2` or newer, with HACS (or a manual copy of
  `custom_components/edge_net`).
- ESPHome `2026.9.x` to compile the firmware package. Newer ESPHome releases are not
  supported until the compatibility matrix says so.
- Encrypted ESPHome API on every node (the integration opens its own connection).
- At least one always-powered node. Real autonomy needs a handful of them; keeper election
  and failover are only shaken out with several.

## Status, honestly

| Evidence | What it covers |
| --- | --- |
| Simulated (host C++, ASan/UBSan) | Routing, loss and partitions, fragmentation at a 27-byte MTU, forged packages, revocation, keeper election and handover, failover, dedupe, rule edits |
| ESPHome Host container lab | Real UDP segments, real encrypted API, HA started/stopped, keeper restart, executor failover, member enrolment, Zigbee2MQTT gateway against an emulated bridge |
| Compile-only | ESP32 IDF/Arduino, ESP32-C3, BK7231T, ESP8266 member, plus firmware size reports |
| Not verified at all | Real BLE advertisements, Thread (IEEE 802.15.4) radio, physical hardware, OTA rollback on device |

See [docs/limits.md](docs/limits.md) for the open protocol items that must close before a
release candidate, and [docs/compatibility.md](docs/compatibility.md) for the exact versions
this preview speaks.

## License

See [LICENSE](LICENSE).
