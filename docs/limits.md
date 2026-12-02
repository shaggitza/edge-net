# Limits

These bounds apply to the preview. The [validation table](#what-is-verified-where)
distinguishes host tests, Docker HA integration, cross-compilation and physical qualification.

## Protocol bounds

Both sides enforce the same numbers: `components/edge_net_core/net_types.h` and
`custom_components/edge_net/net_model.py` are checked against each other by a cross-language
test, so a change on one side fails CI instead of drifting.

| Constant | Value | Applies to |
| --- | --- | --- |
| `MAX_NODES` | **40** | Certificates, LSAs and routes held by one node (revoked nodes keep their slot) |
| `MAX_NODE_ID` | 253 | Node IDs are 1–253; 254 is multicast, 255 broadcast |
| `MAX_SCOPES` | 4 | Links (broadcast domains) per node |
| `MAX_NEIGHBOURS` | 40 | Per scope on the wire; default table is 16, configurable up to 32 |
| `MAX_PACKET` | 1024 B | Routed unit before link fragmentation |
| `MIN_MTU` / `MAX_MTU` | 27 B / 508 B | Per-link MTU (27 is the legacy BLE advertisement payload) |
| `MAX_FRAGMENTS` | 64 | Fragments per routed unit |
| `MAX_REASSEMBLIES` | 4 | Concurrent reassemblies per node |
| `MAX_HOPS` | 8 | LSA flood and routing diameter |
| `MAX_TOPICS` | **64** | Topics exported by one node, including its gateway devices' |
| `MAX_VALUE` | 32 B | One topic value (`on`, `21.5`, …) |
| `MAX_MULTICAST` | 8 | Destinations per publication packet |
| `MAX_BINDINGS` | 32 | Topic entries one executor may hold at one peer |
| `MAX_MESH_RULES` | **48** | Rules in the mesh-wide catalog |
| `MAX_RULE_BYTES` | 4096 | One encoded rule |
| `MAX_RULE_MEMORY` | **32768 B (32 KiB)** | All rules held by one node |
| `MAX_BUNDLE` | 34816 B | Catalog + every rule (HA upload, keeper record) |
| `MAX_CANDIDATES` | 4 | Executors a rule may fail over between |
| `MAX_KEY` | 64 B | Node-local entity key, e.g. `light.bulb` |
| `MAX_TRIGGERS` | 16 | Triggers in one rule |
| `MAX_SYMBOLS` | 64 | Entity symbols referenced by one rule |
| `MAX_HOLD_MS` | 60 000 | Maximum hold (for) in a rule |
| `MAX_EPOCH` | 2³¹−1 | Catalog epoch ceiling; reaching it requires a new anchor |
| `KEEPERS` | 3 | Always-powered nodes the mesh elects to persist the bundle |
| `KEEPER_SETTLE` | 30 s | How long an election must hold before a keeper writes to flash |
| `KEEPER_HANDOVER` | 10 min | Minimum wait before starting a durable handoff |
| ACTION horizon | 30 s | Remote command deadline and upper bound on the receiver's ACTION grant |
| Management result cache | 4 slots, 60 s TTL | Completed mutation ACKs. Saturation returns BUSY before mutation. |
| `MAX_MEMBERS` (per entry) | 8 | Members one entry node serves |
| `MAX_MEMBER_TOPICS` | 8 | Topics one member exports |
| Desired-state entries | 128 per node | Held in RAM by keepers |
| Kept entries | 8 per owner | Accepted by a keeper for one owner |
| Link timeout | 30 s | Before a member tries the next entry candidate |

Timing on the wire: HELLO every 2 s, database sync rate-limited to 6 s, LSA refresh every
300 s, LSA expiry after 950 s, pairwise key agreement one derivation per loop pass.

## Behavioural limits

- **Failover is not instant.** After an executor disappears, the next candidate must be
  elected and subscribed — a few seconds. A trigger in that gap is caught only if its
  publication is still being retried (states, events). A pure edge is lost.
- **One overlap window has no ordering.** Commands carry absolute values and an actuator
  refuses an older sequence from the *same* executor, but between two different executors
  during a failover overlap there is no order, only dedupe of the same event.
- **Dedupe is same-event only.** It prevents the same (rule, triggering publication, step)
  from being applied twice while the dedupe record survives.
- **Every node holds every rule (≤ 32 KiB + catalog).** There is no per-node rule placement.
- **Handback requires durable retirement.** An unreachable candidate without a
  sufficient durable `retired_epoch` keeps the HA guard `pending`. An isolated node
  may still hold the previous catalog. Home Assistant enables its automation only
  after it durably clears the leaving record.
- **Former keepers can hold extra flash copies.** All three current successors must
  acknowledge durable custody before the former keeper can erase its bundle. If
  evidence is missing, it retains the copy even after the handoff timer expires.
- **Guards live in `automations.yaml`.** The integration writes the guard under the
  automation editor's own lock. If a future Home Assistant changes that internal, the
  integration warns and falls back to compare-before-write. A tool that edits the file
  without Home Assistant's editor can drop a guard; the guard is repaired on the next
  automation reload, and in that short window Home Assistant could run a rule that is also
  on the mesh.
- **Members are I/O only.** They never fall back to Home Assistant, and they reach the mesh
  through exactly one entry node.
- **An offline node cannot confirm self-revocation.** Its old catalog stays on it
  while isolated, and HA keeps the outstanding fence for delivery on reconnect.
- **Rule contents are size-bounded, not expressive.** Templates, areas/devices as targets,
  time triggers, and rules that would overflow the 32 KiB memory stay in Home Assistant.
- **Desired-state recovery.** The owner checks the stored topic identity and producer
  order when recovering its metadata. A keeper replica cannot cause a physical write
  merely because the owner rebooted or reconnected.

## Platform limits

| Platform | Limit |
| --- | --- |
| ESP8266 | Member only; 1 MB flash and ~40 KB heap cannot hold routing + rules + public-key code. `mode: node` is rejected. |
| RTL87xx / LN882x | Schema-accepted but unvalidated. Their ARP table stays at 10 entries, which caps usable neighbours; do not build a mesh around them. |
| ESP32 | Nodes drop their own datagrams while free heap is below 24 KB (`counters.sends_starved`) and skip a status report while the largest free block is below twice the previous report plus 4 KB (`counters.reports_skipped`). |
| BK72xx | The loop runs on an 8 KB task. An overflow there looks like a silent hang, not a reboot. |
| Host | Preferences must be placed on persistent storage (`ESPHOME_PREFDIR`); otherwise every restart is a new identity. |

## What is verified where

| Evidence | Scope |
| --- | --- |
| Host/simulator (ASan/UBSan) | Focused Phase 4 probes for arming, topology freshness, bundle admission, retirement, command/desired ordering, keeper custody and management. |
| Live Docker Home Assistant 2026.10.2 E2E | Earlier Phase 4 run with ESPHome Host nodes. It passed signed deployment, execution with HA stopped, reconnection, handback and legacy migration. The full Phase 4 rerun is pending. |
| Compile-only firmware matrix | ESP32-IDF, ESP32-Arduino, ESP32-C3, ESP32-Zigbee gateway, ESP8266 member and BK7231T. |
| Physical bench (G2) | Pending. At least four always-powered nodes and one member on owner-supplied hardware, power-cut flash endurance, RF timing, hardware clock drift qualification and member-side CAPS negotiation. |

| Behaviour | Simulated (host C++) | ESPHome Host lab | Physical targets |
| --- | --- | --- | --- |
| Link-state routing, leaf never transit, relay loss/return | yes | yes | compile only |
| Forged HELLO/LSA, foreign anchor | yes, including unsigned HELLO boot changes | forged certificate refused | compile only |
| Revocation persisted before effect, survives reboot, self-revoked stops | yes | through HA, delivered to every node | compile only |
| Fragmentation to a 27-byte MTU under loss | yes (10 % loss) | emulated BLE segment | compile only |
| Rule-derived subscriptions and commands, leases re-checked | yes | yes | compile only |
| Holds, cancellation, conditions, events at-least-once | yes | holds/conditions | compile only |
| Rules fetched from neighbours after restart | yes | RAM nodes killed with HA stopped | compile only |
| Keeper persists bundle before acknowledging, restores it | yes | keeper restarted with HA stopped | compiled, **never run** |
| Keeper election, settle, re-election, handoff | yes, including three durable successor receipts | three keepers agreed on every node in earlier lab runs | compile only |
| Failover, dedupe at the actuator | yes | failover ran, but no overlap occurred, so dedupe is **simulation-only** | compile only |
| Publisher reboot: key catch-up, new sequence | yes | switch restarted with HA stopped | compile only |
| HA restart keeps placement | registry unit test | HA restarted, guards returned `on_device` | — |
| Older command vs newer from the same executor | yes (forced reorder). Owner recovery was probed separately. | not forced | compile only |
| Member enrolment, entry by trial, member entities as topics | protocol sim | yes, on the IP segment | ESP8266 compile only |
| Zigbee2MQTT gateway | — | emulated bridge (broker + fake devices) | compile only |
| Real BLE advertisements, Thread radio, Zigbee coordinator | — | — | **not verified** |

The R07 48-rule install fixture measured 127,816 bytes (127.8 KB) of peak host
allocation with 32,768 bytes of encoded rules. Injected allocation failures during
decode preserved the active bundle. Target heap and concurrent workloads require
bench measurements.

Real BLE, Thread radio and on-device OTA rollback remain unverified. The current
`ieee802154` scope uses an IPv4-backed UDP adapter. Physical runs require owner-supplied
devices, reviewed board profiles and verified serial/USB recovery.

## Remaining release gates

G1 still needs selective topology repair and send-backpressure handling (R01/R06)
and a full integration rerun. G2 covers physical bench validation. The design
captures the qualification scope. See [Phase 4 protocol safety design](protocol-safety-design.md).
