# Troubleshooting

Work top-down: validation errors happen before the node exists, enrolment problems happen
before any rule is planned, and guard problems happen after a rule exists.

## Validation and compile failures

### `mode: node` rejected on ESP8266

```text
ESP8266 supports mode: member only; full node mode requires ESP32, BK72xx, or Host
```

A 1 MB ESP8266 cannot hold routing, rule execution and public-key code. Use `mode: member`
or omit `mode` (`auto` picks member on ESP8266 and node everywhere else). Member mode also
rejects `node_id`, `scopes`, `events`, `foreign` and `zigbee2mqtt`, because a member is I/O,
not a mesh node. See [install-firmware.md](install-firmware.md).

### Two scopes resolve to the same local UDP port

```text
Scopes 1 and 2 share local UDP port 19701; use distinct ports for UDP scopes.
Different broadcast addresses do not isolate wildcard receive sockets.
```

An omitted port means **19701**, so two omitted ports collide, and so do omitted plus an
explicit 19701. Give every UDP-backed scope in one component a distinct port (`19702`,
`19703`, …) on every participating peer. `type: ieee802154` and `emulated: true` BLE both
use UDP endpoints; genuine BLE advertisements (`ble_tracker_id`) do not.

### `wifi power_save_mode is not 'none'`

A warning, not an error. ESP32 defaults to modem sleep, and the access point then holds each
datagram until the next beacon — about 100 ms per hop, on every retransmission and key
agreement. Set:

```yaml
wifi:
  power_save_mode: none
```

on mains-powered nodes.

### The node builds but faults on boot with a `FileStore` / store error

A record store failed. Host nodes need a writable, persistent preferences directory; ESP32
uses NVS; BK72xx uses the preferences partition. A node that cannot persist **faults instead
of acknowledging**, which is deliberate: an unacknowledged rule is safer than a keeper that
lies about its flash contents.

## Home Assistant integration

### The integration will not start: another owner holds the store

Edge Net refuses to load while a legacy `edge_rules` entry with `backend: native` is loaded.
Both would open `.storage/edge_rules_net`, and two writers can deploy conflicting catalogs
in the same epoch, own the same guards and corrupt the epoch lineage.

This is the **dual-writer conflict**, and the refusal is the fix. Do not disable the guard,
rename the store or try both at once. Follow [migration.md](migration.md): disable the old
entry with Home Assistant stopped, start Home Assistant, then add Edge Net, which adopts the
existing store.

Symptom if you ignore it: guards flip between `in_ha` and `on_device` on their own, the epoch
jumps backwards in the panel, rules run twice or not at all.

### The integration loads but no node appears

- The ESPHome entry must be **loaded** and reachable; Edge Net uses the entry's host and API
  key, not discovery.
- The device must expose the `edge_net_request` action. A device whose firmware has no
  `edge_net:` block is ignored.
- Check the API key: Edge Net opens its own encrypted connection, so a key mismatch looks
  like an unreachable node even though the ESPHome integration still works from cache.
- A node that answers `holds credentials of another Home Assistant; erase its mesh state first`
  already carries another anchor. Erase its mesh state (re-flash or the node's trust reset)
  before enrolling it here.

### A node is refused after a re-flash

Trust on first use pinned the old public key. A re-flash that regenerates the identity
answers with a new key, which is refused by design. Revoke the old node in the panel, then
let it enrol again. See [security.md](security.md).

### The panel is missing

- It is admin-only; a non-admin user does not see **Edge mesh**.
- HACS/manual install must leave the integration at `custom_components/edge_net/`; a renamed
  directory means the package is never loaded.
- Check the log for a frontend registration error. `/edge-mesh` is the only registered path:
  there is no `/edge-net` alias, so a bookmark or link to `/edge-net` does not open the panel.

## Management replies and bundle uploads

### Missing `api: batch_delay: 0ms`

```yaml
api:
  encryption: { key: !secret api_key }
  batch_delay: 0ms
```

The node answers management requests through a text sensor's state. ESPHome's native API
batches state publications by default, so a reply can be merged into the next one or arrive
late. Symptoms:

- the panel shows a stale epoch after a deploy;
- a bundle upload appears to hang, then retries;
- a guard stays `pending` even though the node is online and running the rule;
- the node's reported epoch stops advancing after a deploy.

`batch_delay: 0ms` is required. It is not a performance tweak. The underlying reply contract
(H03) is still partially open in the protocol ledger — see [limits.md](limits.md) — so if a
reply is lost on a very busy node, retry the deploy rather than assuming the rule failed.

### The bundle upload keeps retrying

- The bundle is bounded: catalog + rules ≤ 34816 bytes, rules ≤ 32768 bytes, ≤ 48 rules,
  ≤ 4096 bytes per rule. A plan that exceeds a bound is refused in Home Assistant first, so
  look for the reason in the panel.
- On ESP32, a node under heap pressure drops its own datagrams (`counters.sends_starved`) and
  skips oversized status reports (`counters.reports_skipped`). The mesh retransmits; the
  upload should complete once the radio calms down.
- Home Assistant hands the bundle to the nodes it is connected to, keepers first, then the
  mesh spreads it. A node that is not directly connected still gets it from a neighbour —
  give it a moment.

## Guards

### A guard is stuck in `pending`

`pending` means "an epoch change is in flight, or a candidate has not caught up". It runs
**nowhere** — not on the mesh, not in Home Assistant. That is the safety property.

Check, in this order:

1. **Is this a mesh → HA handback?** The rule left the catalog in a new epoch. The guard
   opens only after *every* enrolled, unrevoked candidate reports that epoch or a later one.
   One offline candidate keeps it `pending` by design, possibly forever.
2. **Is this an edit?** A changed program has a new digest and is redeployed in the next
   epoch. It stays `pending` until every candidate holds the new version.
3. **Is the candidate actually running the rule?** Read its `status` JSON: `elected`,
   `running`, `armed`, plus `epoch`. A node that shows the rule but not `armed` is still
   waiting for subscription acknowledgements or topic keys.
4. **Is a node unreachable that you do not need?** Revoke it in the panel. Revocation is the
   only supported way to stop waiting for a lost node. Do not remove the guard.
5. **Did the automation become non-offloadable?** Templates, areas/devices as targets, time
   triggers or a memory overflow move it back to Home Assistant; the panel names the reason.

Only after the node reports the epoch should the guard become `on_device` (mesh) or `in_ha`
(returned home). If it flips to `in_ha` while the mesh still runs the rule, stop and read the
panel before touching anything: that is the double-execution case the guard exists for.

### A guard reads `unavailable`

Normal while Home Assistant starts or the integration is not loaded. The automation does not
run in Home Assistant in that state, which is intended: an unavailable guard must never be
read as permission.

### The guard disappeared from an automation

A tool that edits `automations.yaml` without Home Assistant's automation editor can drop the
condition. On the next automation reload the integration re-adds it and reloads again. In
that short window Home Assistant could run a rule that is also on the mesh, so avoid
out-of-band edits.

### `edge_guard_..._2` entities appeared

The entity registry rows were not migrated, and Home Assistant created suffixed duplicates.
This should not happen on the supported migration path. Stop, restore the entity registry
backup, and repeat the migration; a guard condition pointing at the original entity ID will
otherwise block forever. See [migration.md](migration.md).

## Host nodes

### The node forgets its identity and rules on every restart

ESPHome Host saves preferences under `$HOME/.esphome/prefs` unless told otherwise. In a
container that directory is inside the disposable layer, so every restart is a new node:
new keys, refused by trust on first use, and no persisted keeper bundle.

Set a persistent directory:

```yaml
# docker-compose / container environment
environment:
  ESPHOME_PREFDIR: /state
volumes:
  - ./state:/state
```

A working directory alone is not enough. This bites hardest on keepers: the node that was
supposed to restore the house's rules comes back empty and asks its neighbours for them.

### The Host node cannot open its UDP scope

Another process on the host already bound the port, or two scopes in the same component
resolve to one port. Ports are per component, not globally reserved: check the container's
port usage first, then the scope list.

## Behaviour that looks wrong but is not

| Observation | Why |
| --- | --- |
| A rule does nothing for a few seconds after boot or failover | Nothing executes during the first seconds after boot, and a failover needs election plus subscription. A pure edge in that gap is lost. |
| Turning the automation off makes it run nowhere | A turned-off automation also leaves the mesh. "Off" means off on both sides. |
| A restarted node does not react to a switch that was already on | The first non-live value is a **baseline**, not a trigger. A switch flipped while the rule was arming is its starting state. |
| `commands_deduped` stays 0 after a failover | Dedupe only fires when two executors actually overlap. That has not been forced in the lab; dedupe is simulation-verified only. |
| A light comes up with its boot state, then changes | A kept light's boot state is a guess, not a write. When the keepers push the stored entry back, the light follows it. |
| A Zigbee device does not respond | MQTT is plaintext QoS 0 on a trusted segment: check broker reachability, credentials and base topic before blaming the mesh. |
| A node's status entity shows nothing | The status text sensor is diagnostic and disabled by default; Home Assistant reads the JSON over its own API connection instead. |
| Two different executors disagree after a partition heals | Commands are ordered per executor, not across executors. Dedupe covers the same event only. |

## Before filing a report

Collect:

1. the release tag, ESPHome and Home Assistant versions;
2. the platform and the exact node YAML (redact keys);
3. each affected node's `status` JSON;
4. the panel's Network tab and the guard states;
5. relevant log lines with timestamps.

Do not paste API keys, the anchor, private keys or your network addresses. See
[limits.md](limits.md) for what is already known to be open — a report that matches a listed
Phase 4 item is expected behaviour for this preview.
