# Installing the Home Assistant integration

The integration domain is `edge_net`. It runs in-process in Home Assistant Core; there is no
add-on, broker or companion daemon.

## What gets installed

| Piece | Purpose |
| --- | --- |
| Config entry (`Edge Net`) | One singleton entry. It owns the trust anchor, the rule epochs and the node registry. |
| Sidebar panel (`Edge mesh`, `/edge-mesh`) | One admin-only panel at the canonical `/edge-mesh` path: what runs where, plus **Keep state**, **Revoke** and **Refresh network**. |
| Guard sensors | `sensor.edge_guard_<automation id>` — one per managed automation. |
| Labels | `Edge: on device`, `Edge: in HA`, `Edge: pending` (maintained) and `Edge: keep in HA` (owner-set). |
| Websocket API | `edge_net/*` commands behind the panel. The node-side `edge_net_request` is an ESPHome action, exposed in Home Assistant as an ESPHome service. |

## HACS (recommended)

1. **HACS → Integrations → ⋮ → Custom repositories.**
2. Repository: `https://github.com/shaggitza/edge-net`, category **Integration**.
3. Install **Edge Net**, then restart Home Assistant.
4. **Settings → Devices & services → Add integration → Edge Net.**
5. Confirm the single config entry. No host, key or YAML is asked for: nodes come from your
   existing ESPHome entries.

Updating: update through HACS and restart. The panel and the guard sensors are re-registered
on setup; nothing needs re-pairing.

## Manual install

1. Copy `custom_components/edge_net/` into your Home Assistant `config/custom_components/`
   directory, so the path is `config/custom_components/edge_net/manifest.json`.
2. Restart Home Assistant.
3. Add the integration as in step 4 above.

Manual installs are not tracked by HACS; keep the directory in sync with the tagged release
you run. The integration's supported Home Assistant version is pinned in `hacs.json` and
listed in [compatibility.md](compatibility.md).

## Requirements

- Home Assistant `>= 2026.10.2`.
- The integration depends on `automation`, `frontend`, `http`, `persistent_notification` and
  `websocket_api`, and is loaded after `esphome`. All of these are core; nothing extra to
  install.
- Every mesh node must already exist as an **ESPHome** integration entry with its API key.
  Edge Net discovers nodes by asking each entry's device for the `edge_net_request` action.
- `automations.yaml` must be writable by Home Assistant: the guard condition is written
  there, under the automation editor's own lock.

## Adding nodes

1. Add the ESPHome device to Home Assistant with the **ESPHome** integration (Settings →
   Devices & services → Add integration → ESPHome), using the API key from the node's YAML.
2. Nothing else. Within a few seconds Edge Net enrols it:
   - it opens its own encrypted API connection to the entry's host and key (the node's
     status JSON is far longer than Home Assistant's 255-character state limit, so the
     integration does not read the text sensor);
   - it pins the node's public key (trust on first use) and installs a Home Assistant–anchored
     certificate with the node's roles;
   - it starts planning automations onto the mesh.

A node that answers with a different key than the one pinned is refused until the old node
is revoked. A node that already carries another Home Assistant's anchor is not configured,
and the panel reports `holds credentials of another Home Assistant; erase its mesh state
first`; erase its mesh state (re-flash or the node's trust reset) before enrolling it here.

## The `/edge-mesh` panel

Open **Edge mesh** in the sidebar. The panel is registered at the canonical `/edge-mesh`
path only — there is no alias — and it requires an admin user. It has two tabs:

| Tab | Contents |
| --- | --- |
| **Automations** | Every automation the integration manages, its guard state (`in_ha`, `on_device`, `pending`), the reason for anything that stayed home, and the **Keep state** toggle. Expanding a mesh rule shows the executor, the candidates in failover order, and each entity's route (local, direct or relayed, with hops and link) and subscription/key state. |
| **Network** | The mesh summary (rules on device / in HA / pending, current epoch), the node table (device, role, rules epoch, topics), **Refresh network**, and **Revoke** per node. |

Three controls change something; the rest is a view:

| Control | Websocket command | Effect |
| --- | --- | --- |
| **Keep state** checkbox (per automation) | `edge_net/mode` | Switches the rule between `state` and `action` mode, then redeploys it in a new epoch. `state`: the mesh keeps what the rule commanded and brings a device that missed it (offline, rebooted) to that state. `action`: a command not delivered within 30 s is dropped. |
| **Revoke** (per node) | `edge_net/revoke` | Revokes the node (or member) network-wide and delivers the revocation to the nodes. It must be re-added to rejoin. |
| **Refresh network** | `edge_net/refresh` | Re-plans and reconciles with the nodes immediately, instead of waiting for the next pass. |

The panel is a custom element (`<edge-net-panel>`) served from `/edge_net_static` and fed by
`edge_net/*` websocket commands.

Diagnostics beyond the panel come from each node's `status` request over
`edge_net_request`. It returns flat JSON with the node's rules (`elected`, `running`,
`armed`, plus timing), its topics (entity `key`, `value`, `commandable`), and its `inputs` —
one row per (publisher, topic, `keyed`). The values themselves are in `topics[]`; `inputs`
carries no value and no sequence. Numeric counters sit in a `counters` object (`baselines`,
`catchups`, `trigger_checks`, `trigger_matches`, `runs_refused`, `commands_deduped`,
`commands_stale`, `desired_*`, `keeper_changes`). Keeper state is top-level, not inside
`counters`: `keeper` says whether this node is one, and `keepers` lists the elected set.
Nodes do not log rule contents or keys.

## Guard sensors

Each managed automation gets one extra first condition, written into `automations.yaml`:

```yaml
- condition: state
  entity_id: sensor.edge_guard_<automation id>
  state: in_ha
  alias: Edge mesh guard
```

The condition is recognised by its `alias`, so a renamed guard sensor is repaired instead
of duplicated. The guard is stripped from the program the mesh executes; on the device it
would be meaningless.

| Guard state | Meaning | Runs where |
| --- | --- | --- |
| `in_ha` | No enrolled node can hold this rule | Home Assistant only |
| `on_device` | A node reports the current epoch and holds the rule | Mesh only |
| `pending` | An epoch change is in flight, or a candidate has not caught up | **Nowhere** — this is deliberate |
| `unavailable` | Home Assistant is starting, or the integration is not loaded | Nowhere |

Rules of the road:

- **`pending` is not an error.** It means Home Assistant closed the guard before the mesh
  could see the new epoch (HA → mesh), or the rule left the catalog and a candidate has not
  yet reported the later epoch (mesh → HA). A node that might still run the old catalog in a
  partition keeps the rule `pending` until it returns or is revoked.
- **Home Assistant never takes a rule back because a node looks offline.** That is the
  whole design: the mesh fails over inside itself, and an unreachable candidate delays the
  handback instead of silently duplicating execution.
- **Never remove the guard by hand** while the automation lives on the mesh. If you want an
  automation pinned in Home Assistant, use the label instead (below).
- Removing the integration deploys an empty catalog first and removes guards only for rules
  every candidate has dropped. A rule an unreachable node might still hold keeps its guard,
  with a notification, until that node returns or is revoked.

## Labels

| Label | Set by | Meaning |
| --- | --- | --- |
| `Edge: on device` | integration | The rule is deployed and a node holds it |
| `Edge: in HA` | integration | The rule stayed in Home Assistant (with a reason in the panel) |
| `Edge: pending` | integration | Deployment or handback in flight |
| `Edge: keep in HA` | **you** | Never offload this automation, even if it is offloadable |

The integration maintains the first three; leave them alone. `Edge: keep in HA` is the
supported way to pin an automation. Turned-off automations run nowhere: turning the
automation switch off removes the rule from the mesh as well.

## After install

Check the panel: nodes enrolled, three keepers elected once enough always-powered nodes are
up, guards `on_device` for offloadable automations, and the epoch advancing when you edit a
rule. Then read [limits.md](limits.md) — the preview has real limits — and keep
[troubleshooting.md](troubleshooting.md) open for the first day.

Migrating from the legacy `edge_rules` integration has its own procedure; do **not** run
both: [migration.md](migration.md).
