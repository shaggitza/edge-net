# Migrating from the legacy `edge_rules` integration

This page is for installations that already run the old `edge_rules` integration with a
`backend: native` config entry and want to move to the standalone `edge_net` integration
without losing the trust anchor, the epoch, the enrolled nodes or the guards.

If you are installing Edge Net for the first time, skip this page and read
[install-ha.md](install-ha.md).

> **Read the two "never" rules first.** They are the difference between a migration and an
> outage.

## Why you must not run both

`edge_rules` (native backend) and `edge_net` are two front ends to **the same private
store**: `.storage/edge_rules_net`. It holds the Ed25519 trust anchor that signs node
certificates and rule catalogs, the monotonic rule epoch, every enrolled node and member,
the pinned public keys, the roles, the current signed bundle and the rules waiting to leave.

The store has a single-writer contract. Only one integration may open it at a time, before
loading it, scanning ESPHome devices or editing `automations.yaml`. Two writers do not
"share" it:

- the second writer can overwrite the first one's epoch and bundle with a stale copy;
- either writer can deploy a different catalog to the same nodes in the same epoch;
- both register the same sidebar panel and both try to own the same guard sensors;
- the resulting double plans can leave an automation `in_ha` on one side and `on_device` on
  the other, which is exactly the double execution the guards exist to prevent.

`edge_net` refuses to start while a native `edge_rules` entry is loaded. Do not treat that
refusal as a bug to work around; it is the guard rail.

## Why you must not use the old removal button

Removing the legacy native entry through the UI runs its `async_remove_entry` hook, which
calls `uninstall()`. That is destructive by design and wrong for a migration:

1. It **deploys an empty catalog** to every reachable node, taking your rules off the mesh.
   Rules an unreachable node still holds keep running there, so the house ends up
   half-configured.
2. It **strips the guard conditions** from `automations.yaml` for every automation no
   candidate still holds. Home Assistant then runs those automations again while a node in a
   partition may still be running the old copy.
3. It leaves you with no migration: guards must be added back, the epoch has moved, and the
   nodes that were offline during removal hold state you no longer track.

The old entry is **retired**, not uninstalled. The order below is the whole safety argument:
**disable** the legacy entry (never delete it), install `edge_net` and let it adopt the store,
**verify** the migration and the guards, **then** remove `custom_components/edge_rules/`, and
only **then** delete the now-hookless disabled entry. Follow the procedure below.

## Before you start

1. **Back up the whole config directory**, or at minimum:
   - `.storage/edge_rules_net` (or `config/.storage/edge_rules_net`)
   - `.storage/core.config_entries`
   - `.storage/core.entity_registry`
   - `.storage/core.label_registry`
   - `automations.yaml`
2. **Record the current state** from the old panel: node IDs and names, members, current
   epoch, keeper set, which automations are on device and which in HA, and the reason for
   each in-HA rule.
3. **Record the guard entity IDs**, including any you renamed by hand. You will compare them
   after the switch. In the entity registry they are the rows whose platform is
   `edge_rules` and whose entity ID starts with `sensor.edge_guard_`.
4. **Note the label usage**: which automations carry `Edge: keep in HA`.
5. Make sure Home Assistant is on a supported version ([compatibility.md](compatibility.md))
   and that all nodes are reachable if you can arrange it. Offline nodes are handled, but
   the migration is easier to verify when they are up.

## Procedure

### 1. Install the new files while the old integration is not running

1. Install `custom_components/edge_net/` (HACS or manual copy, see
   [install-ha.md](install-ha.md)). HACS copies files and asks for a restart; Edge Net is not
   loaded until that restart, so the store has one writer throughout.
2. **Disable the legacy entry, do not remove it:** Settings → Devices & services → the old
   Edge Rules entry → ⋮ → **Disable**. This unloads it immediately and keeps the config entry
   on disk.
3. Restart Home Assistant. The legacy integration is disabled, so it does not open the store,
   does not scan devices, does not touch `automations.yaml` and does not register its panel.

If the UI cannot unload a legacy entry that is stuck in `setup_retry`, stop Home Assistant
and set `"disabled_by": "user"` on the `edge_rules` entry in
`.storage/core.config_entries`. Editing with Home Assistant stopped is what matters: nothing
may be writing while ownership changes.

The integration's own refusal message says the same thing: *"Disable or unload the legacy
Edge Rules native integration and wait for it to unload before starting Edge Net. Keep the
legacy config entry so its uninstall hook does not retire the mesh rules."* A legacy entry
counts as active while it is loaded, setting up, unloading, failed-unloading, or retrying
while enabled.

### 2. Add the Edge Net integration

**Settings → Devices & services → Add integration → Edge Net.** One entry, no options.

Add it immediately after the restart. Between disabling the legacy entry and adding Edge Net,
its guard sensors are unavailable, so managed automations do not run in Home Assistant — the
mesh still holds them, and the house keeps working through the nodes, but do not park in this
state. Adding the entry takes seconds and is the step that restores the guard sensors.

On setup Edge Net opens the existing `.storage/edge_rules_net` and **adopts it in place**. It
does not create a new store and does not re-anchor:

| Preserved | Detail |
| --- | --- |
| Trust anchor | The same Ed25519 key pair. Nodes keep trusting it; no re-enrolment. |
| Epoch | Continues from the stored value; the next deploy signs a higher epoch. |
| Enrolled nodes and members | Node IDs, pinned public keys, roles, generations, revocations, member records. |
| Rule modes | `action` vs `state` (keep-state) per automation stays as it was. |
| Current bundle | The exact signed bundle of the last deployed epoch. |
| Leaving rules | Rules that were waiting to leave stay tracked. |

The store stays private: anchor, node keys and rule contents never appear in the UI or in
logs.

**Protocol-2 stores are the one exception.** A store written by the old P-256 (protocol 2)
mesh cannot sign for protocol-3 Ed25519 nodes. It is replaced, and the nodes must be
enrolled again (their old certificates are void). The panel makes this visible; expect to
re-enrol if your deployment predates protocol 3.

### 3. Guard entities are migrated, not recreated

Guard sensors belong to a platform, and the platform is changing from `edge_rules` to
`edge_net`. If the rows were simply left behind, Home Assistant would create new sensors
with suffixed IDs (`sensor.edge_guard_<id>_2`), the old guard conditions in
`automations.yaml` would point at dead sensors, and the guards would block every managed
automation forever.

Instead the integration moves each registry row to the new platform with
`async_update_entity_platform`, which:

- keeps the **default** entity ID (`sensor.edge_guard_<automation id>`);
- keeps **user-renamed** entity IDs exactly as you set them;
- keeps the row's unique ID, so no `_2` suffix is generated;
- leaves the guard condition in `automations.yaml` byte-identical, because it names the same
  `entity_id` and the same `alias: Edge mesh guard`.

Labels are stored in Home Assistant's label registry, keyed by automation, not by
integration. `Edge: on device`, `Edge: in HA`, `Edge: pending` and your own
`Edge: keep in HA` all survive; the integration re-applies the first three as state changes.

### 4. Verify

Do not skip this; the store is fine but the guards are the safety property.

| Check | Pass condition |
| --- | --- |
| Guard entity IDs | The same `sensor.edge_guard_*` IDs as before, now with platform `edge_net` |
| No duplicates | No `sensor.edge_guard_*_2` entities exist |
| Guard states | `on_device` for rules that were on device, `in_ha` for rules kept home, `pending` only where a node has not caught up |
| Labels | Same three integration labels plus your `Edge: keep in HA` pins |
| Panel | Same enrolled nodes/members, same epoch lineage (monotonically ahead), keepers elected |
| Automations | One mesh-only rule toggles and the device responds; Home Assistant's own automation does not run it |
| HA down | Stop Home Assistant, toggle the same device at the node, confirm it still runs, start Home Assistant, confirm the guard did **not** flip to `in_ha` |
| Storage | `.storage/edge_rules_net` still exists and is still `schema: 3` |

If a guard reads `pending` right after the migration, wait for the nodes to report the
current epoch before treating it as a failure. A node that is offline will hold its rule
`pending` by design — that is the correct answer, not a bug.

### 5. Retire the old entry — code first, entry last

Once the checklist in step 4 passes, the legacy code and its config entry are dead weight.
Retire them in this order — it is the reverse of what feels natural, and the order is the
safety property:

> **Warning.** Do **not** delete the legacy `edge_rules` config entry while
> `custom_components/edge_rules/` is still installed. Deleting an entry — **even a disabled
> one** — runs the integration's `async_remove_entry` hook when its code is present, and that
> hook calls the destructive `uninstall()`: it deploys an empty catalog to every reachable
> node and strips the guard conditions for every automation no candidate still holds. Remove
> the legacy code first; then no hook is left to run.

1. Confirm step 4's checklist still passes. Guards verified is the gate for everything below.
2. Stop Home Assistant.
3. Delete `custom_components/edge_rules/` (and the old panel assets or card, if you added
   them). Leave `.storage/edge_rules_net` alone: `edge_net` owns it now and it holds the
   trust anchor.
4. Start Home Assistant and check that the `edge_net` entry still sets up, the guards keep
   their states and the panel shows the same nodes and epoch. A legacy entry whose code is
   gone is inert: it cannot load, cannot open the store and cannot register a panel.
5. Only now delete the disabled legacy entry: **Settings → Devices & services →** the old
   Edge Rules entry **→ ⋮ → Delete**. With the code removed the removal hook does not exist,
   so the delete cannot deploy an empty catalog or strip a guard. Deleting its object from
   `.storage/core.config_entries` with Home Assistant stopped is equally safe, and leaving it
   disabled indefinitely is harmless too — it just stays visible in the UI.

Skipping the code removal and deleting the disabled entry first is the one ordering mistake
this procedure exists to prevent.

## Rollback

The migration is reversible because nothing was destroyed:

1. **Disable** the `edge_net` config entry (do not remove it). Unloading it stops the mesh
   owner, removes the panel and **returns the migrated guard registry rows to the legacy
   platform**, so the old entry can own its sensors again without restoring the entity
   registry by hand. Removing the entry instead runs its retirement path — an empty catalog
   and guard cleanup — which is exactly what a rollback does not want.
2. Stop Home Assistant.
3. Restore `.storage/edge_rules_net` and `automations.yaml` from the backup, plus
   `.storage/core.entity_registry` / `core.label_registry` / `core.config_entries` if you
   edited them.
4. Start Home Assistant and re-enable the old entry.

Epoch safety: a restored, older store is safe. On the next deploy, Home Assistant signs an
epoch above anything the nodes report, so a stale restored epoch can never be accepted as
newer by the mesh.

Rollback does not require touching the nodes. They hold rules in RAM, the elected keepers
hold the persisted bundle, and they accept a later epoch from Home Assistant when it comes
back. Guards return to their old states once the old integration re-plans.

## What not to do

- Do not add the `edge_net` entry while the `edge_rules` native entry is still loaded. The
  dual-writer gate is there to stop a split-brain epoch.
- Do not use **Remove** / **Delete** on the legacy entry to "clean up" — and in particular do
  not delete it while `custom_components/edge_rules/` is still installed: its removal hook
  calls `uninstall()`. Remove the code first, then the entry.
- Do not delete `.storage/edge_rules_net` as a fresh start unless you intend to re-enrol
  every node. It is the trust anchor: deleting it invalidates every node certificate.
- Do not rename guard sensors during the migration. Renaming is supported, but doing it in
  the same window makes verification harder to read.
- Do not copy a test fixture's demonstration rules into a real installation; start from your
  own automation set.
