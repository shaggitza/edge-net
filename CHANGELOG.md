# Changelog

All notable changes to Edge Net are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) with
pre-release identifiers while it remains a developer preview.

## [0.2.0-beta.1] - 2026-12-02

### Protocol safety hardening (Phase 4 / G1)

- **4a · V03, V04, ordered SUB and A03b.** A verified publisher reboot clears stale
  input state and affected holds. A rule must be armed with current grants, keys and
  state baselines before it can fire. Ordered subscriptions use `activation_rev` to
  reject delayed withdrawals and preserve the original expiry on retry. Member
  revocation tracks possible entry hosts and drains outstanding removals on reconnect.
- **4b · T03, R05.** Verified link-state advertisements (LSAs) advance a per-origin
  freshness watermark that survives route expiry. Duplicate advertisements cannot
  renew a route. Bounded, fair verification keeps an admitted candidate from being
  displaced by a later unverified packet.
- **4c · R07.** The decoder benchmark reported approximately 39× lower allocations
  for its measured workload. The separate 48-rule host install probe peaked at **127.8 KB**
  (127,816 bytes). The injected out-of-memory cases rejected the replacement and
  preserved the active bundle.
- **4d · A01, A02.** Nodes persist a `retired_epoch` floor before reporting
  relinquishment. Home Assistant's `guards()` keeps a rule pending until `release()`
  durably clears its outstanding obligations. A revoked node that reconnects must
  prove self-revocation before its revocation fence can clear.
- **4e · A04, V01, V02.** The `CMD2` receiver checks the current rule, grant and
  actuator binding. Remote ACTION grants cap admission at 30 s. Desired writes use a
  64-bit `(boot, seq)` identifier for same-producer causal ordering. Owners persist
  ordering evidence before dispatch and reconcile recovered replicas without
  replaying physical effects.
- **4f · D01.** Former keepers retain their bundle until all three elected successors
  positively acknowledge durable custody of the same verified catalog. The handoff
  and successor pins survive restart.
- **4g · H03/H04, R04, N01.** Management mutations use compact ACKs, 128-bit client
  correlation, a four-slot result cache with a 60 s TTL and a separate BUSY reply path.
  Unsigned HELLOs cannot reset verified boot or execution authority. Timeouts use
  elapsed monotonic time and require no wall clock.

**4g · R01/R06 shipped.** Receiver-driven selective repair is in place: a HELLO
digest mismatch starts a directed inventory pull, a donor that cannot serve a
tuple rotates after bounded retries, and the transmit path honours the
transport's acceptance result (`SocketLink::send()`), so a refused datagram stays
queued and resumes from its transfer cursor instead of being dropped, including
mid-record fragments. Firmware binds each `begin`/`chunk`/`commit` upload to the
active `(client, session)` with a 60 s idle expiry and replies `busy` without
corrupting the buffer when another client overlaps, while Home Assistant runs
uploads under one per-connection transaction and rejects foreign replies.

**D01 and A01 shipped.** Only elected keepers persist new rule bundles to flash;
former keepers keep their older copy read-only until all three elected successors
confirm custody at or above that epoch. An enrolled node whose durable retirement
floor is missing or empty after activation fails closed, quarantining execution
instead of restoring and running retired rules.

**Known limits & G2 pending.** Physical hardware bench validation is still
pending: power-cut flash endurance, RF timing and hardware clock drift are
unmeasured. Schema-3 CAPS negotiation and member-side dispatch fencing are not
qualified, and every physical firmware target remains compile-only.
See [Limits](docs/limits.md#what-is-verified-where).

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
