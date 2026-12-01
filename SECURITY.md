# Security policy

Edge Net controls real household devices. It is currently a **developer preview**
and should not be treated as production ready.

## Supported versions

| Version          | Supported |
| ---------------- | --------- |
| `0.1.0-alpha.x`  | ✅ (preview) |

Only the latest published pre-release receives fixes. Firmware shipped by this
project is expected to match the integration version it is enrolled with.

## Reporting a vulnerability

Please **do not** open a public issue for a security problem.

Report privately through GitHub Security Advisories:

<https://github.com/shaggitza/edge-net/security/advisories/new>

Include, when possible:

- affected version of the integration and of the ESPHome firmware,
- the hardware profile in use (generic ESP32 or a named, reviewed board),
- what an attacker gains, and the preconditions required (local network access,
  native API key, mesh encryption key, physical access),
- a minimal reproduction, and whether Home Assistant was running or down.

We aim to acknowledge a report within 7 days and to agree a disclosure timeline
with you before any public write-up. Please allow a coordinated fix window
before publishing details.

## Scope

In scope:

- authentication and authorisation of the native ESPHome API and the
  Home Assistant websocket commands exposed by this integration,
- handling of mesh rule payloads: validation bounds, replay/epoch ordering,
  and acknowledgement-before-persistence mistakes,
- secret handling: API encryption keys, mesh keys, generated lab keys,
- firmware image handling and validation of config or rules arriving from a
  non-mesh source.

Out of scope:

- physical attacks or recovery of a device an attacker already fully controls,
- issues that require disabling an existing Home Assistant or mesh safety check,
- vulnerabilities in Home Assistant core, ESPHome or HACS itself; report those
  upstream.

## Safety properties we try to keep

- Home Assistant owns the desired rules; firmware stores only an acknowledged,
  derived snapshot.
- A rule is never returned to Home Assistant just because a node looks offline;
  failover happens inside the mesh, and duplicates are de-duplicated at the
  actuators.
- Persistence happens after acknowledgement, never before, and pending timers
  are cancelled whenever the rules change.
- No hidden upload path bypasses board, image or size checks; serial/USB
  recovery must remain available for any firmware this project produces.
