# Security model

Edge Net is a local-automation protocol. It is designed so that a node cannot be talked into
running somebody else's rules, and so that Home Assistant's authority is explicit, bounded
and revocable. It is **not** a hardened internet-facing system, and this preview has not had
a third-party security review.

## Trust anchor

Home Assistant generates one **Ed25519 key pair** on first setup. It is the trust anchor for
the whole mesh:

- the private key never leaves Home Assistant's private store (`.storage/edge_rules_net`);
- it signs every node **certificate** and every rule **catalog**;
- a node that does not hold a certificate signed by this anchor is not a mesh node;
- a node that already carries a different anchor is left alone rather than silently
  re-anchored.

There is no shared mesh-wide symmetric secret in the design. Compromising one node does not
give you the anchor.

## Enrolment: trust on first use

When an ESPHome entry exposes the `edge_net_request` action, Home Assistant:

1. opens its own encrypted API connection to that entry;
2. asks the node for its identity and **pins the Ed25519 public key it presents**;
3. issues a certificate for that node ID, signed by the anchor, with its roles and a
   generation;
4. stores the pinned key in the registry before anything is deployed.

Consequences you must plan for:

- **First contact is trust on first use.** Whoever answers at that host first is enrolled.
  Add nodes on a network you control, not on a shared or untrusted segment.
- **Key changes are refused.** A node that later answers with a different key is rejected
  until the old node record is revoked. A legitimate re-flash that regenerates identity
  therefore needs an explicit revoke first.
- **The API key is the real perimeter for management.** `edge_net_request` is an ESPHome
  action, so anyone who can call it — a Home Assistant user allowed to call services, or
  anything holding the node's API key and address — can control the node, including
  re-anchoring it to another Home Assistant. This matches ESPHome's own model, where the API
  key already permits OTA. The per-boot session in the protocol rejects stale or replayed
  requests; it is **not** an authentication layer on top of the API key.

## Signed catalogs and rules

Home Assistant compiles each offloadable automation to a bounded program and ships the whole
set as one signed bundle:

| Tag | Object |
| --- | --- |
| `ENM1` | Catalog: epoch, per-rule digest and candidates. Signed. |
| `ENU1` | Bundle: the catalog plus every encoded rule. |
| `ENR2` | One action rule (a command, retried until 30 s after issue, never after). |
| `ENR3` | One state rule (`ENR2` plus a mode byte; commands are also desired state). |
| `ENK2` | Credential/key record installed on a node (certificate, roles, generation, keys). |

Nodes enforce the contract independently:

- a rule must hash to the digest the signed catalog lists for it;
- a bundle whose catalog epoch is older than the one a node holds is refused as stale;
- a node executes only rules from the catalog it holds, and publishers re-check every
  subscription lease against the rule and the subscriber's certificate before sending data;
- `ENK2` records are accepted only from the anchor holder, and every record is persisted
  before it is acknowledged.

## Certificates, roles and revocation

A certificate carries the node ID, its Ed25519 public key, a role set (`RELAY`, `GATEWAY`,
`REVOKED`), and a generation.

- **Higher generation wins.** Re-enrolling a revoked node means issuing a certificate with a
  higher generation; nothing else brings it back.
- **Revocation is a newer certificate**, not a separate database. It supersedes every older
  certificate for that node.
- **Revocation is persisted before it takes effect.** A node stores the revocation set
  *before* it stops routing or executing, so a reboot cannot re-admit a revoked node.
- **Revocation floods.** It reaches nodes through the mesh and directly from Home Assistant
  (`cert` control operation) for connected nodes. A node that learns of its own revocation
  stops routing and executing immediately.
- **Revoking a member** removes its record from its entry node.

Revocation is the supported answer to a lost or stolen device. Revoking also releases the
rules the node might still hold: they fail over to other candidates, or return to Home
Assistant, once the remaining candidates report a later epoch.

Physical isolation is the honest limit: a node that is powered off, offline and out of radio
range cannot be told anything. If it returns with an old catalog, the guard keeps affected
rules `pending` instead of letting Home Assistant run a duplicate. Reach it, or keep the
guard.

## Session crypto

- **Pairwise channel.** X25519 over the Ed25519 keys (Edwards to Montgomery conversion) →
  HKDF → ChaCha20-Poly1305. Both peers' boot counters are bound into the key, so messages
  from an earlier boot cannot be replayed. It carries catalog and rule fetches, subscription
  leases, commands, key distribution and event acknowledgements.
- **Publications** are encrypted with the topic's group key and sent to an explicit, bounded
  destination list. The key is rotated when a subscriber is removed, its lease lapses or its
  certificate is revoked. Publication sequences are `boot << 32 | counter`, with the boot
  counter persisted in the node identity, so a restarted publisher is accepted without
  accepting its old messages.
- **One crypto backend.** ESPHome already links libsodium for API encryption, so
  ChaCha20-Poly1305 and SHA-256 are reused rather than duplicated. That port does not build
  `crypto_sign` or SHA-512, so Ed25519 is assembled from the port's ref10 group arithmetic
  and a local SHA-512; the implementation is checked against RFC 8032 vectors and against a
  full libsodium build in CI.
- **Members** use a per-member 32-byte key `K`, HKDF with the `ENM1` label, and counter-based
  nonces in the Noise layout; replays and reorders are dropped and retransmissions use new
  counters.

## Zigbee2MQTT bridge: plaintext MQTT

A gateway node can export Zigbee devices as mesh topics. It speaks **MQTT 3.1.1, QoS 0, in
plaintext** — no TLS in this release. That means:

- the broker, the gateway and the network path between them must sit on a **trusted local
  segment**;
- anyone who can sniff or inject on that segment can read device state, forge state and
  publish commands to the broker;
- broker credentials live in the node's firmware configuration, like any other ESPHome
  secret;
- the Zigbee coordinator's own security is untouched: Edge Net does not talk to the radio.

Do not route this MQTT traffic across an untrusted network, and do not expose the broker to
the internet to "make it work".

The gateway is compiled in only when the YAML declares `zigbee2mqtt:`; a node without that
block has no MQTT client at all.

## Firmware updates and recovery

- Firmware is updated with ESPHome's normal OTA path. Edge Net adds **no upload command, no
  hidden bypass and no weakened board, image or size check**.
- Nothing in the mesh protocol can trigger a firmware write. The management action changes
  rules, roles and certificates — never flash contents beyond the record stores.
- This preview performs **no physical uploads**. It is compile-only on hardware until the
  owner supplies exact devices, their profiles are reviewed, and serial/USB recovery is
  verified. Keep your own recovery method (USB/serial) working before flashing anything.
- The reduced `edge_recovery` component used in the private lab is **not part of this
  package**. Public nodes carry the normal ESPHome recovery story only.

## What is out of scope

- Protecting against an attacker who already holds the Home Assistant API token, the node's
  ESPHome API key, or physical access to the device.
- Multi-tenant isolation, internet exposure, or a hostile local network.
- Guaranteed erasure of secrets from memory; firmware is built without exceptions and
  allocations fail hard, so there is no sanitizer-grade secret lifetime guarantee.
- Exactly-once physical actuation. Dedupe covers the same event during a failover overlap;
  power loss between decision and effect can lose an action.

Report security issues through the repository's `SECURITY.md` (private advisory), not in a
public issue.
