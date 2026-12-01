# Installing the firmware

Edge Net ships as an ESPHome [external component
package](https://esphome.io/components/external_components.html). There is nothing to
vendor and no per-device component list to remember: one `external_components:` block and
one `edge_net:` block are enough.

The package contains three components and **all three must be listed**:

| Component | Role |
| --- | --- |
| `edge_net` | ESPHome adaptor: UDP/BLE links, entity topics, API actions, member mode, Zigbee2MQTT gateway |
| `edge_net_core` | Portable C++ core: link state, certificates, crypto, bindings, executor |
| `edge_native_core` | Bounded native rule program (compiler output) used by executor nodes |

`edge_native_core` is required even when Home Assistant does not plan any rules yet, because
the executor references its types.

## Minimum configuration

```yaml
esphome:
  name: mesh-node-a

esp32:
  board: esp32dev
  framework:
    type: esp-idf

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  power_save_mode: none        # mains-powered relay/executor nodes

api:
  encryption:
    key: !secret api_key
  batch_delay: 0ms
  reboot_timeout: 0s

logger:

external_components:
  - source: github://shaggitza/edge-net@v0.1.0-alpha.1
    components: [edge_net, edge_net_core, edge_native_core]

edge_net:
```

### Required `api:` options

| Option | Value | Why |
| --- | --- | --- |
| `encryption.key` | a 32-byte base64 key | Home Assistant opens its own connection for management with this key. Encrypted API is the supported configuration; see [security.md](security.md) for what it does and does not authenticate. |
| `batch_delay` | `0ms` | The node answers management requests through a text sensor's state. ESPHome's native API normally batches state publications, which can coalesce a reply into the next one. Disabling batching keeps replies one-per-request. |
| `reboot_timeout` | `0s` (recommended) | A node that loses Home Assistant for longer than the API reboot timeout would restart itself instead of running the mesh. That defeats the point. |

`batch_delay: 0ms` is not cosmetic. The management reply path is a text sensor
(`status` / `reply`), and a batched or dropped publication shows up as a stale epoch in
Home Assistant, a bundle upload that appears to hang, or a guard that never reaches
`on_device`. See [limits.md](limits.md) for the still-open part of this reply contract.

### Recommended for mains-powered nodes

```yaml
wifi:
  power_save_mode: none
```

ESP32 defaults to modem sleep. The access point then holds each unicast datagram until the
next DTIM beacon, roughly 100 ms per hop, which is added to every retransmission and every
key agreement. `edge_net` logs a warning at validation time if `power_save_mode` is not
`none` on a non-member node.

## Platform support

| Platform | Mode | Status |
| --- | --- | --- |
| Host (Linux, x86_64 / aarch64) | full node, or member | **Lab-verified** (real UDP, real API). This is the reference implementation. |
| ESP32, ESP-IDF framework | full node | **Compile-verified**. NVS record store. |
| ESP32, Arduino framework | full node | **Compile-verified**. NVS record store; the component links Arduino's panic handler and keeps the last panic in RTC memory. |
| ESP32-C3 | full node | **Compile-verified**. |
| BK7231T (LibreTiny) | full node | **Compile-verified**. FlashDB record store. |
| RTL87xx / LN882x (LibreTiny) | full node | Accepted by the schema, **not validated**. Their ARP table stays at 10 entries, which limits usable neighbours; do not plan a mesh around them. |
| ESP8266 (1 MB flash) | **member only** | **Compile-verified**. `mode: node` is rejected; see below. |
| Anything else | — | Rejected by the schema. |

### Record storage per platform

| Platform | Where records live |
| --- | --- |
| Host | Private files, written fsync-and-rename |
| ESP32 | One NVS blob per record in namespace `edge_net`; commit returns only once the blob is on flash |
| BK72xx | FlashDB key/value entries in ESPHome's preferences partition |
| ESP8266 member | Two ESPHome preference records: the credentials record under `pref_` (`member`, `entry`, `generation`, `key`) and a separate roam flag under `roam_pref_`, so credentials written by an older build still load |

A store error faults the node instead of letting it acknowledge something it did not
persist. That is intentional: an unacknowledged rule is better than a lost keeper copy.

## ESP8266 is a member, not a node

A 1 MB ESP8266 does not have the flash or heap for routing, rule execution and public-key
code. It joins as a **mesh member**: it talks to one *entry* node on its broadcast domain
over an authenticated, counter-protected protocol, and the entry exports the member's
entities as gateway topics keyed by their Home Assistant entity IDs. Rules, failover and
dedupe are unchanged; guards cover member entities like any other.

Consequences to know before wiring one:

- `mode: node` on ESP8266 is rejected at validation time. `mode: auto` (the default) picks
  `member` on ESP8266 and `node` everywhere else.
- `node_id`, `scopes`, `events`, `foreign` and `zigbee2mqtt` are node-only options and are
  rejected in member mode.
- An entry serves at most 8 members; a member exports at most 8 entities.
- The member uses lwIP's raw UDP API instead of ESPHome's `udp:` component, so a member
  configuration must not declare its own `udp:` for the same purpose.
- A member is I/O only. It never falls back to Home Assistant on its own.

```yaml
esp8266:
  board: esp01_1m

edge_net:
  mode: member        # or omit; auto selects member on ESP8266
```

## Scopes and ports

A node declares up to 4 scopes, each a broadcast domain with a type, MTU and cost:

```yaml
edge_net:
  scopes:
    - scope: 1              # IP, default UDP port 19701
    - scope: 2
      type: ieee802154      # IPv4-backed adapter standing in for Thread; not radio
      port: 19702
    - scope: 3
      type: ble
      emulated: true        # UDP segment with the 27-byte advertisement MTU
      mtu: 27
      port: 19703
```

- Every UDP-backed scope in one component needs a **distinct effective local port**. An
  omitted port means 19701, so two omitted ports collide and validation fails with both
  scope IDs and the port.
- `type: ieee802154` is an IPv4-backed UDP adapter, not a Thread radio implementation.
- `emulated: true` BLE is a UDP segment with the advertisement MTU; real BLE advertisements
  (`ble_tracker_id`) have no UDP endpoint and are excluded from the port check.
- Distinct ports avoid local endpoint ambiguity only. They do not create interface
  isolation and do not bridge otherwise disconnected networks.

## Examples

The `examples/` directory holds self-contained, compilable YAML with no `!secret` and no
recovery fragments:

| Example | Shows |
| --- | --- |
| `examples/host-node.yaml` | Full node on ESPHome Host, the lab reference |
| `examples/esp32-idf-node.yaml` | ESP32 with ESP-IDF |
| `examples/esp32-arduino-node.yaml` | ESP32 with Arduino |
| `examples/esp32c3-node.yaml` | ESP32-C3 |
| `examples/esp32-gateway-zigbee.yaml` | Gateway node exporting Zigbee2MQTT devices |
| `examples/esp8266-member.yaml` | ESP8266 member (`esp01_1m`) |
| `examples/bk7231t-node.yaml` | BK7231T full node |

Copy one and replace the placeholder network credentials. Compile with the ESPHome version
listed in [compatibility.md](compatibility.md):

```sh
esphome compile examples/esp32-idf-node.yaml
```

Do not add upload steps to automation. Flashing a physical device is an owner-gated action
(see [security.md](security.md)); this preview is compile-only on real hardware.

## After flashing

1. Add the device to Home Assistant with the **ESPHome** integration, using the API
   encryption key from the YAML.
2. The Edge Net integration recognises any entry whose device exposes the
   `edge_net_request` action, enrols it (trust on first use, see
   [security.md](security.md)) and starts planning automations onto it.
3. Nothing else is configured on the device: rules, subscriptions and command routes come
   from Home Assistant.

If the node boots into a fault, or Home Assistant never sees it, start with
[troubleshooting.md](troubleshooting.md).
