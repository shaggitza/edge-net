"""HA side of the edge mesh network: certificates, rules, catalog and bundles.

HA owns the network anchor key and the rules. Every offloaded automation becomes
one ENR2/ENR3 rule object: the native action image, its triggers, an entity map (HA
entity -> node, topic, node-local key) and an ordered list of candidate
executors. HA signs one ENM1 catalog listing the digest of every rule and
uploads an ENU1 bundle (catalog + rules) to any reachable node; the mesh
replicates it, elects executors and subscribes on its own.

Wire formats, bounds and the per-node entry derivation mirror
esphome/components/edge_net_core/net_binding.h; tests/test_net_sim.py feeds
bundles built here to the compiled C++ checker and compares its derivation.
"""

import hashlib
import re
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

MAX_NODE_ID = 0xFD
MAX_NODES = 40  # Firmware certificate/LSA tables (net_types.h); revoked nodes keep their slot.
MAX_TOPICS = 64
MAX_VALUE = 32
MAX_BINDINGS = 32
MAX_MESH_RULES = 48
MAX_RULE_BYTES = 4096
MAX_RULE_MEMORY = 32_768
MAX_CANDIDATES = 4
MAX_KEY = 64
MAX_TRIGGERS = 16
MAX_TRIGGER_ID = 63  # Bytes; the mesh ledger stores it per run (net_binding.h).
MAX_SYMBOLS = 64
MAX_HOLD_MS = 60_000
MAX_PACKET = 1024
MAX_BUNDLE = MAX_RULE_MEMORY + 2048
MAX_EPOCH = 2**31 - 1
ROLE_RELAY, ROLE_GATEWAY, ROLE_REVOKED, ROLE_KEEPER = 1, 2, 4, 8
ROLE_MASK = 15
STATE, EVENT = 1, 2
SUBSCRIBE, COMMAND = 1, 2
ACCESS_READ, ACCESS_COMMAND = 1, 2
# Rule modes (net_binding.h RuleMode): retried to a deadline, or a desired state the mesh converges to.
MODE_ACTION, MODE_STATE = 0, 1
LINK_TYPES = {'ip': 1, 'ble': 2, 'ieee802154': 3}
_PREDICATE_STATE, _PREDICATE_STATE_AGE = 1, 2
ENTITY = re.compile(r'[a-z0-9_]+\.[a-z0-9_]+')


class NetModelError(ValueError):
    """Input cannot be represented within the device's bounded mesh model."""


def _require(condition, message):
    if not condition:
        raise NetModelError(message)


def valid_node(value):
    return type(value) is int and 1 <= value <= MAX_NODE_ID


def valid_key(value):
    return isinstance(value, str) and 0 < len(value.encode()) <= MAX_KEY and ENTITY.fullmatch(value) is not None


def _text(value, maximum=255):
    raw = value.encode()
    _require('\0' not in value and len(raw) <= min(maximum, 255), f'Invalid text {value!r}')
    return bytes([len(raw)]) + raw


# ----------------------------------------------------------------- signing --
class Anchor:
    """Network trust anchor (Ed25519, RFC 8032)."""

    def __init__(self, private_key=None):
        self._key = private_key or ed25519.Ed25519PrivateKey.generate()

    @classmethod
    def from_seed(cls, seed: bytes):
        _require(len(seed) == 32, 'Anchor seed must be 32 bytes')
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def from_pem(cls, data: bytes):
        key = serialization.load_pem_private_key(data, password=None)
        _require(isinstance(key, ed25519.Ed25519PrivateKey), 'Anchor must be an Ed25519 key')
        return cls(key)

    def pem(self):
        return self._key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())

    @property
    def public_key(self):
        return self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def sign(self, body: bytes):
        return self._key.sign(body)


def verify(public_key: bytes, body: bytes, signature: bytes):
    from cryptography.exceptions import InvalidSignature

    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(signature, body)
    except (InvalidSignature, ValueError):
        return False
    return True


# ------------------------------------------------------------ certificates --
def encode_cert(anchor: Anchor, node: int, public_key: bytes, roles: int, generation: int):
    _require(valid_node(node) and 0 <= roles <= ROLE_MASK and 1 <= generation <= 0xFFFFFFFF,
             'Invalid certificate fields')
    _require(len(public_key) == 32, 'Node key must be a 32-byte Ed25519 key')
    ed25519.Ed25519PublicKey.from_public_bytes(public_key)
    body = b'ENC1' + struct.pack('>BBI', node, roles, generation) + public_key
    return body + anchor.sign(body)


# ------------------------------------------------------------ action image --
@dataclass(frozen=True)
class ImageInfo:
    automation_id: str
    digest: bytes
    symbols: tuple[str, ...]
    reads: tuple[str, ...]
    commands: tuple[str, ...]
    entity_selectors_only: bool


def parse_image(payload: bytes):
    """Extract what entry derivation needs from an ENP1 image (little-endian)."""
    _require(48 <= len(payload) <= MAX_RULE_BYTES and payload[:4] == b'ENP1', 'Invalid native image')
    offset = 4

    def take(size):
        nonlocal offset
        _require(offset + size <= len(payload), 'Truncated native image')
        value = payload[offset:offset + size]
        offset += size
        return value

    def word():
        return int.from_bytes(take(2), 'little')

    def string():
        return take(word()).decode()

    automation_id = string()
    digest = take(32)
    take(2)  # mode, max_runs
    symbols = [string() for _ in range(word())]
    reads, commands = set(), set()
    for _ in range(word()):
        kind, a, _b, _value = struct.unpack('<BHHI', take(9))
        if kind in (_PREDICATE_STATE, _PREDICATE_STATE_AGE):
            reads.add(symbols[a])
    word()  # admission
    entity_only = True
    for _ in range(word()):
        _kind, selectors = take(1)[0], take(1)[0]
        for _ in range(selectors):
            selector = take(1)[0]
            values = [word() for _ in range(word())]
            if selector != 0:
                entity_only = False
            else:
                commands.update(symbols[index] for index in values)
    return ImageInfo(automation_id, bytes(digest), tuple(symbols), tuple(sorted(reads)),
                     tuple(sorted(commands)), entity_only)


# ------------------------------------------------------------------ rules --
@dataclass(frozen=True)
class Trigger:
    id: str
    entity: str
    has_from: bool = False
    from_state: str | None = None
    has_to: bool = False
    to_state: str | None = None
    hold_ms: int = 0


@dataclass(frozen=True)
class Symbol:
    entity: str  # HA entity ID, as the action image names it.
    key: str  # The owning node's own name for it ("<domain>.<object_id>").
    node: int
    topic: int
    kind: int = STATE
    access: int = ACCESS_READ


@dataclass
class Rule:
    automation_id: str
    image: bytes
    triggers: list[Trigger]
    symbols: list[Symbol]
    candidates: list[int]
    version: int = 1
    mode: int = 0  # MODE_ACTION or MODE_STATE.
    info: ImageInfo = field(init=False)

    def __post_init__(self):
        self.info = parse_image(self.image)
        _require(self.info.automation_id == self.automation_id, 'Image belongs to another automation')
        self.symbols = sorted(self.symbols, key=lambda item: item.entity)

    def references(self):
        _require(self.info.entity_selectors_only, 'Non-entity targets cannot be bound to the mesh')
        reads = sorted({trigger.entity for trigger in self.triggers} | set(self.info.reads))
        return reads, sorted(self.info.commands)

    def encode(self):
        # An ACTION rule keeps the ENR2 encoding (and digest); STATE adds a mode byte.
        out = b'ENR3' if self.mode == MODE_STATE else b'ENR2'
        out += _text(self.automation_id) + struct.pack('>I', self.version)
        out += bytes([MODE_STATE]) if self.mode == MODE_STATE else b''
        out += bytes([len(self.candidates)])
        out += bytes(self.candidates) + struct.pack('>H', len(self.image)) + self.image
        out += bytes([len(self.triggers)])
        for trigger in self.triggers:
            flags = (trigger.has_from | trigger.has_to << 1 |
                     (trigger.has_from and trigger.from_state is None) << 2 |
                     (trigger.has_to and trigger.to_state is None) << 3)
            out += _text(trigger.id) + _text(trigger.entity) + bytes([flags])
            out += _optional(trigger.has_from, trigger.from_state)
            out += _optional(trigger.has_to, trigger.to_state)
            out += struct.pack('>I', trigger.hold_ms)
        out += bytes([len(self.symbols)])
        for symbol in self.symbols:
            out += _text(symbol.entity) + _text(symbol.key, MAX_KEY)
            out += bytes([symbol.node, symbol.topic, symbol.kind, symbol.access])
        _require(len(out) <= MAX_RULE_BYTES, f'{self.automation_id} exceeds the device rule size')
        return out

    @property
    def digest(self):
        return hashlib.sha256(self.encode()).digest()[:16]

    @property
    def ref(self):
        return self.digest[:8]


def _optional(present, value):
    if not present or value is None:
        return b''
    return _text(value)


def validate_rule(rule: Rule):
    _require(rule.automation_id and len(rule.automation_id.encode()) <= 255, 'Invalid automation ID')
    _require(1 <= rule.version <= 0xFFFFFFFF, 'Invalid rule version')
    _require(rule.mode in (MODE_ACTION, MODE_STATE), 'Invalid rule mode')
    # No candidates: open, the mesh elects any willing node (net_binding.h).
    _require(len(rule.candidates) <= MAX_CANDIDATES and len(set(rule.candidates)) == len(rule.candidates) and
             all(valid_node(c) for c in rule.candidates), 'Invalid executor candidates')
    _require(1 <= len(rule.triggers) <= MAX_TRIGGERS, 'Trigger count outside native bounds')
    _require(len(rule.symbols) <= MAX_SYMBOLS, 'Too many mesh symbols')
    for trigger in rule.triggers:
        _require(ENTITY.fullmatch(trigger.entity) and 0 <= trigger.hold_ms <= MAX_HOLD_MS,
                 'Invalid trigger')
        _require(len(trigger.id.encode()) <= MAX_TRIGGER_ID, 'Trigger ID too long for the mesh')
    entities = [symbol.entity for symbol in rule.symbols]
    _require(len(set(entities)) == len(entities), 'Duplicate mesh symbol')
    topics = [(symbol.node, symbol.topic) for symbol in rule.symbols]
    _require(len(set(topics)) == len(topics), 'Two entities of one rule map to the same node topic')
    for symbol in rule.symbols:
        _require(ENTITY.fullmatch(symbol.entity) and valid_key(symbol.key) and valid_node(symbol.node) and
                 1 <= symbol.topic <= MAX_TOPICS and symbol.kind in (STATE, EVENT) and
                 symbol.access in (1, 2, 3), f'Invalid mesh symbol {symbol.entity}')
    reads, commands = rule.references()
    by_entity = {symbol.entity: symbol for symbol in rule.symbols}
    for entity in set(reads) | set(commands):
        _require(entity in by_entity, f'{entity} has no mesh topic')
    for symbol in rule.symbols:
        _require(bool(symbol.access & ACCESS_READ) == (symbol.entity in reads) and
                 bool(symbol.access & ACCESS_COMMAND) == (symbol.entity in commands),
                 f'{symbol.entity} access does not match the rule')
    rule.encode()


def node_entries(rules: list[Rule], node: int):
    """What `node` grants to the executors of `rules`, as net_binding.h derives it:
    [(direction, topic, kind, key, sorted rule refs)] sorted by (direction, topic)."""
    entries: dict[tuple[int, int], tuple[int, str, set[bytes]]] = {}
    declared: dict[int, tuple[int, str]] = {}
    for rule in rules:
        for symbol in rule.symbols:
            if symbol.node != node:
                continue
            _require(declared.setdefault(symbol.topic, (symbol.kind, symbol.key)) == (symbol.kind, symbol.key),
                     f'Topic {node}/{symbol.topic} declared with two kinds or keys')
            for direction, access in ((SUBSCRIBE, ACCESS_READ), (COMMAND, ACCESS_COMMAND)):
                if symbol.access & access:
                    entries.setdefault((direction, symbol.topic), (symbol.kind, symbol.key, set()))[2].add(rule.ref)
    result = [(direction, topic, kind, key, sorted(refs))
              for (direction, topic), (kind, key, refs) in sorted(entries.items())]
    _require(len(result) <= MAX_BINDINGS, f'Too many topic grants on node {node}')
    return result


# ---------------------------------------------------------------- catalog --
def encode_catalog(anchor: Anchor, epoch: int, digests):
    digests = sorted(digests)
    _require(1 <= epoch <= MAX_EPOCH, 'Invalid catalog epoch')
    _require(len(digests) <= MAX_MESH_RULES and len(set(digests)) == len(digests) and
             all(len(d) == 16 for d in digests), 'Invalid catalog')
    body = b'ENM1' + struct.pack('>IB', epoch, len(digests)) + b''.join(digests)
    out = body + anchor.sign(body)
    _require(len(out) <= MAX_PACKET, 'Catalog too large')
    return out


def encode_bundle(anchor: Anchor, epoch: int, rules: list[Rule]):
    """The complete signed rule set. Every node can verify every rule from it."""
    ids = [rule.automation_id for rule in rules]
    _require(len(set(ids)) == len(ids), 'Duplicate automation')
    for rule in rules:
        validate_rule(rule)
    encoded = [rule.encode() for rule in rules]
    _require(sum(map(len, encoded)) <= MAX_RULE_MEMORY, 'Rules exceed the mesh rule memory')
    for node in {symbol.node for rule in rules for symbol in rule.symbols}:
        node_entries(rules, node)
    catalog = encode_catalog(anchor, epoch, [hashlib.sha256(e).digest()[:16] for e in encoded])
    out = b'ENU1' + struct.pack('>H', len(catalog)) + catalog + bytes([len(encoded)])
    out += b''.join(struct.pack('>H', len(e)) + e for e in encoded)
    _require(len(out) <= MAX_BUNDLE, 'Bundle exceeds device bounds')
    return out


# ---------------------------------------------------------------- planner --
@dataclass(frozen=True)
class Topic:
    """One mesh topic of a node, mapped to the HA entity that represents it."""

    node: int
    topic: int
    entity: str  # HA entity ID.
    key: str  # Node-local key.
    kind: int = STATE
    readable: bool = True
    commandable: bool = False


def triggers_from_program(program):
    """NativeProgram trigger nodes -> one mesh Trigger per entity."""
    result = []
    for node in program.triggers:
        _require(node.get('kind') == 'state' and 'native_device' not in node,
                 'Only native entity state triggers can run on the mesh')
        for entity in node['entities']:
            result.append(Trigger(id=node['id'], entity=entity,
                                  has_from='from' in node, from_state=node.get('from'),
                                  has_to='to' in node, to_state=node.get('to'),
                                  hold_ms=node.get('for_ms', 0)))
    return result


def plan_rule(program, image, topics: dict[str, Topic], executors, version=1, mode=MODE_ACTION):
    """Map one compiled HA automation onto mesh topics; raises when an entity is
    not on the mesh (the rule then stays in HA)."""
    triggers = triggers_from_program(program)
    info = parse_image(image.payload)
    _require(info.entity_selectors_only, 'Non-entity targets cannot be bound to the mesh')
    reads = {trigger.entity for trigger in triggers} | set(info.reads)
    symbols = []
    for entity in sorted(reads | set(info.commands)):
        topic = topics.get(entity)
        _require(topic is not None, f'{entity} is not on the mesh')
        access = (ACCESS_READ if entity in reads else 0) | (ACCESS_COMMAND if entity in info.commands else 0)
        _require(not access & ACCESS_READ or topic.readable, f'{entity} is not readable on the mesh')
        _require(not access & ACCESS_COMMAND or topic.commandable, f'{entity} is not commandable')
        symbols.append(Symbol(entity, topic.key, topic.node, topic.topic, topic.kind, access))
    # Open: the mesh elects the executor itself (lowest path cost to what the
    # rule reads and commands) among the always-powered nodes.
    _require(executors, 'No mesh node can execute this rule')
    rule = Rule(program.automation_id, image.payload, triggers, symbols, [], version, mode)
    validate_rule(rule)
    return rule


def topology_view(status: dict):
    """Normalise a node's status JSON for the HA network view."""
    return {
        'node': status.get('node'), 'relay': bool(status.get('relay')), 'boot': status.get('boot'),
        'epoch': status.get('epoch'), 'complete': bool(status.get('complete')),
        'keeper': bool(status.get('keeper')), 'fault': status.get('fault') or None,
        'scopes': status.get('scopes', []), 'routes': status.get('routes', []),
        'rules': status.get('rules', []),
        'subscriptions': status.get('subscriptions', []),
    }
