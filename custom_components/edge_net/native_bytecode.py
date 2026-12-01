"""Bounded action bytecode derived from HA-owned NativeProgram objects.

Version 1 supports native conditions/branches/delays and parameterless light /
switch services. Unsupported data stays in HA; this is not deployment authority.
Trigger registration, native context and transport remain adapter responsibilities.
"""

import hashlib
import struct
from dataclasses import dataclass

MAX_BYTES = 32768
MAX_ITEMS = 512
MAX_SYMBOLS = 256
MAX_SERVICES = 128
MAX_DEPTH = 16
END, SERVICE, DELAY, TEST, JUMP = range(5)
CONST, STATE, STATE_AGE, TRIGGER, AND, OR, NOT = range(7)
SERVICES = ('light.turn_on', 'light.turn_off', 'switch.turn_on', 'switch.turn_off')
SELECTORS = ('entity_id', 'device_id', 'area_id', 'floor_id', 'label_id')
MODES = ('single', 'restart', 'queued', 'parallel')


class UnsupportedBytecode(ValueError):
    """Candidate needs a more capable device profile or native HA execution."""


@dataclass(frozen=True)
class ActionImage:
    automation_id: str
    program_digest: str
    payload: bytes

    @property
    def image_digest(self):
        # Deployment must acknowledge these exact derived bytes as well as the
        # original semantic program digest. They describe different objects.
        return hashlib.sha256(self.payload).hexdigest()


def lower(program):
    symbols, predicates, services, instructions = [], [], [], []

    def symbol(value):
        if not isinstance(value, str) or '\0' in value or len(value.encode()) > 255:
            raise UnsupportedBytecode('Invalid or oversized symbol')
        if value not in symbols:
            symbols.append(value)
        if len(symbols) > MAX_SYMBOLS:
            raise UnsupportedBytecode('Symbol budget exceeded')
        return symbols.index(value)

    def references(values):
        if not isinstance(values, list) or not 1 <= len(values) <= 128:
            raise UnsupportedBytecode('Reference budget exceeded')
        return values

    def predicate(kind, a=0, b=0, value=0):
        if type(value) is not int or not 0 <= value <= 60000:
            raise UnsupportedBytecode('Condition value exceeds runtime bounds')
        if len(predicates) >= MAX_ITEMS:
            raise UnsupportedBytecode('Condition budget exceeded')
        predicates.append((kind, a, b, value))
        return len(predicates) - 1

    def combine(values, kind, empty):
        if not values:
            return predicate(CONST, value=empty)
        result = values[0]
        for value in values[1:]:
            result = predicate(kind, result, value)
        return result

    def conditions(nodes, depth=0):
        if depth > MAX_DEPTH or len(nodes) > MAX_ITEMS:
            raise UnsupportedBytecode('Condition depth or size exceeded')
        result = []
        for node in nodes:
            kind = node['kind']
            if kind in ('and', 'or', 'not'):
                children = [conditions([child], depth + 1) for child in node['conditions']]
                if kind == 'and':
                    item = combine(children, AND, 1)
                else:
                    item = combine(children, OR, 0)
                    if kind == 'not':
                        item = predicate(NOT, item)
            elif kind == 'state':
                children = [predicate(STATE_AGE if 'for_ms' in node else STATE,
                                      symbol(entity), symbol(node['state']), node.get('for_ms', 0))
                            for entity in references(node['entities'])]
                item = combine(children, AND if node['match'] == 'all' else OR,
                               int(node['match'] == 'all'))
            elif kind == 'trigger':
                item = combine([predicate(TRIGGER, symbol(value)) for value in references(node['ids'])], OR, 0)
            else:
                raise UnsupportedBytecode('Unsupported native condition')
            result.append(item)
        return combine(result, AND, 1)

    def emit(kind, a=0, b=0, value=0):
        if type(value) is not int or not 0 <= value <= 60000:
            raise UnsupportedBytecode('Instruction value exceeds runtime bounds')
        if len(instructions) >= MAX_ITEMS:
            raise UnsupportedBytecode('Instruction budget exceeded')
        instructions.append((kind, a, b, value))
        return len(instructions) - 1

    def patch(index, target):
        kind, a, _, value = instructions[index]
        instructions[index] = kind, a, target, value

    def actions(nodes, depth=0):
        if depth > MAX_DEPTH or len(nodes) > MAX_ITEMS:
            raise UnsupportedBytecode('Action depth or size exceeded')
        aborts = []
        for node in nodes:
            kind = node['kind']
            if kind == 'delay':
                emit(DELAY, value=node['milliseconds'])
            elif kind == 'condition':
                # Native choose/if use child scripts. A failed condition exits
                # this sequence, then resumes the enclosing sequence.
                aborts.append(emit(TEST, conditions(node['conditions'])))
            elif kind in ('choose', 'if'):
                branches = node['branches'] if kind == 'choose' else [
                    {'conditions': node['conditions'], 'actions': node['then']}]
                end_jumps = []
                for branch in branches:
                    test = emit(TEST, conditions(branch['conditions']))
                    actions(branch['actions'], depth + 1)
                    end_jumps.append(emit(JUMP))
                    patch(test, len(instructions))
                actions(node['default'] if kind == 'choose' else node['else'], depth + 1)
                for jump in end_jumps:
                    patch(jump, len(instructions))
            elif kind == 'service':
                # Only light.turn_on brightness_pct (1-100) fits the instruction value;
                # other service data needs a later runtime profile.
                pct = node['data'].get('brightness_pct', 0)
                if (set(node['data']) - {'brightness_pct'} or
                        (node['data'] and (node['service'] != 'light.turn_on' or pct != int(pct) or not 1 <= pct <= 100))):
                    raise UnsupportedBytecode('Service data needs a later runtime profile')
                if not 1 <= len(node['selector']) <= len(SELECTORS):
                    raise UnsupportedBytecode('Invalid native selector')
                selector = [(SELECTORS.index(name), [symbol(value) for value in references(values)])
                            for name, values in sorted(node['selector'].items())]
                services.append((SERVICES.index(node['service']), selector))
                if len(services) > MAX_SERVICES:
                    raise UnsupportedBytecode('Service budget exceeded')
                emit(SERVICE, len(services) - 1, value=int(pct))
            else:
                raise UnsupportedBytecode('Unsupported native action')
        for abort in aborts:
            patch(abort, len(instructions))

    entry = conditions(program.conditions)
    actions(program.actions)
    emit(END)
    identity = program.automation_id.encode()
    if (not 1 <= len(identity) <= 256 or b'\0' in identity or program.mode not in MODES or
            type(program.max_runs) is not int or not 1 <= program.max_runs <= 100 or
            (program.mode in ('single', 'restart') and program.max_runs != 1)):
        raise UnsupportedBytecode('Invalid native identity or mode')
    out = bytearray(b'ENP1')

    def u16(value):
        out.extend(struct.pack('<H', value))

    def string(value):
        u16(len(value))
        out.extend(value)

    string(identity)
    digest = bytes.fromhex(program.digest)
    if len(digest) != 32:
        raise UnsupportedBytecode('Invalid native program digest')
    out.extend(digest)
    out.extend((MODES.index(program.mode), program.max_runs))
    u16(len(symbols))
    for value in symbols:
        string(value.encode())
    u16(len(predicates))
    for value in predicates:
        out.extend(struct.pack('<BHHI', *value))
    u16(entry)
    if sum(len(values) for _, selectors in services for _, values in selectors) > 512:
        raise UnsupportedBytecode('Selector reference budget exceeded')
    u16(len(services))
    for service, selectors in services:
        out.extend((service, len(selectors)))
        for kind, values in selectors:
            out.append(kind)
            u16(len(values))
            for value in values:
                u16(value)
    u16(len(instructions))
    for value in instructions:
        out.extend(struct.pack('<BHHI', *value))
    if len(out) > MAX_BYTES:
        raise UnsupportedBytecode('Action image budget exceeded')
    return ActionImage(program.automation_id, program.digest, bytes(out))
