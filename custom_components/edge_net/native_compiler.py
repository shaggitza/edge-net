"""Analyse native HA definitions; generated programs never replace their source.

This is a semantic IR, not the legacy eight-rule Boolean editor. A compilable
program is only a candidate: deployment requires matching runtime capabilities,
entity bindings and native-run fencing. Unsupported definitions remain in HA.
"""

import hashlib
import json
import math
import re
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

ENTITY = re.compile(r"[a-z0-9_]+\.[a-z0-9_]+")
MAX_NODES = 256
MAX_DEPTH = 16
MAX_TARGETS = 128
MAX_DELAY_MS = 60_000
SELECTORS = frozenset({'entity_id', 'device_id', 'area_id', 'floor_id', 'label_id'})


@dataclass(frozen=True)
class Diagnostic:
    code: str
    path: str
    message: str


@dataclass(frozen=True)
class Binding:
    entity_id: str
    device_id: str | None = None
    area_id: str | None = None


@dataclass
class NativeProgram:
    automation_id: str
    mode: str
    max_runs: int
    triggers: list[dict] = field(default_factory=list)
    conditions: list[dict] = field(default_factory=list)
    actions: list[dict] = field(default_factory=list)
    capabilities: set[str] = field(default_factory=lambda: {
        'native_run.identity', 'native_run.manual', 'native_run.ordering',
        'native_run.disable_stop_actions', 'binding.native_entity_registry',
    })
    inputs: set[str] = field(default_factory=set)
    bindings: dict[str, Binding] = field(default_factory=dict)
    source_bindings: dict[str, Binding] = field(default_factory=dict)
    max_exceeded: str = "WARNING"

    @property
    def digest(self):
        # Include expansion and bindings: changing an area must invalidate the
        # deployed target set even when the automation YAML itself is unchanged.
        value = {
            'id': self.automation_id, 'mode': self.mode, 'max_runs': self.max_runs,
            'max_exceeded': self.max_exceeded,
            'triggers': self.triggers, 'conditions': self.conditions, 'actions': self.actions,
            'capabilities': sorted(self.capabilities),
            'bindings': {key: vars(value) for key, value in sorted(self.bindings.items())},
            'source_bindings': {key: vars(value) for key, value in sorted(self.source_bindings.items())},
        }
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                         allow_nan=False).encode()).hexdigest()


@dataclass
class Analysis:
    automation_id: str | None
    entity_id: str
    alias: str
    enabled: bool
    program: NativeProgram | None
    diagnostics: list[Diagnostic]

    def view(self):
        program = self.program
        return {
            'automation_id': self.automation_id, 'entity_id': self.entity_id,
            'alias': self.alias, 'enabled': self.enabled,
            'analysis': 'candidate' if program else 'ha_only',
            # Never advertise compiled syntax as an acknowledged running program.
            'executor': 'ha' if self.enabled else None, 'deployment': 'not_deployed',
            'reason': 'Native execution integration pending' if program else
                      (self.diagnostics[0].message if self.diagnostics else 'Requires HA'),
            'diagnostics': [vars(item) for item in self.diagnostics],
            'program_digest': program.digest if program else None,
            'mode': program.mode if program else None,
            'requirements': sorted(program.capabilities) if program else [],
            'inputs': sorted(program.inputs) if program else [],
            'sources': [vars(binding) for _, binding in sorted(program.source_bindings.items())] if program else [],
            'targets': [vars(binding) for _, binding in sorted(program.bindings.items())]
                       if program else [],
        }


class Unsupported(Exception):
    def __init__(self, code, path, message):
        self.diagnostic = Diagnostic(code, path, message)
        super().__init__(message)


def reject(code, path, message):
    raise Unsupported(code, path, message)


def _strings(value, path):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_TARGETS or any(
        not isinstance(item, str) or not item or len(item.encode()) > 255 or '{{' in item or '{%' in item for item in value
    ):
        reject('dynamic_reference', path, 'Dynamic or missing target needs HA')
    return list(dict.fromkeys(value))


def _list(value, path):
    if isinstance(value, dict):
        return [value]
    if not isinstance(value, list):
        reject('invalid_sequence', path, 'Expected a native automation sequence')
    return value


def _duration(value, path):
    if isinstance(value, str) and re.fullmatch(r'\d+:\d{2}:\d{2}(?:\.\d+)?', value):
        hour, minute, second = map(float, value.split(':'))
        if minute >= 60 or second >= 60:
            reject('duration', path, 'Unsupported duration needs HA')
        seconds = hour * 3600 + minute * 60 + second
    elif type(value) in (int, float):
        seconds = value
    elif isinstance(value, dict) and value and set(value) <= {'hours', 'minutes', 'seconds', 'milliseconds'}:
        factors = {'hours': 3600, 'minutes': 60, 'seconds': 1, 'milliseconds': .001}
        if any(type(item) not in (int, float) or item < 0 or item > 60 / factors[name] or
               not math.isfinite(item) for name, item in value.items()):
            reject('duration', path, 'Dynamic or invalid duration needs HA')
        seconds = sum(value[name] * factors[name] for name in value)
    else:
        reject('duration', path, 'Dynamic or unsupported duration needs HA')
    if seconds < 0 or seconds > MAX_DELAY_MS / 1000 or not math.isfinite(seconds):
        reject('duration', path, 'Duration exceeds current edge capability')
    milliseconds = seconds * 1000
    if not math.isclose(milliseconds, round(milliseconds), rel_tol=0, abs_tol=1e-8):
        reject('duration_precision', path, 'Sub-millisecond duration needs HA')
    return round(milliseconds)


class Compiler:
    def __init__(self, program, resolve, normalise_device):
        self.program, self.resolve, self.nodes = program, resolve, 0
        self.normalise_device = normalise_device

    def visit(self, path, depth):
        self.nodes += 1
        if self.nodes > MAX_NODES or depth > MAX_DEPTH:
            reject('program_capacity', path, 'Automation exceeds current edge program capacity')

    @staticmethod
    def fields(value, allowed, path):
        if not isinstance(value, dict) or set(value) - set(allowed):
            reject('unsupported_fields', path, 'Unrecognised native options need HA')
        if 'enabled' in value and type(value['enabled']) is not bool:
            reject('dynamic_enabled', path, 'Templated enabled option needs HA')
        return value.get('enabled', True)

    def triggers(self, values):
        result = []
        for index, item in enumerate(_list(values, 'triggers')):
            path = f'triggers/{index}'
            self.visit(path, 0)
            if not isinstance(item, dict):
                reject('trigger', path, 'Unsupported trigger needs HA')
            trigger = item.get('trigger', item.get('platform'))
            native_device = None
            if trigger == 'device':
                if self.normalise_device is None:
                    reject('native_device', path, 'Device trigger needs HA registry validation')
                item, native_device = self.normalise_device('trigger', item, path)
                trigger = item.get('trigger', item.get('platform'))
                self.program.capabilities.add('trigger.native_device_context')
            if trigger != 'state':
                reject('trigger', path, 'This trigger needs native HA execution')
            if not self.fields(item, {'trigger', 'platform', 'entity_id', 'from', 'to', 'for',
                                      'id', 'alias', 'enabled'}, path):
                continue
            if 'trigger' in item and 'platform' in item:
                reject('ambiguous_trigger', path, 'Ambiguous trigger options need HA')
            entities = _strings(item.get('entity_id'), path)
            if any(not ENTITY.fullmatch(entity) for entity in entities):
                reject('entity', path, 'Trigger entities must be explicit native entity IDs')
            node = {'kind': 'state', 'path': path, 'id': str(item.get('id', index)), 'entities': entities}
            if len(node['id'].encode()) > 255:
                reject('trigger_id', path, 'Trigger ID exceeds edge identity capacity')
            # HA's YAML loader returns str subclasses; any non-text, non-integer ID is dynamic.
            if not isinstance(item.get('id', ''), str) and type(item.get('id')) is not int:
                reject('trigger_id', path, 'Dynamic trigger ID needs HA')
            for name in ('from', 'to'):
                if name in item:
                    value = item[name]
                    if value is not None and not isinstance(value, str):
                        reject('trigger_state', path, 'Nonliteral state trigger needs HA')
                    if isinstance(value, str) and (len(value.encode()) > 255 or '{{' in value or '{%' in value):
                        reject('trigger_state', path, 'Templated state trigger needs HA')
                    node[name] = value
            if 'for' in item:
                node['for_ms'] = _duration(item['for'], path)
                self.program.capabilities.add('trigger.state.hold')
            if native_device is not None:
                node['native_device'] = native_device
            self.program.capabilities.add('trigger.state.ha_transitions')
            self.program.inputs.update(entities)
            if len(self.program.inputs) > MAX_TARGETS:
                reject('source_capacity', path, 'Input binding count exceeds edge capacity')
            result.append(node)
        if not result:
            reject('no_trigger', 'triggers', 'No active native trigger to offload')
        return result

    def conditions(self, values, path='conditions', depth=0):
        result = []
        for index, item in enumerate(_list(values, path)):
            location = f'{path}/{index}'
            self.visit(location, depth)
            if not isinstance(item, dict):
                reject('condition', location, 'Templated condition needs HA')
            kind = item.get('condition')
            if kind in ('and', 'or', 'not'):
                if not self.fields(item, {'condition', 'conditions', 'alias', 'enabled'}, location):
                    continue
                children = self.conditions(item.get('conditions', []), location + '/conditions', depth + 1)
                result.append({'kind': kind, 'path': location, 'conditions': children})
                self.program.capabilities.add('condition.boolean')
            elif kind == 'state':
                if not self.fields(item, {'condition', 'entity_id', 'state', 'for', 'match', 'alias', 'enabled'}, location):
                    continue
                entities = _strings(item.get('entity_id'), location)
                state = item.get('state')
                if (any(not ENTITY.fullmatch(entity) for entity in entities) or
                        not isinstance(state, str) or len(state.encode()) > 255 or '{{' in state or '{%' in state or
                        item.get('match', 'all') not in ('all', 'any')):
                    reject('state_condition', location, 'Dynamic state condition needs HA')
                node = {'kind': 'state', 'path': location, 'entities': entities,
                        'state': state, 'match': item.get('match', 'all')}
                if 'for' in item:
                    node['for_ms'] = _duration(item['for'], location)
                    self.program.capabilities.add('condition.state.age')
                result.append(node)
                self.program.inputs.update(entities)
                if len(self.program.inputs) > MAX_TARGETS:
                    reject('source_capacity', location, 'Input binding count exceeds edge capacity')
                self.program.capabilities.add('condition.state')
            elif kind == 'trigger':
                if not self.fields(item, {'condition', 'id', 'alias', 'enabled'}, location):
                    continue
                result.append({'kind': 'trigger', 'path': location, 'ids': _strings(item.get('id'), location)})
                self.program.capabilities.add('condition.trigger_id')
            else:
                reject('condition', location, 'This condition needs native HA execution')
        return result

    def actions(self, values, path='actions', depth=0):
        result = []
        for index, item in enumerate(_list(values, path)):
            location = f'{path}/{index}'
            self.visit(location, depth)
            if not isinstance(item, dict):
                reject('action', location, 'Unsupported action needs HA')
            native_device = None
            if 'domain' in item and 'type' in item:
                if self.normalise_device is None:
                    reject('native_device', location, 'Device action needs HA registry validation')
                item, native_device = self.normalise_device('action', item, location)
            common = {'alias', 'enabled'}
            if 'choose' in item:
                if not self.fields(item, common | {'choose', 'default'}, location):
                    continue
                branches = []
                for branch_index, branch in enumerate(_list(item['choose'], location)):
                    branch_path = f'{location}/choose/{branch_index}'
                    self.visit(branch_path, depth + 1)
                    self.fields(branch, {'alias', 'conditions', 'sequence'}, branch_path)
                    branches.append({'conditions': self.conditions(branch.get('conditions', []), branch_path + '/conditions', depth + 1),
                                     'actions': self.actions(branch.get('sequence', []), branch_path + '/sequence', depth + 1)})
                result.append({'kind': 'choose', 'path': location, 'branches': branches,
                               'default': self.actions(item.get('default', []), location + '/default', depth + 1)})
                self.program.capabilities.add('script.choose.first_match')
            elif 'if' in item:
                if not self.fields(item, common | {'if', 'then', 'else'}, location):
                    continue
                result.append({'kind': 'if', 'path': location,
                               'conditions': self.conditions(item['if'], location + '/if', depth + 1),
                               'then': self.actions(item.get('then', []), location + '/then', depth + 1),
                               'else': self.actions(item.get('else', []), location + '/else', depth + 1)})
                self.program.capabilities.add('script.if')
            elif 'delay' in item:
                if not self.fields(item, common | {'delay'}, location):
                    continue
                result.append({'kind': 'delay', 'path': location, 'milliseconds': _duration(item['delay'], location)})
                self.program.capabilities.add('script.delay')
            elif 'condition' in item:
                conditions = self.conditions([item], location, depth + 1)
                result.append({'kind': 'condition', 'path': location, 'conditions': conditions})
                self.program.capabilities.add('script.condition_abort')
            else:
                if not self.fields(item, common | {'action', 'service', 'target', 'data'}, location):
                    continue
                service = item.get('action', item.get('service'))
                if service not in ('light.turn_on', 'light.turn_off', 'switch.turn_on', 'switch.turn_off'):
                    reject('service', location, 'This service needs native HA execution')
                if 'action' in item and 'service' in item:
                    reject('ambiguous_action', location, 'Ambiguous action options need HA')
                selector = item.get('target')
                if not isinstance(selector, dict) or not selector or set(selector) - SELECTORS:
                    reject('target', location, 'Action needs an explicit native target selector')
                selector = {name: _strings(value, location + '/target') for name, value in selector.items()}
                if set(selector) - {'entity_id'}:
                    self.program.capabilities.add('target.native_late_resolution')
                bindings = tuple(self.resolve(selector, service.split('.')[0], location))
                if not bindings or len(bindings) > MAX_TARGETS:
                    reject('target_capacity', location, 'Target expansion is empty or exceeds edge capacity')
                if any(not ENTITY.fullmatch(binding.entity_id) or not binding.entity_id.startswith(service.split('.')[0] + '.')
                       for binding in bindings):
                    reject('target_binding', location, 'Target expansion cannot be represented safely')
                data = item.get('data', {})
                if not isinstance(data, dict):
                    reject('action_data', location, 'Templated service data needs HA')
                allowed = {'brightness', 'brightness_pct', 'transition', 'rgb_color', 'color_temp_kelvin'} if service == 'light.turn_on' else {'transition'} if service == 'light.turn_off' else set()
                if set(data) - allowed:
                    reject('action_data', location, 'These service parameters need HA')
                for name, value in data.items():
                    valid = (isinstance(value, list) and len(value) == 3 and
                             all(type(v) is int and 0 <= v <= 255 for v in value)) if name == 'rgb_color' else (
                        type(value) in (int, float) and 0 <= value <= 2147483647 and math.isfinite(value))
                    if not valid:
                        reject('action_data', location, 'Dynamic or invalid service parameters need HA')
                    if ((name == 'brightness' and (type(value) is not int or value > 255)) or
                            (name == 'brightness_pct' and value > 100) or
                            (name == 'transition' and value > 60) or
                            (name == 'color_temp_kelvin' and (type(value) is not int or value == 0))):
                        reject('action_data', location, 'Service parameter exceeds edge capability')
                    self.program.capabilities.add('action.light.' + name)
                self.program.bindings.update((binding.entity_id, binding) for binding in bindings)
                if len(self.program.bindings) > MAX_TARGETS:
                    reject('target_capacity', location, 'Total target bindings exceed edge capacity')
                self.program.capabilities.add('action.' + service)
                result.append({'kind': 'service', 'path': location, 'service': service,
                               'selector': selector, 'targets': sorted({binding.entity_id for binding in bindings}),
                               'data': deepcopy(data),
                               **({'native_device': native_device} if native_device is not None else {})})
        return result


def _direct_targets(selector, domain, path):
    if set(selector) != {'entity_id'}:
        reject('registry_required', path, 'Device/area targets require HA registry resolution')
    return tuple(Binding(entity) for entity in selector['entity_id'] if entity.startswith(domain + '.'))


def analyse(config: Any, *, entity_id: str, enabled: bool, resolve=None, automation_id=None, normalise_device=None):
    """Return a candidate or an explicit HA-only diagnosis; never mutate config."""
    identity = automation_id if automation_id is not None else config.get('id') if isinstance(config, dict) else None
    alias = config.get('alias', entity_id) if isinstance(config, dict) else entity_id
    try:
        if not isinstance(identity, str) or not identity:
            reject('identity', 'id', 'A stable native automation ID is required for offload')
        if len(identity.encode()) > 256:
            reject('identity_capacity', 'id', 'Native automation ID exceeds edge identity capacity')
        if not isinstance(config, dict):
            reject('config', '', 'Native automation definition is unavailable')
        if 'id' in config and str(config['id']) != identity:
            reject('identity_mismatch', 'id', 'Native automation identity is inconsistent')
        root = {'id', 'alias', 'description', 'triggers', 'trigger', 'conditions', 'condition',
                'actions', 'action', 'mode', 'max', 'max_exceeded', 'initial_state', 'trace'}
        if 'use_blueprint' in config:
            reject('blueprint', 'use_blueprint', 'Blueprint expansion must be analysed in HA before offload')
        if set(config) - root:
            reject('root_options', '', 'Unsupported native automation options need HA')
        for plural, singular in [('triggers', 'trigger'), ('conditions', 'condition'), ('actions', 'action')]:
            if plural in config and singular in config:
                reject('ambiguous_keys', plural, 'Ambiguous native sequence aliases need HA')
        mode = config.get('mode', 'single')
        if mode not in ('single', 'restart', 'queued', 'parallel'):
            reject('mode', 'mode', 'Unsupported execution mode needs HA')
        max_runs = config.get('max', 10) if mode in ('queued', 'parallel') else 1
        if type(max_runs) is not int or not 1 <= max_runs <= 100:
            reject('mode_capacity', 'max', 'Native concurrency exceeds edge capability')
        max_exceeded = config.get('max_exceeded', 'WARNING')
        if not isinstance(max_exceeded, str) or '{{' in max_exceeded or '{%' in max_exceeded:
            reject('mode_logging', 'max_exceeded', 'Dynamic concurrency logging needs HA')
        program = NativeProgram(identity, mode, max_runs, max_exceeded=max_exceeded)
        program.capabilities.add('mode.' + mode)
        compiler = Compiler(program, resolve or _direct_targets, normalise_device)
        program.triggers = compiler.triggers(config.get('triggers', config.get('trigger', [])))
        program.conditions = compiler.conditions(config.get('conditions', config.get('condition', [])))
        program.actions = compiler.actions(config.get('actions', config.get('action', [])))
        if not program.actions:
            reject('no_action', 'actions', 'No active actions to offload')
        return Analysis(identity, entity_id, alias, enabled, program, [])
    except Unsupported as exc:
        return Analysis(identity if isinstance(identity, str) else None, entity_id, alias, enabled,
                        None, [exc.diagnostic])
