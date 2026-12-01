"""The guard condition the integration adds to every automation (no HA imports).

HA runs an automation only while its guard sensor is `in_ha`; see
net_integration. The guard is recognised by its alias, so a renamed guard
sensor is repaired instead of duplicated.
"""

import copy
import re

GUARD_ALIAS = 'Edge mesh guard'
GUARD_PREFIX = 'edge_guard_'
IN_HA = 'in_ha'


def guard_entity(automation_id):
    return 'sensor.' + GUARD_PREFIX + re.sub(r'[^a-z0-9_]', '_', automation_id.lower())[:200]


def guard_condition(entity_id):
    return {'condition': 'state', 'entity_id': entity_id, 'state': IN_HA, 'alias': GUARD_ALIAS}


def _conditions(config):
    key = 'conditions' if 'conditions' in config or 'condition' not in config else 'condition'
    value = config.get(key, [])
    return key, (value if isinstance(value, list) else [value])


def is_guard(item):
    return isinstance(item, dict) and item.get('alias') == GUARD_ALIAS and item.get('condition') == 'state'


def with_guard(config, entity_id):
    """The automation config with exactly one, current guard as its first condition."""
    config = copy.deepcopy(config)
    key, conditions = _conditions(config)
    config[key] = [guard_condition(entity_id), *(c for c in conditions if not is_guard(c))]
    return config


def without_guard(config):
    config = copy.deepcopy(config)
    key, conditions = _conditions(config)
    rest = [c for c in conditions if not is_guard(c)]
    if rest:
        config[key] = rest
    else:
        config.pop(key, None)
    return config


def guarded(config, entity_id):
    """Exactly one guard, naming the current sensor (a stale second guard would
    block the automation forever)."""
    _, conditions = _conditions(config)
    return [c for c in conditions if is_guard(c)] == [guard_condition(entity_id)]
