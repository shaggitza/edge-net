"""What the mesh does for one offloaded automation (no HA imports).

Built only from what HA planned and what the nodes report in their statuses:
which nodes may run the rule and which one does, where every entity it reads
or commands lives, whether the executor's subscription was granted and its
group key received, and the route each datagram takes. HA appears in none of
these paths: it only signs and hands out the rule bundle.
"""

from .net_model import ACCESS_COMMAND, ACCESS_READ

# Full run: event origin on its source -> last command applied (see RuleView in net_node.h).
TIMING_KEYS = ('runs', 'last_ms', 'avg_ms', 'failed')


def _route(status, peer):
    """The executor's route to `peer`, as reported by the executor."""
    if status is None:
        return None
    if peer == status.get('node'):
        return {'kind': 'local'}
    route = next((r for r in status.get('routes', ()) if r.get('to') == peer), None)
    if route is None:
        return {'kind': 'unreachable'}
    scopes = {s.get('scope'): s.get('type') for s in status.get('scopes', ())}
    return {'kind': 'direct' if route.get('via') == peer else 'relayed', 'via': route.get('via'),
            'hops': route.get('hops'), 'cost': route.get('cost'), 'link': scopes.get(route.get('scope'), 'ip')}


def explain(rule, digest, statuses, names, executors=()):
    """`rule`: the planned net_model.Rule; `digest`: its deployed digest (hex);
    `statuses`: {node: status} of connected nodes; `names`: {node: device name};
    `executors`: the always-powered nodes, any of which may run an open rule."""
    holders = {node: next((r for r in s.get('rules', ()) if r.get('digest') == digest), None)
               for node, s in statuses.items()}
    running = [node for node, r in holders.items() if r and r.get('running')]
    executor = running[0] if len(running) == 1 else None
    status = statuses.get(executor)
    held = holders.get(executor) or {}
    subscriptions = {s.get('peer'): s for s in (status or {}).get('subscriptions', ())}
    keyed = {(i.get('publisher'), i.get('topic')): i.get('keyed') for i in (status or {}).get('inputs', ())}
    entities = []
    for symbol in rule.symbols:
        row = {'entity': symbol.entity, 'node': symbol.node, 'device': names.get(symbol.node),
               'reads': bool(symbol.access & ACCESS_READ), 'commands': bool(symbol.access & ACCESS_COMMAND),
               'route': _route(status, symbol.node)}
        if status is not None and symbol.node != executor:
            sub = subscriptions.get(symbol.node)
            row['subscription'] = sub.get('result') if sub and sub.get('acked') else 'pending' if sub else 'none'
            if row['reads']:
                row['keyed'] = bool(keyed.get((symbol.node, symbol.topic)))
        entities.append(row)
    return {
        'candidates': [{'node': n, 'device': names.get(n), 'holds': holders.get(n) is not None,
                        'online': n in statuses} for n in rule.candidates or executors],
        'executor': executor, 'running_on': running,  # More than one: a partition; actuators deduplicate.
        'armed': bool(held.get('armed')),
        'timing': {k: held.get(k) for k in TIMING_KEYS} if 'runs' in held else None,
        'entities': entities,
    }
