"""The panel's explanation of one offloaded automation (net_explain.py)."""

import importlib
import sys
import types
from types import SimpleNamespace

from test_net_sim import ROOT

package = types.ModuleType('edge_net_test')
package.__path__ = [str(ROOT / 'custom_components/edge_net')]
sys.modules.setdefault('edge_net_test', package)
net = importlib.import_module('edge_net_test.net_model')
explain = importlib.import_module('edge_net_test.net_explain').explain

RULE = SimpleNamespace(candidates=[2, 1], symbols=[
    net.Symbol('light.bath_ring', 'light.ring', 1, 4, access=net.ACCESS_READ),
    net.Symbol('light.living_ring', 'light.ring', 2, 4, access=net.ACCESS_COMMAND),
    net.Symbol('light.hall', 'light.hall', 3, 1, access=net.ACCESS_COMMAND)])
NAMES = {1: 'bath', 2: 'living', 3: 'hall'}


TIMING = {'runs': 5, 'last_ms': 412, 'avg_ms': 380, 'failed': 0}


def status(node, running, **extra):
    rule = {'digest': 'ab', 'running': running, 'armed': running, **TIMING}
    return {'node': node, 'rules': [rule], 'scopes': [{'scope': 1, 'type': 'ip'}], **extra}


def test_executor_routes_subscriptions_and_timing():
    statuses = {
        1: status(1, False),
        2: status(2, True, routes=[{'to': 1, 'via': 1, 'hops': 1, 'cost': 1, 'scope': 1},
                                   {'to': 3, 'via': 1, 'hops': 2, 'cost': 2, 'scope': 1}],
                  subscriptions=[{'peer': 1, 'acked': True, 'result': 'ok'}, {'peer': 3, 'acked': False}],
                  inputs=[{'publisher': 1, 'topic': 4, 'keyed': True}]),
    }
    view = explain(RULE, 'ab', statuses, NAMES)
    assert view['executor'] == 2 and view['running_on'] == [2] and view['armed']
    assert view['timing'] == TIMING
    assert [c['online'] for c in view['candidates']] == [True, True]
    bath, living, hall = view['entities']
    assert bath['route']['kind'] == 'direct' and bath['subscription'] == 'ok' and bath['keyed'] and bath['reads']
    assert living['route'] == {'kind': 'local'} and 'subscription' not in living
    assert hall['route']['kind'] == 'relayed' and hall['route']['via'] == 1 and hall['subscription'] == 'pending'
    assert 'keyed' not in hall  # Only commanded: no input key.


def test_no_single_executor():
    view = explain(RULE, 'ab', {1: status(1, True), 2: status(2, True)}, NAMES)
    assert view['executor'] is None and view['running_on'] == [1, 2] and view['timing'] is None
    assert all(e['route'] is None for e in view['entities'])
    view = explain(RULE, 'cd', {1: status(1, False)}, NAMES)
    assert view['executor'] is None and not view['candidates'][0]['online'] and not view['candidates'][1]['holds']


def test_an_open_rule_lists_every_always_powered_node():
    rule = SimpleNamespace(candidates=[], symbols=RULE.symbols)
    view = explain(rule, 'ab', {2: status(2, True)}, NAMES, executors=[1, 2, 3])
    assert [c['node'] for c in view['candidates']] == [1, 2, 3] and view['executor'] == 2
    assert [c['holds'] for c in view['candidates']] == [False, True, False]
