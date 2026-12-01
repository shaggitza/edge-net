"""Read native HA automation identities and resolve native targets without mutation."""

import probatio
from homeassistant.components import automation
from homeassistant.components.binary_sensor import device_trigger as binary_device_trigger
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import target as target_helpers

from .native_compiler import Binding, Diagnostic, analyse, reject


class NativeCatalog:
    def __init__(self, hass):
        self.hass = hass

    def resolve(self, selector, domain, path):
        if any(value in ('all', 'none') for values in selector.values() for value in values):
            reject('global_target', path, 'Global target selection requires HA')
        selection = target_helpers.TargetSelection(selector)
        selected = target_helpers.async_extract_referenced_entity_ids(self.hass, selection)
        if any((selected.missing_areas, selected.missing_devices,
                selected.missing_floors, selected.missing_labels)):
            reject('missing_target', path, 'Native registry contains an unresolved target')
        entities, devices = er.async_get(self.hass), dr.async_get(self.hass)
        bindings = []
        for entity_id in sorted(selected.referenced | selected.indirectly_referenced):
            if not entity_id.startswith(domain + '.'):
                continue  # Native domain service selection excludes other domains too.
            entity = entities.async_get(entity_id)
            if entity is None and self.hass.states.get(entity_id) is None:
                reject('missing_entity', path, 'Native target entity is missing')
            if entity is not None and entity.disabled_by is not None:
                reject('disabled_entity', path, 'A disabled target cannot be offloaded')
            device_id = entity.device_id if entity else None
            device = devices.async_get(device_id) if device_id else None
            area_id = (entity.area_id if entity else None) or (device.area_id if device else None)
            bindings.append(Binding(entity_id, device_id, area_id))
        return bindings

    def normalise_device(self, kind, config, path):
        # Lower only the built-in state/on/off forms whose native execution is
        # known. A device selector is metadata, not permission to expand one
        # device action into commands for every entity on that device.
        domain, action_type = config.get('domain'), config.get('type')
        if not isinstance(domain, str) or not isinstance(action_type, str):
            reject('native_device_options', path, 'Invalid native device options need HA')
        common = {'domain', 'type', 'device_id', 'entity_id', 'alias', 'enabled'}
        allowed = common | ({'trigger', 'platform', 'id', 'for'} if kind == 'trigger' else {'brightness_pct'})
        if set(config) - allowed or not isinstance(config.get('entity_id'), str):
            reject('native_device_options', path, 'These native device options need HA')
        registry = er.async_get(self.hass)
        try:
            entity_id = er.async_validate_entity_id(registry, config['entity_id'])
        except probatio.Invalid:
            reject('native_device_reference', path, 'Native device entity reference cannot be resolved')
        entity = registry.async_get(entity_id)
        if entity is None or entity.disabled_by is not None or entity.device_id != config.get('device_id') or not entity_id.startswith(domain + '.'):
            reject('native_device_reference', path, 'Native device/entity association is inconsistent')
        metadata = {'domain': domain, 'type': action_type, 'device_id': entity.device_id,
                    'entity_registry_id': entity.id}
        options = {name: config[name] for name in ('alias', 'enabled') if name in config}
        if kind == 'trigger':
            if domain != 'binary_sensor' or action_type not in (*binary_device_trigger.TURNED_ON, *binary_device_trigger.TURNED_OFF):
                reject('native_device_trigger', path, 'This native device trigger needs HA')
            lowered = {'trigger': 'state', 'entity_id': entity_id,
                       'to': 'on' if action_type in binary_device_trigger.TURNED_ON else 'off', **options}
            lowered.update({name: config[name] for name in ('id', 'for') if name in config})
        else:
            if domain not in ('light', 'switch') or action_type not in ('turn_on', 'turn_off'):
                reject('native_device_action', path, 'This native device action needs HA')
            if 'brightness_pct' in config and (domain != 'light' or action_type != 'turn_on'):
                reject('native_device_options', path, 'These native device parameters need HA')
            lowered = {'action': domain + '.' + action_type,
                       'target': {'entity_id': entity_id}, **options}
            if 'brightness_pct' in config:
                lowered['data'] = {'brightness_pct': config['brightness_pct']}
        return lowered, metadata

    def binding(self, entity_id):
        entity = er.async_get(self.hass).async_get(entity_id)
        device_id = entity.device_id if entity else None
        device = dr.async_get(self.hass).async_get(device_id) if device_id else None
        area_id = (entity.area_id if entity else None) or (device.area_id if device else None)
        return Binding(entity_id, device_id, area_id)

    def scope(self, entity):
        # HA already extracts references through native scripts, conditions,
        # triggers and expanded blueprints. Keep this grouping even for HA-only
        # automations; it is not a partial offload plan.
        names = {'entity_id': 'referenced_entities', 'device_id': 'referenced_devices',
                 'area_id': 'referenced_areas', 'floor_id': 'referenced_floors',
                 'label_id': 'referenced_labels'}
        refs = {name: sorted(getattr(entity, attribute)) for name, attribute in names.items()}
        selection = target_helpers.TargetSelection(refs)
        selected = target_helpers.async_extract_referenced_entity_ids(self.hass, selection)
        bindings = [self.binding(entity_id) for entity_id in sorted(
            selected.referenced | selected.indirectly_referenced)]
        return {'references': refs, 'entities': [vars(binding) for binding in bindings],
                'device_ids': sorted(set(refs['device_id']) | {item.device_id for item in bindings if item.device_id}),
                'area_ids': sorted(set(refs['area_id']) | {item.area_id for item in bindings if item.area_id})}

    def snapshot(self, *, exclude=()):
        component = self.hass.data.get(automation.DATA_COMPONENT)
        rows = []
        if component is not None:
            for entity in component.entities:
                if entity.entity_id in exclude:
                    continue
                analysis = analyse(entity.raw_config, automation_id=entity.unique_id,
                                   entity_id=entity.entity_id, enabled=entity.is_on,
                                   resolve=self.resolve, normalise_device=self.normalise_device)
                if not entity.available:
                    analysis.program = None
                    analysis.diagnostics = [Diagnostic('native_unavailable', '', 'Native HA reports this automation unavailable')]
                if analysis.program:
                    analysis.program.source_bindings = {name: self.binding(name) for name in analysis.program.inputs}
                rows.append({**analysis.view(), 'scope': self.scope(entity),
                             'mode': getattr(getattr(entity, 'action_script', None), 'script_mode', None),
                             'ha_ready': bool(entity.is_on and
                                              getattr(entity, '_async_detach_triggers', None) is not None)})
        rows.sort(key=lambda item: (item['entity_id'], item['automation_id'] or ''))
        # Duplicate/missing stable IDs never share a derived program identity.
        counts = {}
        for row in rows:
            if row['automation_id']:
                counts[row['automation_id']] = counts.get(row['automation_id'], 0) + 1
        for row in rows:
            if counts.get(row['automation_id'], 0) > 1:
                row.update(analysis='ha_only', program_digest=None, requirements=[], targets=[],
                           reason='Native automation ID is duplicated',
                           diagnostics=[{'code': 'duplicate_id', 'path': 'id',
                                         'message': 'Native automation ID is duplicated'}])
        return {'source_of_truth': 'home_assistant_automations', 'automations': rows,
                'count': len(rows), 'deployment_enabled': False}
