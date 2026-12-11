import copy
import json

import pytest

from ... import ValidationOptions, validate_parsed_json
from .custom_obj_tests import VALID_CUSTOM_OBJECT

STANDARD_OBSERVABLES = [
    {
        'type': 'ipv4-addr',
        'spec_version': '2.1',
        'id': 'ipv4-addr--ff26c055-6336-5bc5-b98d-13d6226742dd',
        'value': '198.51.100.3',
    },
    {
        'type': 'domain-name',
        'spec_version': '2.1',
        'id': 'domain-name--ecb120bf-2694-5902-a737-62b74539a41b',
        'value': 'example.com',
    },
    {
        'type': 'file',
        'spec_version': '2.1',
        'id': 'file--ff1e0780-358c-5808-a8c7-d0fca4ef6ef4',
        'name': 'example.txt',
        'hashes': {'SHA-256': 'a' * 64},
    },
]


def as_input(obj, bundled):
    if not bundled:
        return copy.deepcopy(obj)
    return {
        'type': 'bundle',
        'id': 'bundle--dcd12bef-3e2b-4fc5-b0d3-54cce76bdb9e',
        'objects': [copy.deepcopy(obj)],
    }


@pytest.mark.parametrize('observable', STANDARD_OBSERVABLES, ids=lambda obj: obj['type'])
@pytest.mark.parametrize('bundled', [False, True], ids=['standalone', 'bundle'])
@pytest.mark.parametrize('strict', [False, True])
@pytest.mark.parametrize('strict_types', [False, True])
def test_standard_observables_are_not_custom_types(observable, bundled, strict, strict_types):
    options = ValidationOptions(version='2.1', strict=strict, strict_types=strict_types)
    result = validate_parsed_json(as_input(observable, bundled), options)

    assert result.is_valid, result.errors
    assert not result.errors
    assert not any('not one of those defined' in warning for warning in result.warnings)


@pytest.mark.parametrize('bundled', [False, True], ids=['standalone', 'bundle'])
@pytest.mark.parametrize('strict', [False, True])
def test_custom_types_still_produce_strict_type_diagnostics(bundled, strict):
    custom_object = json.loads(VALID_CUSTOM_OBJECT)
    options = ValidationOptions(version='2.1', strict=strict, strict_types=True)
    result = validate_parsed_json(as_input(custom_object, bundled), options)

    assert result.is_valid is not strict
    diagnostics = result.errors if strict else result.warnings
    assert any('not one of those defined' in str(diagnostic) for diagnostic in diagnostics)


@pytest.mark.parametrize('invalid_value', [None, 42], ids=['missing-value', 'wrong-value-type'])
@pytest.mark.parametrize('strict', [False, True])
def test_strict_types_preserves_observable_schema_validation(invalid_value, strict):
    observable = copy.deepcopy(STANDARD_OBSERVABLES[0])
    if invalid_value is None:
        del observable['value']
    else:
        observable['value'] = invalid_value
    options = ValidationOptions(version='2.1', strict=strict, strict_types=True)
    result = validate_parsed_json(observable, options)

    assert not result.is_valid
    assert result.errors
