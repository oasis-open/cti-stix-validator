import json

import pytest

from ... import ValidationOptions, validate_parsed_json
from .identity_tests import VALID_IDENTITY
from .network_traffic_tests import VALID_NETWORK_TRAFFIC_DEFINITION
from .relationship_tests import VALID_RELATIONSHIP


@pytest.mark.parametrize('first, second, order', [
    ('2021-06-10T16:00:42.70954Z', '2021-06-10T16:00:42.709546Z', 1),
    ('2021-06-10T16:00:42.1234567Z', '2021-06-10T16:00:42.12345678Z', 1),
    ('2021-06-10T16:00:42.12345678Z', '2021-06-10T16:00:42.1234567Z', -1),
    ('2021-06-10T16:00:42.1234567Z', '2021-06-10T16:00:42.12345670Z', 0),
    ('2021-06-10T16:00:42.12345670Z', '2021-06-10T16:00:42.1234567Z', 0),
    ('2021-06-10T16:00:42.1234567Z', '2021-06-10T16:00:42.1234568Z', 1),
    ('2021-06-10T16:00:42.1234568Z', '2021-06-10T16:00:42.1234567Z', -1),
    ('2021-06-10T16:00:42.000Z', '2021-06-10T16:00:42.00000001Z', 1),
    ('2021-06-10T16:00:42.000Z', '2021-06-10T16:00:42.00000000Z', 0),
    ('2021-06-10T16:00:42.123456789012Z', '2021-06-10T16:00:42.123456789013Z', 1),
    ('2021-06-10T16:00:42.99999999Z', '2021-06-10T16:00:43.000Z', 1),
    ('2021-06-10T23:59:59.99999999Z', '2021-06-11T00:00:00.000Z', 1),
], ids=[
    'microseconds', 'longer-fraction', 'shorter-fraction',
    'equal-padded-second', 'equal-padded-first', 'later-nanosecond',
    'earlier-nanosecond', 'after-whole-second', 'equal-zero-fraction',
    'picoseconds', 'next-second', 'next-day',
])
@pytest.mark.parametrize('document, first_prop, second_prop, strict_order', [
    (VALID_IDENTITY, 'created', 'modified', False),
    (VALID_NETWORK_TRAFFIC_DEFINITION, 'start', 'end', False),
    (VALID_RELATIONSHIP, 'start_time', 'stop_time', True),
], ids=['identity', 'network-traffic', 'relationship'])
def test_timestamp_precision(document, first_prop, second_prop, strict_order,
                             first, second, order):
    instance = json.loads(document)
    instance[first_prop] = first
    instance[second_prop] = second

    results = validate_parsed_json(instance, ValidationOptions(version='2.1'))

    expected_valid = order > 0 if strict_order else order >= 0
    assert results.is_valid == expected_valid
    if expected_valid:
        assert not results.errors
    else:
        assert len(results.errors) == 1
        message = str(results.errors[0])
        assert first_prop in message
        assert second_prop in message
        assert 'must be' in message


@pytest.mark.parametrize('start, end, valid', [
    ('2021-06-10T16:00:42Z', '2021-06-10T16:00:42.00000000Z', True),
    ('2021-06-10T16:00:42.00000000Z', '2021-06-10T16:00:42Z', True),
    ('2021-06-10T16:00:42Z', '2021-06-10T16:00:42.00000001Z', True),
    ('2021-06-10T16:00:42.00000001Z', '2021-06-10T16:00:42Z', False),
], ids=['equal-padded-end', 'equal-padded-start', 'later-fraction', 'earlier-second'])
def test_optional_fraction(start, end, valid):
    instance = json.loads(VALID_NETWORK_TRAFFIC_DEFINITION)
    instance['start'] = start
    instance['end'] = end

    results = validate_parsed_json(instance, ValidationOptions(version='2.1'))

    assert results.is_valid == valid
    assert len(results.errors) == (0 if valid else 1)
