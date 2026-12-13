import copy

import pytest

from stix2validator import ValidationOptions, validate_parsed_json
from stix2validator.v20 import shoulds as shoulds20
from stix2validator.v21 import shoulds

EXTENSIONS = [
    ('http-request-ext', 'http', {'request_method': 'get', 'request_value': '/'}),
    ('icmp-ext', 'icmp', {'icmp_type_hex': '08', 'icmp_code_hex': '00'}),
    ('tcp-ext', 'tcp', {'src_flags_hex': '02'}),
]


def traffic(extension, content, protocols):
    return {
        'type': 'network-traffic',
        'spec_version': '2.1',
        'id': 'network-traffic--280d1c0d-51d1-5ee8-951f-1fb434a38686',
        'src_ref': 'ipv4-addr--e42c19c8-f9fe-5ae9-9fc8-22c398f78fb7',
        'src_port': 24678,
        'dst_port': 80,
        'protocols': protocols,
        'extensions': {extension: content},
    }


@pytest.mark.parametrize('extension,protocol,content', EXTENSIONS)
def test_missing_extension_protocol_is_a_recommendation(extension, protocol, content):
    instance = traffic(extension, content, ['ipv4'])
    original = copy.deepcopy(instance)
    result = validate_parsed_json(instance, ValidationOptions())
    assert result.is_valid
    assert len(result.warnings) == 1
    assert extension in result.warnings[0]
    assert "'%s'" % protocol in result.warnings[0]
    assert instance == original

    strict = validate_parsed_json(instance, ValidationOptions(strict=True))
    assert not strict.is_valid
    assert len(strict.errors) == 1
    assert extension in str(strict.errors[0])


@pytest.mark.parametrize('extension,protocol,content', EXTENSIONS)
@pytest.mark.parametrize('disabled', ['protocols', '272'])
def test_extension_protocol_recommendation_can_be_disabled(extension, protocol, content, disabled):
    instance = traffic(extension, content, ['ipv4'])
    result = validate_parsed_json(instance, ValidationOptions(strict=True, disabled=disabled))
    assert result.is_valid


@pytest.mark.parametrize('extension,protocol,content', EXTENSIONS)
def test_matching_extension_protocol_preserves_data(extension, protocol, content):
    instance = traffic(extension, content, ['ipv4', protocol])
    original = copy.deepcopy(instance)
    result = validate_parsed_json(instance, ValidationOptions(strict=True))
    assert result.is_valid
    assert instance == original


def test_multiple_extensions_report_only_the_missing_protocol():
    instance = traffic('http-request-ext', EXTENSIONS[0][2], ['ipv4', 'http'])
    instance['extensions']['tcp-ext'] = {'src_flags_hex': '02'}
    errors = list(shoulds.protocols(instance))
    assert len(errors) == 1
    assert 'tcp-ext' in errors[0].message


def test_protocol_extension_recommendation_in_bundle():
    instance = {
        'type': 'bundle',
        'id': 'bundle--b67d30ff-02ac-498a-92f9-32f845f448cf',
        'objects': [traffic('tcp-ext', EXTENSIONS[2][2], ['ipv4'])],
    }
    original = copy.deepcopy(instance)
    result = validate_parsed_json(instance, ValidationOptions())
    assert result.is_valid
    assert len(result.warnings) == 1
    assert 'tcp-ext' in result.warnings[0]
    assert instance == original


def test_socket_and_custom_extensions_do_not_imply_a_protocol():
    instance = traffic('socket-ext', {'address_family': 'AF_INET'}, ['ipv4'])
    instance['extensions']['x-example-ext'] = {'value': 'preserved'}
    assert list(shoulds.protocols(instance)) == []


def test_protocols_without_extensions_are_unchanged():
    instance = traffic('tcp-ext', EXTENSIONS[2][2], ['ipv4', 'https'])
    del instance['extensions']
    assert validate_parsed_json(instance, ValidationOptions(strict=True)).is_valid


def test_disabling_recommendation_keeps_required_schema_validation():
    instance = traffic('tcp-ext', EXTENSIONS[2][2], ['ipv4'])
    del instance['protocols']
    result = validate_parsed_json(instance, ValidationOptions(disabled='protocols'))
    assert not result.is_valid
    assert any('protocols' in str(error) for error in result.errors)


def test_registry_fallback_still_checks_extension_protocol(monkeypatch):
    monkeypatch.setattr(shoulds.enums, 'protocols', lambda: [])
    instance = traffic('tcp-ext', EXTENSIONS[2][2], ['ipv4'])
    errors = list(shoulds.protocols(instance))
    assert len(errors) == 1
    assert 'tcp-ext' in errors[0].message


@pytest.mark.parametrize('extension,content,alternative', [
    ('http-request-ext', EXTENSIONS[0][2], 'https'),
    ('icmp-ext', EXTENSIONS[1][2], 'ipv6-icmp'),
    ('http-request-ext', EXTENSIONS[0][2], 'HTTP'),
])
def test_alternative_names_only_produce_a_recommendation(extension, content, alternative):
    instance = traffic(extension, content, ['ipv6', alternative])
    result = validate_parsed_json(instance, ValidationOptions())
    assert result.is_valid
    # Alternative names may also trigger the existing registry recommendation.
    recommendations = [warning for warning in result.warnings if 'should include' in warning]
    assert len(recommendations) == 1
    assert extension in recommendations[0]
    assert not validate_parsed_json(instance, ValidationOptions(strict=True)).is_valid
    assert validate_parsed_json(instance, ValidationOptions(strict=True, disabled='protocols')).is_valid


@pytest.mark.parametrize('extensions', [None, [], 'tcp-ext', 1])
def test_invalid_extensions_still_produce_schema_errors(extensions):
    instance = traffic('tcp-ext', EXTENSIONS[2][2], ['ipv4'])
    instance['extensions'] = extensions
    # Other recommendation checks assume a mapping; select this check alone.
    result = validate_parsed_json(instance, ValidationOptions(enabled='protocols', disabled='all'))
    assert not result.is_valid
    assert result.errors


def test_embedded_protocol_extensions_are_checked_only_in_21():
    instance = {'type': 'observed-data', 'objects': {
        '0': traffic('tcp-ext', EXTENSIONS[2][2], ['ipv4']),
    }}
    original = copy.deepcopy(instance)
    errors = list(shoulds.protocols(instance))
    assert len(errors) == 1
    assert 'tcp-ext' in errors[0].message
    assert list(shoulds20.protocols(instance)) == []
    assert instance == original
