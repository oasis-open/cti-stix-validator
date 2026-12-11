import pytest

from stix2validator import ValidationOptions, validate_parsed_json
from stix2validator.v21 import enums


@pytest.fixture
def artifact(monkeypatch):
    monkeypatch.setattr(enums, 'media_types', lambda: ['text/plain'])
    return {
        'type': 'artifact',
        'spec_version': '2.1',
        'id': 'artifact--ff1e0780-358c-5808-a8c7-d0fca4ef6ef4',
        'payload_bin': 'c2FtcGxl',
        'mime_type': 'application/x-custom-sample',
    }


@pytest.mark.parametrize('bundled', [False, True])
@pytest.mark.parametrize('options, valid, warning_count', [
    ({}, True, 1),
    ({'strict': True}, False, 0),
    ({'strict': True, 'disabled': 'mime-type'}, True, 0),
    ({'strict': True, 'disabled': 'all'}, True, 0),
])
def test_artifact_mime_recommendation(artifact, bundled, options, valid, warning_count):
    if bundled:
        instance = {
            'type': 'bundle',
            'id': 'bundle--44af6c39-c09b-49c5-9de2-394224b04982',
            'objects': [artifact],
        }
    else:
        instance = artifact

    result = validate_parsed_json(instance, ValidationOptions(**options))

    assert result.is_valid is valid
    assert len(result.warnings) == warning_count
    if warning_count:
        assert "should be an IANA registered MIME" in result.warnings[0]
    if valid:
        assert result.errors == []
    else:
        assert len(result.errors) == 1
        assert "should be an IANA registered MIME" in str(result.errors[0])


@pytest.mark.parametrize('mime_type', ['text/plain', None])
def test_artifact_registered_or_absent_mime_type(artifact, mime_type):
    if mime_type is None:
        del artifact['mime_type']
    else:
        artifact['mime_type'] = mime_type

    result = validate_parsed_json(artifact, ValidationOptions(strict=True))

    assert result.is_valid
    assert result.errors == []
    assert result.warnings == []


@pytest.mark.parametrize('mime_type, valid, warning_count', [
    ('application/x-custom-sample', True, 0),
    ('unregistered/example', False, 1),
])
def test_artifact_mime_recommendation_without_registry(
    artifact, monkeypatch, mime_type, valid, warning_count,
):
    monkeypatch.setattr(enums, 'media_types', lambda: [])
    artifact['mime_type'] = mime_type

    result = validate_parsed_json(artifact)

    assert result.is_valid is valid
    if valid:
        assert result.errors == []
    else:
        assert result.errors
    assert len(result.warnings) == warning_count


@pytest.mark.parametrize('invalid_property', ['mime_type', 'payload_bin'])
def test_artifact_mime_disable_preserves_schema_errors(artifact, invalid_property):
    artifact[invalid_property] = 123

    result = validate_parsed_json(artifact, ValidationOptions(disabled='all'))

    assert not result.is_valid
    assert result.errors
