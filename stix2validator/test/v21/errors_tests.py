import jsonschema

from ...errors import pretty_error


def _first_error(schema, instance):
    validator = jsonschema.Draft7Validator(schema)
    return next(iter(validator.iter_errors(instance)))


def _one_of_error():
    # The instance is not a dict, so none of the special cases for 'oneOf'
    # errors apply and the generic fallback message is used.
    schema = {"oneOf": [{"type": "string"}, {"type": "integer"}]}
    return _first_error(schema, 1.5)


def _any_of_error():
    schema = {"anyOf": [{"type": "string"}, {"type": "integer"}]}
    return _first_error(schema, 1.5)


def test_one_of_error_omits_schema_by_default():
    msg = pretty_error(_one_of_error())
    assert "is not valid under any of the given schemas" in msg
    assert "'integer'" not in msg
    assert "\n" not in msg
    assert msg.endswith("(for more details use --verbose)")


def test_one_of_error_includes_schema_when_verbose():
    msg = pretty_error(_one_of_error(), verbose=True)
    assert "is not valid under any of the given schemas" in msg
    assert "'integer'" in msg
    # str(error) already contains the schema; it must not be added again
    assert msg.count("'integer'") == 1


def test_any_of_error_omits_schema_by_default():
    msg = pretty_error(_any_of_error())
    assert "is not valid under any of the given schemas" in msg
    assert "'integer'" not in msg
    assert "\n" not in msg
    assert msg.endswith("(for more details use --verbose)")


def test_any_of_error_includes_schema_when_verbose():
    msg = pretty_error(_any_of_error(), verbose=True)
    assert "'integer'" in msg
    assert msg.count("'integer'") == 1
