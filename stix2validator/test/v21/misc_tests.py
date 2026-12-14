from io import open
import logging
import os
import re
import sys

import pytest

from ... import (NoJSONFileFoundError, ValidationOptions, format_results,
                 print_results, run_validation, validate_file, validate_string)
from .tool_tests import VALID_TOOL

logging.basicConfig(stream=sys.stdout, level=logging.INFO, format='%(message)s')
logger = logging.getLogger(__name__)

EXAMPLE = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                       '..', '..', 'schemas-2.1', 'examples',
                       'indicator-to-campaign-relationship.json')
CUSTOM = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                      'test_examples', 'tlp-amber.json')
CUSTOM_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                          'test_schemas')
RELATIVE = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                        'test_examples', 'tool.json')
RELATIVE_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                            'test_schemas')
IDENTITY = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                        'test_examples', 'identity.json')
IDENTITY_CUSTOM = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                               'test_examples', 'identity_custom.json')
IDENTITY_UNICODE = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                'test_examples', 'identity_unicode.json')
INVALID_BRACES = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                              'test_examples', 'invalid_braces.json')
INVALID_COMMA = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                             'test_examples', 'invalid_comma.json')
INVALID_IDENTITY = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                'test_examples', 'invalid_identity.json')
INVALID_TIMESTAMP = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                 'test_examples', 'invalid_timestamp.json')


def test_run_validation(caplog):
    caplog.set_level('INFO')
    options = ValidationOptions(files=[EXAMPLE])
    results = run_validation(options)

    assert results[0].is_valid

    print_results(results)
    assert 'STIX JSON: Valid' in caplog.text


def test_run_validation_nonexistent_file():
    options = ValidationOptions(files=['asdf.json'])
    with pytest.raises(NoJSONFileFoundError):
        run_validation(options)


def test_run_validation_silent(caplog):
    options = ValidationOptions(files=[EXAMPLE], silent=True)
    results = run_validation(options)
    print_results(results)
    assert caplog.text == ''


def test_validate_file(caplog):
    caplog.set_level('INFO')
    results = validate_file(EXAMPLE)
    assert results.is_valid

    print_results(results)
    assert 'STIX JSON: Valid' in caplog.text


def test_validate_file_custom(caplog):
    caplog.set_level('INFO')
    results = validate_file(CUSTOM, options=ValidationOptions(schema_dir=CUSTOM_DIR))
    assert results.is_valid

    print_results(results)
    assert 'STIX JSON: Valid' in caplog.text


def test_validate_file_custom_relative(caplog):
    caplog.set_level('INFO')
    results = validate_file(RELATIVE, options=ValidationOptions(schema_dir=RELATIVE_DIR))
    assert results.is_valid

    print_results(results)
    assert 'STIX JSON: Valid' in caplog.text


def test_validate_file_warning(caplog):
    results = validate_file(IDENTITY_CUSTOM)
    assert results.is_valid

    print_results(results)
    assert re.search("Custom property .+ should ", caplog.text)


def test_validate_file_unicode(caplog):
    results = validate_file(IDENTITY_UNICODE)
    assert results.is_valid


def test_validate_file_invalid_brace(caplog):
    results = validate_file(INVALID_BRACES)
    assert not results.is_valid

    print_results(results)
    assert 'Fatal Error: Invalid JSON input' in caplog.text


def test_validate_file_invalid_comma(caplog):
    results = validate_file(INVALID_COMMA)
    assert not results.is_valid

    print_results(results)
    assert (
        'Fatal Error: Expecting property name' in caplog.text
        or 'Fatal Error: Illegal trailing comma before end of object' in caplog.text
    )


def test_validate_file_invalid_missing_modified(caplog):
    results = validate_file(INVALID_IDENTITY)
    assert not results.is_valid

    print_results(results)
    assert "'modified' is a required property" in caplog.text


def test_validate_string(caplog):
    caplog.set_level('INFO')
    with open(IDENTITY, encoding='utf-8') as f:
        results = validate_string(f.read())
    assert results.is_valid

    print_results(results)
    assert 'STIX JSON: Valid' in caplog.text


def test_validate_string_warning(caplog):
    with open(IDENTITY_CUSTOM, encoding='utf-8') as f:
        results = validate_string(f.read())
    assert results.is_valid

    print_results(results)
    assert re.search("Custom property .+ should ", caplog.text)


def test_validate_string_invalid_timestamp(caplog):
    with open(INVALID_TIMESTAMP, encoding='utf-8') as f:
        results = validate_string(f.read())
    assert not results.is_valid

    print_results(results)
    assert re.search("'modified' .+ must be later than or equal to 'created'", caplog.text)


def test_print_results_invalid_parameter():
    with pytest.raises(ValueError) as excinfo:
        print_results('these results are valid')
    assert 'Argument to print_results() must be' in str(excinfo.value)


def test_run_validation_stdin(monkeypatch):
    monkeypatch.setattr(sys.stdin, 'read', lambda: VALID_TOOL)
    options = ValidationOptions(files=sys.stdin)
    results = run_validation(options)
    assert results[0].is_valid


def test_format_results_matches_print_results(caplog):
    results = validate_file(INVALID_IDENTITY, ValidationOptions(strict=True))
    assert not results.is_valid

    with caplog.at_level(logging.DEBUG, logger='stix2validator.output'):
        print_results(results)
    printed = "\n".join(r.getMessage() for r in caplog.records)
    printed = re.sub(r'\x1b\[[0-9;]*m', '', printed)

    text = format_results(results)
    assert text.rstrip("\n") == printed
    assert "Results for: " in text
    assert "\x1b" not in text


def test_format_results_valid_and_list(capsys):
    results = validate_file(IDENTITY, ValidationOptions(strict=True))
    text = format_results([results, results])
    assert text.count("Results for: ") == 2
    assert "Valid" in text
    # Nothing is printed by format_results
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_format_results_color():
    results = validate_file(INVALID_IDENTITY, ValidationOptions(strict=True))
    assert "\x1b[" in format_results(results, color=True)
    assert "\x1b[" not in format_results(results)


def test_format_results_ignores_silent_and_restores_it():
    from ... import output
    results = validate_file(INVALID_IDENTITY, ValidationOptions(strict=True))
    output.set_silent(True)
    try:
        assert "Results for: " in format_results(results)
        assert output._SILENT is True
    finally:
        output.set_silent(False)


def test_format_results_bad_argument():
    with pytest.raises(ValueError):
        format_results("not results")


def test_format_results_with_disabled_logger():
    results = validate_file(INVALID_IDENTITY, ValidationOptions(strict=True))
    out_logger = logging.getLogger('stix2validator.output')
    out_logger.disabled = True
    try:
        assert "Results for: " in format_results(results)
        assert out_logger.disabled is True
    finally:
        out_logger.disabled = False


def test_str_of_results_matches_format_results():
    results = validate_file(INVALID_IDENTITY, ValidationOptions(strict=True))
    assert str(results) == format_results(results).rstrip("\n")
    assert "Results for: " in str(results)
    for obj_result in results.object_results:
        assert "Results for: " in str(obj_result)


def test_format_results_ignores_global_disable_and_other_handlers():
    results = validate_file(INVALID_IDENTITY, ValidationOptions(strict=True))
    out_logger = logging.getLogger('stix2validator.output')
    seen = []

    class Collector(logging.Handler):
        def emit(self, record):
            seen.append(record)

    collector = Collector()
    out_logger.addHandler(collector)
    logging.disable(logging.CRITICAL)
    try:
        assert "Results for: " in format_results(results)
        assert logging.root.manager.disable == logging.CRITICAL
        assert out_logger.handlers.count(collector) == 1
    finally:
        logging.disable(logging.NOTSET)
        out_logger.removeHandler(collector)
    # The application's own handler must not receive the captured messages
    assert seen == []
