import uuid

import pytest

from ... import ValidationOptions, validate_parsed_json
from ...v21 import enums
from ...v21.shoulds import CHECKS, list_shoulds

DEFAULT_CHECKS = set(list_shoulds(ValidationOptions(version="2.1")))

# Every check that runs by default and has its own name, so it can be disabled alone.
SINGLE_CHECKS = sorted(
    name for name in enums.CHECK_CODES.values()
    if callable(CHECKS.get(name)) and CHECKS[name] in DEFAULT_CHECKS
)


@pytest.mark.parametrize("name", SINGLE_CHECKS)
def test_disable_one_check_keeps_the_others(name):
    checks = set(list_shoulds(ValidationOptions(version="2.1", disabled=[name])))
    if name == 'extensions-use':
        # disabling extensions-use falls back to the custom prefix check
        checks.discard(CHECKS['custom-prefix'])
    assert checks == DEFAULT_CHECKS - {CHECKS[name]}


def test_uuid_check_still_runs_when_another_check_is_disabled():
    sco = {
        "type": "ipv4-addr",
        "spec_version": "2.1",
        "id": "ipv4-addr--" + str(uuid.uuid4()),
        "value": "198.51.100.3",
    }
    for disabled in ([], ["relationship-types"]):
        results = validate_parsed_json(sco, ValidationOptions(version="2.1", disabled=disabled))
        assert any("{103}" in w for w in results.warnings), disabled
