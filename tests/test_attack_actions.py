import pytest

from attack.actions import (
    ACTION_FINISH,
    ACTION_RUN_EXPLOIT,
    ACTION_SCAN,
    ACTION_SUGGEST_EXPLOITS,
    ACTION_SUMMARIZE,
    SUPPORTED_ACTIONS,
    ActionError,
    extract_json_object,
    parse_action,
)


@pytest.mark.parametrize('reply', [
    '{"action": "scan", "host": "10.0.0.1"}',
    'Here is my plan:\n{"action": "scan", "host": "10.0.0.1"}\nThat should work.',
    '```json\n{"action": "scan", "host": "10.0.0.1"}\n```',
    '```\n{"action": "scan", "host": "10.0.0.1"}\n```',
])
def test_json_is_extracted_from_wrapping_prose_and_fences(reply):
    assert extract_json_object(reply)['action'] == 'scan'


@pytest.mark.parametrize('reply', ['', '   ', 'I cannot help with that.', '[1, 2, 3]', '"a string"'])
def test_unusable_replies_are_rejected(reply):
    with pytest.raises(ActionError):
        extract_json_object(reply)


def test_scan_action_parses():
    action = parse_action({'action': 'scan', 'host': '10.0.0.1', 'top_ports': 50})
    assert action.kind == ACTION_SCAN
    assert action.host == '10.0.0.1'
    assert action.top_ports == 50


def test_supported_action_set_is_closed():
    with pytest.raises(ActionError, match="not a supported action"):
        parse_action({'action': 'rm -rf /', 'host': '10.0.0.1'})
    with pytest.raises(ActionError, match="not a supported action"):
        parse_action({'host': '10.0.0.1'})
    assert set(SUPPORTED_ACTIONS) == {
        ACTION_SCAN, ACTION_SUGGEST_EXPLOITS, ACTION_RUN_EXPLOIT, ACTION_SUMMARIZE, ACTION_FINISH
    }


def test_action_name_is_case_and_space_insensitive():
    assert parse_action({'action': '  SCAN  ', 'host': '10.0.0.1'}).kind == ACTION_SCAN


@pytest.mark.parametrize('payload,message', [
    ({'action': 'scan'}, "needs a host"),
    ({'action': 'suggest_exploits', 'host': '10.0.0.1'}, "needs a port"),
    ({'action': 'run_exploit', 'host': '10.0.0.1', 'port': 80}, "needs a module path"),
])
def test_required_fields_are_enforced(payload, message):
    with pytest.raises(ActionError, match=message):
        parse_action(payload)


def test_out_of_range_ports_are_treated_as_missing():
    # A bad port must not silently become port 0 or a huge number.
    with pytest.raises(ActionError, match="needs a port"):
        parse_action({'action': 'suggest_exploits', 'host': '10.0.0.1', 'port': 99999})
    assert parse_action({'action': 'scan', 'host': '10.0.0.1', 'top_ports': 'abc'}).top_ports is None


def test_no_field_can_smuggle_a_command():
    payload = {'action': 'scan', 'host': '10.0.0.1', 'command': 'msfconsole -x "run"', 'shell': True}
    action = parse_action(payload)
    # Extra keys are retained for logging only; they are not part of the executed action surface.
    assert action.describe() == "Scan 10.0.0.1 (default ports)"
    assert not hasattr(action, 'command')


def test_describe_is_human_readable():
    assert parse_action({'action': 'scan', 'host': '10.0.0.1', 'top_ports': 10}).describe() == \
        "Scan 10.0.0.1 (10 most common ports)"
    assert parse_action({'action': 'suggest_exploits', 'host': '10.0.0.1', 'port': 80}).describe() == \
        "List ranked exploit candidates for 10.0.0.1:80"
    assert parse_action({'action': 'run_exploit', 'host': '10.0.0.1', 'port': 80,
                         'module': 'unix/ftp/x'}).describe() == \
        "Run module 'unix/ftp/x' against 10.0.0.1:80"
    assert parse_action({'action': 'summarize'}).describe() == "Summarize findings so far"
    assert parse_action({'action': 'finish'}).describe() == "Finish the assessment"
