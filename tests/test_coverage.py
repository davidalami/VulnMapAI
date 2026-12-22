from constants import CoverageConstants, DecisionRankConstants, RetrievalConstants
from orchestration.coverage import lookup_outcome, requested_hosts, scan_summary
from attack.scope import TargetScope


def test_lookup_outcome_separates_a_skip_from_a_lookup_that_ran():
    assert lookup_outcome(['CVE-2021-41773'], '') == (CoverageConstants.LOOKUP_RAN, '')
    assert lookup_outcome([], RetrievalConstants.REASON_NONE_FOUND) == (
        CoverageConstants.LOOKUP_RAN, RetrievalConstants.REASON_NONE_FOUND)
    assert lookup_outcome([], RetrievalConstants.REASON_GENERIC_SERVICE) == (
        CoverageConstants.LOOKUP_SKIPPED, RetrievalConstants.REASON_GENERIC_SERVICE)
    assert lookup_outcome([], RetrievalConstants.REASON_FAILED) == (
        CoverageConstants.LOOKUP_FAILED, RetrievalConstants.REASON_FAILED)


def test_summary_is_written_from_coverage_rows_and_stored_advisories():
    coverage = [
        {
            'host': '10.0.0.5',
            'ports_requested': 20,
            'protocols': ['tcp'],
            'ports_open': [{'port': 80, 'protocol': 'tcp'}],
            'services': [{
                'port': 80,
                'protocol': 'tcp',
                'advisory_lookup': 'ran',
                'advisory_reason': '',
                'ranking': DecisionRankConstants.METHOD_BASETEN,
            }],
        },
        {
            'host': '10.0.0.8',
            'ports_requested': 20,
            'protocols': ['tcp'],
            'ports_open': [],
            'services': [],
        },
    ]
    advisories = {
        '10.0.0.5': [{'id': 'CVE-2021-41773', 'ports': [80]}],
    }

    summary = scan_summary(coverage, advisories, 'completed')

    assert 'Checked 2 hosts.' in summary
    assert '10.0.0.8: requested 20 TCP ports; no open ports.' in summary
    assert 'ranking used Baseten' in summary
    assert 'CVE-2021-41773 on 10.0.0.5 ports 80' in summary
    assert 'missing' not in summary


def test_summary_names_the_os_when_pass_two_fingerprinted_it():
    coverage = [{
        'host': '10.0.0.5',
        'ports_requested': 20,
        'protocols': ['tcp'],
        'ports_open': [{'port': 22, 'protocol': 'tcp'}],
        'os': {'name': 'Linux 4.15 - 5.6', 'accuracy': '95'},
        'services': [{
            'port': 22,
            'protocol': 'tcp',
            'advisory_lookup': 'ran',
            'advisory_reason': '',
            'ranking': DecisionRankConstants.METHOD_HEURISTIC,
        }],
    }]

    summary = scan_summary(coverage, {}, 'completed')

    assert 'OS: Linux 4.15 - 5.6 (95% match).' in summary


def test_an_open_port_without_a_finished_service_is_not_reported_as_closed():
    summary = scan_summary([{
        'host': '10.0.0.5',
        'ports_requested': 17,
        'protocols': ['tcp'],
        'ports_open': [{'port': 80, 'protocol': 'tcp'}],
        'services': [],
    }], {}, 'failed')

    assert 'no open ports' not in summary
    assert 'open 80/tcp' in summary
    assert '80/tcp: advisory lookup and ranking did not finish.' in summary


def test_summary_notes_ports_beyond_the_requested_top_slice():
    summary = scan_summary([{
        'host': '10.0.0.5',
        'ports_requested': 500,
        'protocols': ['tcp'],
        'ports_open': [{'port': 80, 'protocol': 'tcp'}],
        'services': [],
    }], {}, 'completed')

    assert 'Only the first 500 of 8368 listed ports were probed.' in summary


def test_only_single_addresses_are_requested_hosts():
    scope = TargetScope.parse(['10.0.0.5', '10.0.0.0/24', 'fd00::1'])
    assert requested_hosts(scope) == ['10.0.0.5', 'fd00::1']
