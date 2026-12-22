"""Tests for the pure Engage modules: identifiers, the relationship schema, roles and the report model.

These are the ported counterparts of `ui/test/shared.test.mjs`, so the browser twin and the
service agree on every case that matters.
"""

from engage.contracts import ROLE_PERMISSIONS, RELATIONSHIP_SCHEMA, is_relationship_allowed
from engage.identifiers import (
    match_scope, parse_identifier, parse_scope_entry, split_identifiers,
)
from engage.report_model import compute_security_summary, summary_sentences

# --------------------------------------------------------------------------- identifiers


def test_identifiers_valid_addresses_and_hostnames_are_normalized():
    assert parse_identifier(' 192.0.2.10 ') == {'ok': True, 'type': 'ipv4', 'canonical': '192.0.2.10'}
    assert parse_identifier('2001:DB8:0:0::1') == {'ok': True, 'type': 'ipv6', 'canonical': '2001:db8::1'}
    assert parse_identifier('Portal.Example.TEST.') == {
        'ok': True, 'type': 'hostname', 'canonical': 'portal.example.test'}


def test_identifiers_malformed_input_is_rejected_with_a_reason():
    for bad in ('', '256.1.1.1', '192.0.2.010', 'http://192.0.2.1', '192.0.2.1/24',
                '192.0.2.1:80', 'a b', '-bad.example', '1.2.3', '::g', 'host/path'):
        result = parse_identifier(bad)
        assert result['ok'] is False, 'expected {} to be rejected'.format(bad)
        assert result['reason']


def test_scope_cidr_exact_and_wildcard_entries():
    scope = ['192.0.2.0/24', '2001:db8::/32', '*.example.test', 'single.example.org']
    assert match_scope('192.0.2.200', scope) == '192.0.2.0/24'
    assert match_scope('192.0.3.1', scope) is None
    assert match_scope('2001:db8:1::5', scope) == '2001:db8::/32'
    assert match_scope('2001:db9::5', scope) is None
    assert match_scope('app.example.test', scope) == '*.example.test'
    assert match_scope('example.test', scope) is None, 'a wildcard does not cover the bare domain'
    assert match_scope('single.example.org', scope) == 'single.example.org'
    assert parse_scope_entry('192.0.2.0/33')['ok'] is False
    assert split_identifiers('a, b\n c;d') == ['a', 'b', 'c', 'd']


# --------------------------------------------------------------------------- schema and roles


def test_relationship_schema_is_closed_and_typed():
    assert is_relationship_allowed('exposes', 'asset', 'service') is True
    assert is_relationship_allowed('exposes', 'finding', 'service') is False
    assert is_relationship_allowed('supports', 'evidence', 'finding') is True
    assert is_relationship_allowed('supports', 'finding', 'evidence') is False
    assert is_relationship_allowed('executes', 'asset', 'service') is False
    assert len(RELATIONSHIP_SCHEMA) == 9


def test_roles_publishing_is_separate_from_drafting_and_readers_hold_nothing():
    assert 'report.draft' in ROLE_PERMISSIONS['operator']
    assert 'report.publish' not in ROLE_PERMISSIONS['operator']
    assert 'report.publish' in ROLE_PERMISSIONS['reviewer']
    assert len(ROLE_PERMISSIONS['reader']) == 0


# --------------------------------------------------------------------------- report model

_DAY = 86_400_000
_REF = '2026-12-20T12:00:00.000Z'


def _at(days):
    from engage.core import parse_time
    from datetime import datetime, timezone
    return datetime.fromtimestamp((parse_time(_REF) + days * _DAY) / 1000.0, timezone.utc).isoformat()


def _finding(identifier, **overrides):
    base = {
        'id': identifier, 'title': identifier, 'severity': 'medium', 'validation': 'confirmed',
        'disposition': 'active', 'remediationStatus': 'open', 'firstSeen': _at(-10),
        'dueDate': None, 'fixedDate': None, 'kev': None, 'epss': None, 'exposure': 'unknown',
        'assetImportance': 'unknown', 'affected': 'x',
    }
    base.update(overrides)
    return base


def test_report_model_empty_input_yields_zeros_and_unknown_rates():
    summary = compute_security_summary([], _REF)
    assert summary['findingCount'] == 0
    assert summary['onTimeRemediation']['rate'] is None, 'no denominator means undefined, not 0% or 100%'
    assert summary['timeToRemediation']['median'] is None
    assert summary['timeToRemediation']['unit'] == 'days'
    assert summary['changes'] is None
    assert 'does not establish' in summary_sentences(summary)[0]


def test_report_model_counts_are_per_distinct_record_and_dimensions_are_independent():
    summary = compute_security_summary([
        _finding('f1', severity='critical', validation='unreviewed'),
        _finding('f1', severity='critical', validation='unreviewed'),  # a duplicate must not double count
        _finding('f2', severity='high', validation='potential', dueDate=_at(-1)),
        _finding('f3', severity='low', remediationStatus='resolved', dueDate=_at(-2),
                 fixedDate=_at(-3), firstSeen=_at(-9)),
        _finding('f4', severity='low', remediationStatus='resolved', dueDate=_at(-5),
                 fixedDate=_at(-4), firstSeen=_at(-8)),
        _finding('f5', severity='bogus', disposition='false-positive'),
        _finding('f6', validation='not-supported'),
        _finding('f7', disposition='accepted-risk', dueDate=_at(-30)),
        _finding('f8', remediationStatus='resolved'),  # resolved without dates: not rate-eligible
    ], _REF)
    assert summary['findingCount'] == 8
    assert summary['bySeverity']['critical'] == 1
    assert summary['bySeverity']['unknown'] == 1, 'an unrecognized severity lands in the unknown bucket'
    assert [summary['byValidation'][key] for key in
            ('unreviewed', 'potential', 'confirmed', 'not-supported')] == [1, 1, 5, 1]
    assert summary['applicable'] == 5, 'false positive, accepted risk and not-supported are not applicable'
    assert summary['open'] == 2
    assert summary['resolved'] == 3
    assert summary['openHighCritical'] == 2
    assert summary['openOverdue'] == {'count': 1, 'openWithDueDate': 1, 'openWithoutDueDate': 1}
    assert summary['onTimeRemediation'] == {'onTime': 1, 'eligible': 2, 'rate': 0.5}
    assert summary['timeToRemediation']['sampleSize'] == 2
    assert summary['timeToRemediation']['median'] == 5
    assert [risk['findingId'] for risk in summary['topRisks']] == ['f1', 'f2'], \
        'ordered by severity; only open findings'
    assert summary['topRisks'][0]['kev'] == 'unknown', "missing KEV data is unknown, not 'not listed'"
    assert summary['topRisks'][0]['ageDays'] == 10


def test_report_model_baseline_comparison_by_stable_finding_id():
    baseline = {'reportId': 'r0', 'createdAt': _at(-7), 'findings': [
        _finding('a'), _finding('b', remediationStatus='resolved'), _finding('c'), _finding('gone'),
    ]}
    summary = compute_security_summary([
        _finding('a', remediationStatus='resolved'), _finding('b'), _finding('c'), _finding('d'),
    ], _REF, baseline=baseline)
    assert summary['changes']['fixed'] == ['a']
    assert summary['changes']['reopened'] == ['b']
    assert summary['changes']['unchanged'] == ['c']
    assert summary['changes']['added'] == ['d']
    assert summary['changes']['notInCurrentScope'] == ['gone']


def test_report_model_same_input_same_output():
    findings = [_finding('x', severity='high'),
                _finding('y', remediationStatus='resolved', dueDate=_at(1), fixedDate=_at(-1))]
    assert compute_security_summary(findings, _REF) == compute_security_summary(findings, _REF)
