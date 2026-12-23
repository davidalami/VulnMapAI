"""Tests for Metasploit module candidates on a technology.

The module list is the entry point to follow-up testing, so the guarantees are what matter: the
listing is attributed, recording one produces a potential finding rather than a confirmation, and
the same module is never recorded twice.
"""

import pytest

from engage.core import ApiError, Context, get_user
from engage.graph import add_assets, create_engagement, read_graph
from engage.modules import candidates_for, list_candidates
from engage.findings import record_finding
from engage.ingest import run_import_sync
import json


def _engagement(ctx):
    """Creates an engagement with one target and a technology on it."""
    operator = get_user(ctx, 'usr_operator')
    engagement = create_engagement(ctx, operator, {
        'name': 'Module candidate test',
        'purpose': 'Exercising Metasploit module candidates for a technology.',
        'ownerId': operator['id'], 'scope': ['192.0.2.0/24'],
        'windowStart': '2026-01-01T00:00:00+00:00',
        'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    engagement_id = engagement['id']
    add_assets(ctx, operator, engagement_id, {'identifiers': ['192.0.2.10']})
    artifact = json.dumps({
        'format': 'vulnmapai-fixture', 'version': 1, 'tool': 'test',
        'records': [
            {'type': 'service', 'asset': '192.0.2.10', 'port': 21, 'transport': 'tcp',
             'name': 'ftp', 'product': 'ProFTPD', 'version': '1.3.5', 'confidence': 'high',
             'observedAt': '2026-01-01T00:00:00+00:00'},
            {'type': 'technology', 'asset': '192.0.2.10', 'port': 21, 'transport': 'tcp',
             'name': 'ProFTPD', 'version': '1.3.5', 'confidence': 'high',
             'observedAt': '2026-01-01T00:00:00+00:00'},
        ],
    })
    run_import_sync(ctx, operator, engagement_id, None, 'tech.json', artifact)
    return engagement_id


def _node_of_kind(ctx, engagement_id, kind):
    """Returns the first node of a kind with its entity joined on."""
    doc = ctx.db['engagements'][engagement_id]
    node = next(item for item in doc['nodes'].values() if item['entityKind'] == kind)
    joined = dict(node)
    joined['entity'] = doc['entities'][node['entityId']]
    return joined


@pytest.fixture()
def store():
    """A fresh in-memory store."""
    return Context()


def test_a_technology_lists_the_modules_that_mention_it(store):
    engagement_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    node = _node_of_kind(store, engagement_id, 'technology')
    result = list_candidates(store, operator, engagement_id, node['id'])
    assert result['product'] == 'ProFTPD'
    assert result['version'] == '1.3.5'
    assert result['candidates'], 'ProFTPD should match modules in the local index'
    paths = [item['path'] for item in result['candidates']]
    assert 'unix/ftp/proftpd_modcopy_exec' in paths
    # The best match is first, and it is the one whose text carries the version.
    assert result['candidates'][0]['versionConfirmed'] is True
    assert result['candidates'][0]['relevance'] > 0.5


def test_candidates_are_ordered_by_match_strength(store):
    engagement_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    node = _node_of_kind(store, engagement_id, 'technology')
    candidates = list_candidates(store, operator, engagement_id, node['id'])['candidates']
    confirmed = [item['versionConfirmed'] for item in candidates]
    assert confirmed == sorted(confirmed, reverse=True), \
        'version-confirmed modules are listed before name-only matches'
    assert all(0 < item['relevance'] <= 1 for item in candidates)


def test_a_service_lists_candidates_from_its_product(store):
    engagement_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    node = _node_of_kind(store, engagement_id, 'service')
    result = list_candidates(store, operator, engagement_id, node['id'])
    assert result['product'] == 'ProFTPD'
    assert result['candidates']


def test_a_node_that_is_not_a_subject_is_not_found(store):
    """Module matching applies to a technology or a service, not to an asset."""
    operator = get_user(store, 'usr_operator')
    engagement = create_engagement(store, operator, {
        'name': 'No product test', 'purpose': 'Checking the refusal for an asset node.',
        'ownerId': operator['id'], 'scope': ['192.0.2.0/24'],
        'windowStart': '2026-01-01T00:00:00+00:00', 'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    add_assets(store, operator, engagement['id'], {'identifiers': ['192.0.2.10']})
    node = _node_of_kind(store, engagement['id'], 'asset')
    with pytest.raises(ApiError) as caught:
        list_candidates(store, operator, engagement['id'], node['id'])
    assert caught.value.status == 404


def test_a_product_with_no_matching_module_says_so_plainly(store):
    """A technology whose product matches nothing returns an empty list with the reason."""
    engagement_id = _engagement(store)
    doc = store.db['engagements'][engagement_id]
    node = _node_of_kind(store, engagement_id, 'technology')
    doc['entities'][node['entityId']]['name'] = 'NothingMatchesThisProduct'
    result = candidates_for(doc, node)
    assert result['candidates'] == []
    assert 'not a test' in result['note'] or 'reference' in result['note']


def test_an_unknown_node_is_not_found(store):
    engagement_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    with pytest.raises(ApiError) as caught:
        list_candidates(store, operator, engagement_id, 'nod_missing')
    assert caught.value.status == 404


def test_recording_a_module_creates_a_potential_finding_and_deduplicates(store):
    engagement_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    node = _node_of_kind(store, engagement_id, 'technology')
    path = 'unix/ftp/proftpd_modcopy_exec'
    first = record_finding(store, operator, engagement_id, {
        'subjectNodeId': node['id'], 'modulePath': path,
        'title': 'ProFTPD mod_copy reference', 'severity': 'unknown'})
    assert first['created'] is True
    finding = first['finding']
    assert finding['validation'] == 'potential', 'a module reference is never confirmed'
    assert finding['origin'] == 'advisory'
    assert 'Metasploit module reference' in finding['severitySource']
    assert 'nothing was tested' in finding['validationRationale']
    # Recording the same module again returns the same finding rather than duplicating it.
    again = record_finding(store, operator, engagement_id, {
        'subjectNodeId': node['id'], 'modulePath': path,
        'title': 'ProFTPD mod_copy reference', 'severity': 'unknown'})
    assert again['created'] is False
    assert again['finding']['id'] == finding['id']
    findings = [item for item in read_graph(store, operator, engagement_id)['nodes']
                if item['entityKind'] == 'finding']
    assert len(findings) == 1


def test_the_listing_marks_a_module_that_is_already_recorded(store):
    engagement_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    node = _node_of_kind(store, engagement_id, 'technology')
    path = 'unix/ftp/proftpd_modcopy_exec'
    record_finding(store, operator, engagement_id, {
        'subjectNodeId': node['id'], 'modulePath': path,
        'title': 'Recorded once', 'severity': 'unknown'})
    listed = list_candidates(store, operator, engagement_id, node['id'])['candidates']
    recorded = next(item for item in listed if item['path'] == path)
    assert recorded['alreadyRecordedFindingId'], 'the listing shows what is already recorded'
    others = [item for item in listed if item['path'] != path]
    assert all(item['alreadyRecordedFindingId'] is None for item in others)


def test_a_module_outside_the_index_is_refused(store):
    engagement_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    node = _node_of_kind(store, engagement_id, 'technology')
    with pytest.raises(ApiError) as caught:
        record_finding(store, operator, engagement_id, {
            'subjectNodeId': node['id'], 'modulePath': 'exploit/not/a/real/module',
            'title': 'Invented module', 'severity': 'unknown'})
    assert caught.value.status == 422
    assert caught.value.details['field'] == 'modulePath'


def test_a_role_without_finding_write_cannot_record_a_module(store):
    engagement_id = _engagement(store)
    reader = get_user(store, 'usr_reader')
    node = _node_of_kind(store, engagement_id, 'technology')
    with pytest.raises(ApiError) as caught:
        record_finding(store, reader, engagement_id, {
            'subjectNodeId': node['id'], 'modulePath': 'unix/ftp/proftpd_modcopy_exec',
            'title': 'Should be refused', 'severity': 'unknown'})
    assert caught.value.status == 403
