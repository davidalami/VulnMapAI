"""Tests for the Engage service: ingestion, graph consistency, findings, evidence, reporting, access.

These are the ported counterparts of `ui/test/server.test.mjs`. Everything runs in memory against
synthetic fixtures; nothing touches a network asset.
"""

import json

import pytest

from engage.core import ApiError, Context, get_user
from engage.evidence import add_evidence, link_existing_evidence, read_evidence_content, update_evidence
from engage.reports import export_engagement
from engage.findings import assign_remediation, review_finding, update_finding, update_remediation
from engage.graph import add_assets, add_edge, create_engagement, remove_asset
from engage.importers.builtin import IMPORTERS
from engage.importers.xml import XmlError, parse_xml
from engage.ingest import run_import_sync
from engage.reports import TEMPLATES, build_snapshot, findings_csv, validate_options

FIXTURES = {
    'nmap-192.0.2.20.xml': '''<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05" start="1796000000">
<host><status state="up"/><address addr="192.0.2.20" addrtype="ipv4"/>
<hostnames><hostname name="web.example.test"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/>
  <service name="ssh" product="OpenSSH" version="9.6p1" conf="10"/></port>
<port protocol="tcp" portid="5432"><state state="open"/>
  <service name="postgresql" product="PostgreSQL" version="15.4" conf="10"/></port>
<port protocol="tcp" portid="8080"><state state="open"/>
  <service name="http" product="Apache Tomcat" version="9.0.65" conf="10"/>
  <script id="http-title" output="&lt;b&gt;Example&lt;/b&gt;"/></port>
<port protocol="tcp" portid="25"><state state="closed"/></port>
<port protocol="tcp" portid="53"><state state="filtered"/></port>
</ports>
<os><osmatch name="Linux 5.0"/></os>
</host>
<host><status state="up"/><address addr="203.0.113.50" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/>
  <service name="http" product="nginx" version="1.24.0" conf="10"/></port></ports></host>
<host><status state="down"/><address addr="203.0.113.60" addrtype="ipv4"/></host>
</nmaprun>''',
    'ffuf-192.0.2.10-http.json': json.dumps({
        'commandline': 'ffuf -u http://192.0.2.10/FUZZ -w list.txt -H "Authorization: Bearer SECRET"',
        'time': '2026-12-08T09:20:00Z',
        'config': {'method': 'GET'},
        'results': [
            {'url': 'http://192.0.2.10/{}'.format(name), 'status': 200, 'length': 100 + index}
            for index, name in enumerate(('admin', 'login', 'static', 'robots.txt', 'sitemap.xml', 'api'))
        ] + [{'url': 'http://203.0.113.9/out', 'status': 200, 'length': 10}],
    }),
    'baseline-192.0.2.10.fixture.json': json.dumps({
        'format': 'vulnmapai-fixture', 'version': 1, 'tool': 'synthetic-fixture',
        'records': [
            {'type': 'service', 'asset': '192.0.2.10', 'port': 22, 'transport': 'tcp',
             'name': 'ssh', 'product': 'OpenSSH', 'version': '9.6p1', 'confidence': 'high',
             'observedAt': '2026-12-08T09:12:00Z'},
            {'type': 'service', 'asset': '192.0.2.10', 'port': 80, 'transport': 'tcp',
             'name': 'http', 'product': 'nginx', 'version': '1.24.0', 'confidence': 'high',
             'observedAt': '2026-12-08T09:12:00Z'},
            {'type': 'technology', 'asset': '192.0.2.10', 'port': 80, 'transport': 'tcp',
             'name': 'nginx', 'version': '1.24.0', 'confidence': 'high',
             'observedAt': '2026-12-08T09:12:00Z'},
            {'type': 'finding', 'asset': '192.0.2.10', 'port': 80,
             'key': 'web-server-version-advisory', 'observedAt': '2026-12-08T09:14:00Z',
             'title': 'Web server version associated with a published advisory',
             'severity': 'high', 'severitySource': 'Attributed to the synthetic advisory feed',
             'severityRationale': 'Severity is taken from the advisory.',
             'description': 'The Server header reports nginx 1.24.0.',
             'impact': 'Availability could be degraded.', 'recommendation': 'Confirm the build.',
             'limitations': 'Version correlation only.', 'cve': ['CVE-2099-10001'],
             'cwe': ['CWE-400']},
            {'type': 'finding', 'asset': '192.0.2.10', 'port': 22,
             'key': 'ssh-service-exposed', 'observedAt': '2026-12-08T09:14:00Z',
             'title': 'SSH service exposes password authentication',
             'severity': 'medium', 'description': 'The banner advertises password auth.',
             'impact': 'Credential attacks are possible.', 'recommendation': 'Disable password auth.',
             'limitations': 'Not tested.'},
            {'type': 'evidence', 'asset': '192.0.2.10', 'port': 80,
             'title': 'HTTP response headers', 'findingKey': 'web-server-version-advisory',
             'relationship': 'supports', 'observedAt': '2026-12-08T09:15:00Z',
             'text': 'HTTP/1.1 200 OK\\nServer: nginx/1.24.0\\nSet-Cookie: SYNTHETIC-SESSION-TOKEN-0000\\n<script>alert(1)</script>\\n'},
            {'type': 'evidence', 'asset': '192.0.2.10', 'port': 80,
             'title': 'Index page excerpt', 'observedAt': '2026-12-08T09:16:00Z',
             'text': 'Directory listing for /static/'},
        ],
    }),
    'conflict-192.0.2.10.fixture.json': json.dumps({
        'format': 'vulnmapai-fixture', 'version': 1, 'tool': 'synthetic-fixture',
        'records': [
            {'type': 'service', 'asset': '192.0.2.10', 'port': 22, 'transport': 'tcp',
             'name': 'ssh', 'product': 'OpenSSH', 'version': '8.9p1', 'confidence': 'high',
             'observedAt': '2026-12-09T09:12:00Z'},
            {'type': 'technology', 'asset': '192.0.2.10', 'port': 22, 'transport': 'tcp',
             'name': 'OpenSSH', 'version': '8.9p1', 'confidence': 'high',
             'observedAt': '2026-12-09T09:12:00Z'},
            {'type': 'finding', 'asset': '192.0.2.10', 'port': 80,
             'key': 'web-server-version-advisory', 'observedAt': '2026-12-09T09:14:00Z',
             'title': 'Web server version associated with a published advisory',
             'severity': 'low', 'description': 'A different severity was reported.',
             'impact': 'x', 'recommendation': 'y', 'limitations': 'z'},
        ],
    }),
    'malformed.fixture.json': '{"format": "vulnmapai-fixture", "version": 1, "records": [',
}


def _fixture(identifier):
    """Returns the synthetic artifact text for a fixture id."""
    return FIXTURES[identifier]


@pytest.fixture()
def store():
    """A fresh in-memory store with a seeded demo engagement."""
    ctx = Context()
    operator = get_user(ctx, 'usr_operator')
    engagement = create_engagement(ctx, operator, {
        'name': 'Synthetic demo — perimeter review',
        'purpose': 'Demonstration engagement with synthetic observations for reserved addresses.',
        'ownerId': operator['id'],
        'scope': ['192.0.2.0/24', '*.example.test'],
        'windowStart': '2026-11-01T00:00:00+00:00',
        'windowEnd': '2027-01-31T00:00:00+00:00',
    })
    engagement_id = engagement['id']
    ctx.db['engagements'][engagement_id]['meta']['synthetic'] = True
    add_assets(ctx, operator, engagement_id, {
        'identifiers': ['192.0.2.10', '192.0.2.20', '192.0.2.77', 'portal.example.test']})
    run_import_sync(ctx, operator, engagement_id, None,
                    'baseline-192.0.2.10.fixture.json', _fixture('baseline-192.0.2.10.fixture.json'))
    return ctx, engagement_id


def _user(ctx, identifier):
    """Returns a seeded user."""
    return get_user(ctx, identifier)


def _entities(ctx, engagement_id, kind):
    """Returns every entity of a kind."""
    return [item for item in ctx.db['engagements'][engagement_id]['entities'].values()
            if item['kind'] == kind]


def _by_title(ctx, engagement_id, kind, prefix):
    """Returns the first entity of a kind whose title starts with a prefix."""
    return next(item for item in _entities(ctx, engagement_id, kind) if item['title'].startswith(prefix))


def _totals(ctx, engagement_id):
    """Returns the sizes that an operation must leave untouched when it changes nothing."""
    doc = ctx.db['engagements'][engagement_id]
    return {
        'entities': len(doc['entities']), 'nodes': len(doc['nodes']), 'edges': len(doc['edges']),
        'findings': len(_entities(ctx, engagement_id, 'finding')),
        'revision': doc['meta']['revision'],
    }


def _import(ctx, engagement_id, fixture_id, **extra):
    """Imports one fixture, letting the importer be detected from the content."""
    user = _user(ctx, 'usr_operator')
    return run_import_sync(ctx, user, engagement_id, None,
                           fixture_id, _fixture(fixture_id), **extra)


def _raises(fn, status, code=None):
    """Asserts that a call raises an ApiError with a given status and optional code."""
    with pytest.raises(ApiError) as caught:
        fn()
    error = caught.value
    assert error.status == status, 'expected {}, got {} ({})'.format(status, error.status, error.code)
    if code:
        assert error.code == code
    return error


# ---------------------------------------------------------------- engagements and targets


def test_engagement_creation_rejects_missing_or_invalid_metadata_with_field_feedback(store):
    ctx, _ = store
    error = _raises(lambda: create_engagement(ctx, _user(ctx, 'usr_operator'), {
        'name': 'x', 'purpose': 'short', 'ownerId': 'nobody', 'scope': ['not a scope/99'],
        'windowStart': '2026-01-02', 'windowEnd': '2026-01-01',
    }), 422)
    assert sorted(error.details['fields']) == ['name', 'ownerId', 'purpose', 'scope', 'windowEnd']
    _raises(lambda: create_engagement(ctx, _user(ctx, 'usr_operator'), {
        'name': 'Valid name', 'command': 'id'}), 422)
    _raises(lambda: create_engagement(ctx, _user(ctx, 'usr_remediation'), {}), 403)


def test_an_engagement_may_start_with_an_empty_permitted_asset_list(store):
    ctx, _ = store
    engagement = create_engagement(ctx, _user(ctx, 'usr_operator'), {
        'name': 'Blank workspace',
        'purpose': 'Starting without any recorded permitted assets yet.',
        'ownerId': 'usr_operator',
        'scope': [],
        'windowStart': '2026-01-01T00:00:00+00:00',
        'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    assert engagement['scope'] == []
    doc = ctx.db['engagements'][engagement['id']]
    assert doc['entities'] == {}


def test_adding_a_target_records_it_as_a_permitted_asset(store):
    ctx, engagement_id = store
    doc_before = ctx.db['engagements'][engagement_id]
    result = add_assets(ctx, _user(ctx, 'usr_operator'), engagement_id, {'identifiers': ['203.0.113.50']})
    assert result['results'][0]['status'] == 'created'
    doc = ctx.db['engagements'][engagement_id]
    assert '203.0.113.50' in doc['meta']['scope']
    asset = doc['entities'][doc['keys']['asset|203.0.113.50']]
    assert asset['scopeEntry'] == '203.0.113.50'
    assert len(doc['meta']['scope']) == len(doc_before['meta']['scope']) + 1


def test_removing_a_target_deletes_its_subtree(store):
    ctx, engagement_id = store
    doc_before = ctx.db['engagements'][engagement_id]
    node_id = doc_before['nodeByEntity'][doc_before['keys']['asset|192.0.2.10']]
    before_entities = len(doc_before['entities'])
    orphan_asset_id = doc_before['keys']['asset|192.0.2.10']
    result = remove_asset(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id)
    doc = ctx.db['engagements'][engagement_id]
    assert result['removedNodeId'] == node_id
    assert 'asset|192.0.2.10' not in doc['keys']
    assert len(doc['entities']) < before_entities
    assert not any(item.get('assetId') == orphan_asset_id for item in doc['entities'].values())
    exported = json.loads(export_engagement(ctx, _user(ctx, 'usr_operator'), engagement_id, 'json')['body'])
    assert not any(item.get('assetId') == orphan_asset_id for item in exported['entities'])


def test_removing_a_target_leaves_shared_evidence_on_other_targets(store):
    ctx, engagement_id = store
    operator = _user(ctx, 'usr_operator')
    doc = ctx.db['engagements'][engagement_id]
    asset_a = doc['nodeByEntity'][doc['keys']['asset|192.0.2.10']]
    asset_b = doc['nodeByEntity'][doc['keys']['asset|192.0.2.20']]
    evidence_id = next(
        eid for eid, item in doc['entities'].items()
        if item['kind'] == 'evidence' and item['title'] == 'Index page excerpt')
    evidence_node = doc['nodeByEntity'][evidence_id]
    link_existing_evidence(ctx, operator, engagement_id, evidence_id,
                           {'nodeId': asset_b, 'relationship': 'describes'})
    remove_asset(ctx, operator, engagement_id, asset_a)
    doc = ctx.db['engagements'][engagement_id]
    assert doc['entities'].get(evidence_id) is not None
    assert asset_b in doc['nodes']
    still_linked = any(
        edge['sourceNodeId'] == evidence_node or edge['targetNodeId'] == evidence_node
        for edge in doc['edges'].values())
    assert still_linked


def test_valid_identifiers_become_roots_duplicates_reconcile_invalid_refused(store):
    ctx, engagement_id = store
    before = _totals(ctx, engagement_id)
    result = add_assets(ctx, _user(ctx, 'usr_operator'), engagement_id, {
        'identifiers': ['192.0.2.78', '192.0.2.10', '203.0.113.9', 'not valid!', 'NEW.example.test']})
    assert [item['status'] for item in result['results']] == \
        ['created', 'duplicate', 'created', 'rejected', 'created']
    doc = ctx.db['engagements'][engagement_id]
    assert result['results'][1]['nodeId'] == doc['nodeByEntity'][doc['keys']['asset|192.0.2.10']]
    assert result['results'][4]['identifier'] == 'new.example.test'
    assert _totals(ctx, engagement_id)['nodes'] == before['nodes'] + 3


# ---------------------------------------------------------------- importers and ingestion


def test_xml_reader_refuses_entity_declarations_and_unbalanced_documents():
    with pytest.raises(XmlError, match='entity'):
        parse_xml('<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')
    with pytest.raises(XmlError, match='Unbalanced'):
        parse_xml('<a><b></a>')
    assert parse_xml('<a x="1 &lt; 2"><b/></a>').children[0].attrs['x'] == '1 < 2'


def test_nmap_importer_open_ports_only_nse_as_observations_unsupported_reported():
    importer = next(item for item in IMPORTERS if item['id'] == 'nmap-xml')
    out = importer['parse'](_fixture('nmap-192.0.2.20.xml'), '2026-12-01T00:00:00Z')
    assert out['format']['toolVersion'] == '7.95'
    assert [record['port'] for record in out['records']
            if record['type'] == 'service' and record['asset'] == '192.0.2.20'] == [22, 5432, 8080]
    assert not [record for record in out['records'] if record['type'] == 'finding'], \
        'script output never becomes a finding automatically'
    assert any(record['type'] == 'observation' and record['obsKind'] == 'nse:http-title'
               and '<b>' in record['value']['output'] for record in out['records']), \
        'markup in tool output is kept as plain text'
    assert any('2 closed or filtered' in warning for warning in out['warnings'])
    assert any('OS detection' in item['record'] for item in out['unsupported'])


def test_ffuf_importer_never_imports_the_commandline_field():
    importer = next(item for item in IMPORTERS if item['id'] == 'ffuf-json')
    out = importer['parse'](_fixture('ffuf-192.0.2.10-http.json'), '2026-12-01T00:00:00Z')
    assert len([record for record in out['records'] if record['type'] == 'endpoint']) == 7
    assert 'commandline' not in json.dumps(out['records'])
    assert 'SECRET' not in json.dumps(out['records'])
    assert any('commandline' in warning for warning in out['warnings'])


def test_import_new_results_add_linked_entities_including_hosts_beyond_permitted_assets(store):
    ctx, engagement_id = store
    before = _totals(ctx, engagement_id)
    job = _import(ctx, engagement_id, 'nmap-192.0.2.20.xml')
    assert job['status'] == 'complete'
    assert job['partial'] is True
    doc = ctx.db['engagements'][engagement_id]
    assert 'asset|203.0.113.50' in doc['keys'], 'hosts from an import are added even when not listed as permitted assets'
    assert job['committedRevision'] == before['revision'] + 1, \
        'one atomic revision for the whole change set'
    asset = doc['entities'][doc['keys']['asset|192.0.2.20']]
    services = [item for item in _entities(ctx, engagement_id, 'service')
                if item['assetId'] == asset['id']]
    assert len(services) == 3
    artifact = next(item for item in _entities(ctx, engagement_id, 'evidence')
                    if item.get('importId') == job['id'] and item['title'].startswith('Import artifact'))
    assert artifact['contentHash'] == job['artifactHash'], \
        'the original artifact is preserved with its hash'


def test_import_repeating_the_same_artifact_is_idempotent(store):
    ctx, engagement_id = store
    _import(ctx, engagement_id, 'nmap-192.0.2.20.xml')
    before = _totals(ctx, engagement_id)
    again = _import(ctx, engagement_id, 'nmap-192.0.2.20.xml')
    assert again['status'] == 'complete'
    assert again['duplicateOf']
    assert (again['counts']['add'], again['counts']['update']) == (0, 0)
    assert again['committedRevision'] is None
    assert _totals(ctx, engagement_id) == before


def test_import_a_malformed_artifact_fails_and_leaves_the_committed_state_untouched(store):
    ctx, engagement_id = store
    before = _totals(ctx, engagement_id)
    snapshot = json.dumps(ctx.db['engagements'][engagement_id]['entities'], sort_keys=True)
    job = _import(ctx, engagement_id, 'malformed.fixture.json')
    assert job['status'] == 'failed'
    assert job['error']['code'] == 'invalid_format'
    assert _totals(ctx, engagement_id) == before
    assert json.dumps(ctx.db['engagements'][engagement_id]['entities'], sort_keys=True) == snapshot
    binary = run_import_sync(ctx, _user(ctx, 'usr_operator'), engagement_id, None, 'x.bin',
                             'abc\u0000def')
    assert binary['error']['code'] == 'invalid_format'
    _raises(lambda: run_import_sync(ctx, _user(ctx, 'usr_operator'), engagement_id, None,
                                    'big.json', 'x' * (2 * 1024 * 1024 + 1)), 413)


def test_import_conflicting_values_are_surfaced_not_silently_applied(store):
    ctx, engagement_id = store
    service = next(item for item in _entities(ctx, engagement_id, 'service')
                   if item['port'] == 22 and item['version'] == '9.6p1')
    preview = _import(ctx, engagement_id, 'conflict-192.0.2.10.fixture.json', commit_changes=False)
    assert preview['status'] == 'awaiting-review'
    # The service and the technology record each disagree about the version.
    assert sorted(item['field'] for item in preview['conflicts']) == ['severity', 'version']
    doc = ctx.db['engagements'][engagement_id]
    assert doc['entities'][service['id']]['version'] == '9.6p1', 'a preview changes nothing'
    kept = _import(ctx, engagement_id, 'conflict-192.0.2.10.fixture.json')
    assert kept["counts"]["conflict"] == 2
    doc = ctx.db['engagements'][engagement_id]
    assert doc['entities'][service['id']]['version'] == '9.6p1', \
        'default resolution keeps the current summary'
    observed = [item for item in _entities(ctx, engagement_id, 'observation')
                if item.get('subjectId') == service['id'] and item['obsKind'] == 'service-detection']
    assert sorted(item['value']['version'] for item in observed) == ['8.9p1', '9.6p1'], \
        'both source observations are retained'
    conflict_id = next(item['id'] for item in preview['conflicts'] if '22/TCP' in item['label'])
    _import(ctx, engagement_id, 'conflict-192.0.2.10.fixture.json',
            resolutions={conflict_id: 'incoming'})
    assert ctx.db['engagements'][engagement_id]['entities'][service['id']]['version'] == '8.9p1'
    web = _by_title(ctx, engagement_id, 'finding', 'Web server version')
    assert web['severity'] == 'high', \
        "an import never overrides a finding's severity without an explicit choice"


# ---------------------------------------------------------------- graph consistency


def test_edges_schema_violations_and_duplicates_are_rejected_or_reconciled(store):
    ctx, engagement_id = store
    finding = _by_title(ctx, engagement_id, 'finding', 'Web server version')
    evidence = _by_title(ctx, engagement_id, 'evidence', 'HTTP response headers')
    doc = ctx.db['engagements'][engagement_id]
    finding_node = doc['nodeByEntity'][finding['id']]
    evidence_node = doc['nodeByEntity'][evidence['id']]
    operator = _user(ctx, 'usr_operator')
    _raises(lambda: add_edge(ctx, operator, engagement_id, {
        'sourceNodeId': finding_node, 'targetNodeId': evidence_node, 'relationship': 'supports'}), 422)
    _raises(lambda: add_edge(ctx, operator, engagement_id, {
        'sourceNodeId': evidence_node, 'targetNodeId': finding_node, 'relationship': 'runs-against'}), 422)
    _raises(lambda: add_edge(ctx, operator, engagement_id, {
        'sourceNodeId': evidence_node, 'targetNodeId': evidence_node, 'relationship': 'supports'}), 422)
    before = _totals(ctx, engagement_id)
    duplicate = add_edge(ctx, operator, engagement_id, {
        'sourceNodeId': evidence_node, 'targetNodeId': finding_node, 'relationship': 'supports'})
    assert duplicate['created'] is False
    assert _totals(ctx, engagement_id)['edges'] == before['edges']


def test_identifiers_never_encode_mutable_state(store):
    ctx, engagement_id = store
    for entity in ctx.db['engagements'][engagement_id]['entities'].values():
        prefix, _, suffix = entity['id'].partition('_')
        assert prefix.islower() and suffix.isalnum() and suffix.islower()
    finding = _by_title(ctx, engagement_id, 'finding', 'SSH service')
    update_finding(ctx, _user(ctx, 'usr_operator'), engagement_id, finding['id'], {
        'severity': 'low', 'severityRationale': 'Compensating control documented.',
        'expectedRevision': finding['revision']})
    assert finding['id'] in ctx.db['engagements'][engagement_id]['entities'], \
        'the id is unchanged after a severity edit'


# ---------------------------------------------------------------- findings lifecycle


def test_validation_confirmation_needs_evidence_or_a_reviewer_and_stale_revisions_conflict(store):
    ctx, engagement_id = store
    finding = _by_title(ctx, engagement_id, 'finding', 'SSH service')
    operator = _user(ctx, 'usr_operator')
    _raises(lambda: review_finding(ctx, operator, engagement_id, finding['id'], {
        'validation': 'confirmed', 'rationale': 'Looks right to me, confirming.',
        'expectedRevision': finding['revision']}), 422)
    _raises(lambda: review_finding(ctx, operator, engagement_id, finding['id'], {
        'validation': 'potential', 'rationale': 'short',
        'expectedRevision': finding['revision']}), 422)
    _raises(lambda: review_finding(ctx, operator, engagement_id, finding['id'], {
        'validation': 'potential', 'rationale': 'Advertised methods include password.',
        'expectedRevision': finding['revision'] - 1}), 409, 'conflict')
    _raises(lambda: review_finding(ctx, _user(ctx, 'usr_remediation'), engagement_id, finding['id'], {
        'validation': 'potential', 'rationale': 'Not my call to make here.',
        'expectedRevision': finding['revision']}), 403)
    decided = review_finding(ctx, _user(ctx, 'usr_reviewer'), engagement_id, finding['id'], {
        'validation': 'confirmed', 'rationale': 'Confirmed with the system owner by phone; see note.',
        'expectedRevision': finding['revision']})
    assert decided['validation'] == 'confirmed'
    assert decided['severity'] == finding['severity'], 'validation does not touch severity'
    entry = [item for item in ctx.db['engagements'][engagement_id]['history']
             if item.get('entityId') == finding['id'] and item['action'] == 'finding.review'][-1]
    assert entry['actorName'] == 'Noor Haddad'
    assert entry['details']['decidedByRole'] == 'reviewer'


def test_dispositions_accepted_risk_needs_owner_and_approver_and_false_positive_stays_distinct(store):
    ctx, engagement_id = store
    finding = _by_title(ctx, engagement_id, 'finding', 'SSH service')
    reviewer = _user(ctx, 'usr_reviewer')
    _raises(lambda: review_finding(ctx, reviewer, engagement_id, finding['id'], {
        'validation': 'confirmed', 'disposition': 'accepted-risk',
        'rationale': 'Risk accepted for this quarter.', 'expectedRevision': finding['revision']}), 422)
    accepted = review_finding(ctx, reviewer, engagement_id, finding['id'], {
        'validation': 'confirmed', 'disposition': 'accepted-risk',
        'rationale': 'Risk accepted for this quarter.', 'expectedRevision': finding['revision'],
        'dispositionDetail': {'owner': 'Platform team', 'approver': 'CISO office',
                              'expiry': '2027-03-31',
                              'compensatingControls': 'Source address allow-list.'}})
    assert accepted['disposition'] == 'accepted-risk'
    assert accepted['dispositionDetail']['approver'] == 'CISO office'
    false_positive = review_finding(ctx, reviewer, engagement_id, finding['id'], {
        'validation': 'not-supported', 'disposition': 'false-positive',
        'rationale': 'Password authentication is disabled in the running configuration.',
        'expectedRevision': accepted['revision']})
    assert false_positive['disposition'] == 'false-positive'
    assert false_positive['dispositionDetail'] is None


def test_remediation_resolving_needs_an_outcome_and_a_verified_retest_needs_evidence(store):
    ctx, engagement_id = store
    finding = _by_title(ctx, engagement_id, 'finding', 'Web server version')
    operator = _user(ctx, 'usr_operator')
    assigned = assign_remediation(ctx, operator, engagement_id, finding['id'], {
        'recommendation': 'Upgrade to the maintained release.', 'owner': 'Platform team',
        'dueDate': '2027-01-15'})
    remediation = assigned['remediation']
    assert remediation['status'] == 'assigned'
    _raises(lambda: update_remediation(ctx, operator, engagement_id, remediation['id'], {
        'status': 'resolved', 'expectedRevision': 1}), 422)
    _raises(lambda: update_remediation(ctx, operator, engagement_id, remediation['id'], {
        'status': 'resolved', 'outcome': 'Upgraded.', 'verification': 'verified-retest',
        'expectedRevision': 1}), 422)
    assert ctx.db['engagements'][engagement_id]['entities'][remediation['id']]['status'] == 'assigned', \
        'a refused update commits nothing'
    claimed = update_remediation(ctx, operator, engagement_id, remediation['id'], {
        'status': 'resolved', 'outcome': 'Upgraded to the maintained release.',
        'expectedRevision': 1})
    assert claimed['verification'] == 'claimed', 'a claimed fix is not a verified retest'
    add_evidence(ctx, operator, engagement_id, {
        'title': 'Retest banner', 'contentText': 'Server: nginx/1.26.2',
        'source': 'Operator retest (synthetic)', 'links': [
            {'nodeId': assigned['nodeId'], 'relationship': 'verified-by'}]})
    verified = update_remediation(ctx, operator, engagement_id, remediation['id'], {
        'verification': 'verified-retest', 'expectedRevision': claimed['revision']})
    assert verified['verification'] == 'verified-retest'


# ---------------------------------------------------------------- evidence


def test_evidence_originals_immutable_derivatives_separate_and_access_follows_role(store):
    ctx, engagement_id = store
    evidence = _by_title(ctx, engagement_id, 'evidence', 'HTTP response headers')
    operator = _user(ctx, 'usr_operator')
    original = read_evidence_content(ctx, operator, engagement_id, evidence['id'], 'original')
    assert 'SYNTHETIC-SESSION-TOKEN-0000' in original['content']
    assert '<script>' in original['content'], 'hostile markup is stored and returned as plain text'
    _raises(lambda: read_evidence_content(ctx, _user(ctx, 'usr_remediation'), engagement_id,
                                          evidence['id'], 'original'), 403)
    _raises(lambda: read_evidence_content(ctx, _user(ctx, 'usr_remediation'), engagement_id,
                                          evidence['id']), 403)
    _raises(lambda: update_evidence(ctx, operator, engagement_id, evidence['id'], {
        'reviewState': 'approved', 'expectedRevision': evidence['revision']}), 403)
    _raises(lambda: update_evidence(ctx, _user(ctx, 'usr_reviewer'), engagement_id, evidence['id'], {
        'redactionState': 'redacted', 'maskTerms': ['not present anywhere'],
        'expectedRevision': evidence['revision']}), 422)
    redacted = update_evidence(ctx, _user(ctx, 'usr_reviewer'), engagement_id, evidence['id'], {
        'redactionState': 'redacted', 'maskTerms': ['SYNTHETIC-SESSION-TOKEN-0000'],
        'expectedRevision': evidence['revision']})
    assert redacted['contentHash'] == evidence['contentHash'], 'the original hash is unchanged'
    assert redacted['redaction']['derivativeHash'] != evidence['contentHash']
    derivative = read_evidence_content(ctx, _user(ctx, 'usr_remediation'), engagement_id, evidence['id'])
    assert derivative['variant'] == 'redacted'
    assert 'SYNTHETIC-SESSION-TOKEN-0000' not in derivative['content']
    assert 'SYNTHETIC-SESSION-TOKEN-0000' in read_evidence_content(
        ctx, operator, engagement_id, evidence['id'], 'original')['content']
    unsafe = add_evidence(ctx, operator, engagement_id, {
        'title': 'Odd name', 'filename': '../../etc/<x>.sh', 'mediaType': 'text/html',
        'contentText': '<b>x</b>', 'source': 'test'})
    assert unsafe['evidence']['filename'] == '_x_.sh'
    assert unsafe['evidence']['mediaType'] == 'application/octet-stream', \
        'HTML is never stored as a renderable type'


# ---------------------------------------------------------------- reporting

_ALL_OPTIONS = {'templateId': 'technical-assessment', 'title': 'Test report', 'scope': {'mode': 'all'}}


def _options(overrides=None):
    """Returns report options merged with overrides."""
    merged = dict(_ALL_OPTIONS)
    merged.update(overrides or {})
    return merged


def _snapshot(ctx, engagement_id, overrides=None):
    """Builds a report snapshot without going through the lifecycle."""
    doc = ctx.db['engagements'][engagement_id]
    template, options = validate_options(doc, _options(overrides))
    return build_snapshot(doc, _user(ctx, 'usr_operator'), options, template, 'rep_test',
                          now='2026-12-22T12:00:00.000Z', correlation_id='cor_test')


def test_report_template_catalog_is_closed_and_options_are_validated(store):
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    assert [item['id'] for item in TEMPLATES] == [
        'technical-assessment', 'remediation-plan', 'executive-summary', 'single-finding',
        'assessment-report']
    _raises(lambda: validate_options(doc, _options({'templateId': 'custom-script'})), 422)
    _raises(lambda: validate_options(doc, _options({'severities': []})), 422)
    _raises(lambda: validate_options(doc, _options({'templateId': 'single-finding'})), 422)
    _raises(lambda: validate_options(doc, _options({'expression': '1+1'})), 422)


def test_report_figures_are_deterministic_traceable_and_list_what_is_excluded(store):
    ctx, engagement_id = store
    from engage.report_model import compute_security_summary
    first = _snapshot(ctx, engagement_id)
    second = _snapshot(ctx, engagement_id)
    assert first['generationMetadata']['snapshotHash'] == second['generationMetadata']['snapshotHash']
    assert first['engagementRevision'] == ctx.db['engagements'][engagement_id]['meta']['revision']
    assert len(first['findings']) == len(_entities(ctx, engagement_id, 'finding'))
    assert first['deterministicSummary'] == compute_security_summary(
        first['findings'], first['createdAt']), \
        "stored summary equals a recomputation from the snapshot's own findings"
    assert sum(first['deterministicSummary']['bySeverity'].values()) == len(first['findings'])
    filtered = _snapshot(ctx, engagement_id, {'severities': ['critical', 'high']})
    assert all(item['severity'] in ('critical', 'high') for item in filtered['findings'])
    assert any(item['what'] == 'Findings' and 'Severity not included' in item['reason']
               for item in filtered['exclusions'])
    excluded = next(item for item in filtered['exclusions'] if 'Severity' in item['reason'])
    assert excluded['count'] == len(first['findings']) - len(filtered['findings'])
    assert 'portal.example.test' in first['assessmentCoverage']['assetsWithoutObservations'], \
        'unobserved assets are reported as unknown coverage'


def test_report_evidence_appears_only_when_approved_and_derivatives_replace_originals(store):
    ctx, engagement_id = store
    evidence = _by_title(ctx, engagement_id, 'evidence', 'HTTP response headers')
    snapshot = _snapshot(ctx, engagement_id)
    headers = next(item for item in snapshot['evidenceReferences']
                   if item['title'].startswith('HTTP response headers'))
    assert headers['excerpt'] is None, 'unreviewed evidence is withheld'
    assert 'approved' in headers['withheldReason']
    # Approve first: a derivative cannot be produced from an artifact after release, so the
    # reviewer's redaction is part of the same decision.
    update_evidence(ctx, _user(ctx, 'usr_reviewer'), engagement_id, evidence['id'], {
        'redactionState': 'redacted', 'maskTerms': ['SYNTHETIC-SESSION-TOKEN-0000'],
        'redactionNote': 'Contains a session cookie value.', 'expectedRevision': evidence['revision']})
    still_withheld = next(item for item in _snapshot(ctx, engagement_id)['evidenceReferences']
                          if item['id'] == evidence['id'])
    assert still_withheld['excerpt'] is None, 'a redacted derivative is not released until approved'
    assert 'approved' in still_withheld['withheldReason']
    approved_evidence = update_evidence(ctx, _user(ctx, 'usr_reviewer'), engagement_id, evidence['id'], {
        'reviewState': 'approved',
        'expectedRevision': ctx.db['engagements'][engagement_id]['entities'][evidence['id']]['revision']})
    approved = next(item for item in _snapshot(ctx, engagement_id)['evidenceReferences']
                    if item['id'] == evidence['id'])
    assert approved['representation'] == 'redacted-derivative'
    assert 'SYNTHETIC-SESSION-TOKEN-0000' not in approved['excerpt']
    assert approved['contentHash'] == approved_evidence['contentHash'], \
        'the reference still identifies the original by hash'
    metadata_only = _snapshot(ctx, engagement_id, {'redaction': 'metadata-only'})
    assert all(item['excerpt'] is None for item in metadata_only['evidenceReferences'])
    assert 'SYNTHETIC-SESSION-TOKEN-0000' not in json.dumps(_snapshot(ctx, engagement_id)), \
        'the secret never enters a snapshot'


def test_report_an_empty_scope_is_reported_as_empty_never_padded(store):
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    lonely = doc['entities'][doc['keys']['asset|192.0.2.77']]
    snapshot = _snapshot(ctx, engagement_id, {
        'scope': {'mode': 'selected', 'assetIds': [lonely['id']], 'findingIds': []}})
    assert snapshot['findings'] == []
    assert snapshot['deterministicSummary']['findingCount'] == 0
    assert snapshot['deterministicSummary']['onTimeRemediation']['rate'] is None
    assert any(item['what'] == 'Findings' and 'scope' in item['reason']
               for item in snapshot['exclusions'])


def test_csv_export_neutralizes_spreadsheet_formulas():
    csv = findings_csv([{
        'id': 'f', 'title': '=HYPERLINK("http://x")', 'severity': 'low', 'validation': 'potential',
        'disposition': 'active', 'remediationStatus': 'open', 'verification': 'unverified',
        'assetIdentifier': '+1', 'affected': '@a', 'cve': [], 'cwe': [], 'firstSeen': '',
        'lastSeen': '', 'owner': '-x', 'dueDate': None, 'fixedDate': None}])
    row = csv.split('\r\n')[1]
    assert '"\'=HYPERLINK(""http://x"")"' in row
    assert "'+1" in row and "'@a" in row and "'-x" in row


def test_clearing_a_due_date_clears_it_but_omitting_it_keeps_it(store):
    """`null` means remove the deadline; an absent key means leave it alone."""
    ctx, engagement_id = store
    finding = _by_title(ctx, engagement_id, 'finding', 'Web server version')
    operator = _user(ctx, 'usr_operator')
    assigned = assign_remediation(ctx, operator, engagement_id, finding['id'], {
        'recommendation': 'Upgrade to the maintained release.', 'owner': 'Platform team',
        'dueDate': '2027-01-15'})
    remediation = assigned['remediation']
    assert remediation['dueDate']

    cleared = update_remediation(ctx, operator, engagement_id, remediation['id'], {
        'dueDate': None, 'expectedRevision': remediation['revision']})
    assert cleared['dueDate'] is None, 'clearing a due date must clear it'

    # The linked finding reflects the cleared deadline rather than the old one.
    linked = next(item for item in _entities(ctx, engagement_id, 'finding')
                  if item['id'] == finding['id'])
    assert linked['dueDate'] is None

    redated = update_remediation(ctx, operator, engagement_id, remediation['id'], {
        'dueDate': '2027-02-01', 'expectedRevision': cleared['revision']})
    assert redated['dueDate'] is not None
    assert redated['dueDate'] != cleared['dueDate']

    # An update that does not mention the field must not disturb it.
    renamed = update_remediation(ctx, operator, engagement_id, remediation['id'], {
        'owner': 'Security operations', 'expectedRevision': redated['revision']})
    assert renamed['dueDate'] == redated['dueDate'], 'omitting the field must keep the deadline'


def test_a_scoped_report_excludes_evidence_that_belongs_to_another_asset(store):
    """Evidence has no assetId, so its scope comes from what it relates to.

    A report scoped to one asset must not publish another asset's evidence title or remediation
    text through its graph labels.
    """
    from engage.evidence import add_evidence

    ctx, engagement_id = store
    operator = _user(ctx, 'usr_operator')
    doc = ctx.db['engagements'][engagement_id]
    assets = [entity for entity in doc['entities'].values() if entity['kind'] == 'asset']
    first, second = assets[0], assets[1]
    # Give the second asset a service of its own, so evidence can attach to it alone.
    run_import_sync(ctx, operator, engagement_id, None, 'second-asset.json', json.dumps({
        'format': 'vulnmapai-fixture', 'version': 1, 'tool': 'test',
        'records': [{'type': 'service', 'asset': second['identifier'], 'port': 22,
                     'transport': 'tcp', 'name': 'ssh', 'product': 'OpenSSH', 'version': '9.6p1',
                     'confidence': 'high', 'observedAt': '2026-01-01T00:00:00+00:00'}]}))
    doc = ctx.db['engagements'][engagement_id]
    other_service = next(node for node in doc['nodes'].values()
                         if doc['entities'][node['entityId']].get('assetId') == second['id'])
    add_evidence(ctx, operator, engagement_id, {
        'title': 'EVIDENCE-ONLY-FOR-SECOND-ASSET', 'source': 'test',
        'contentText': 'applies to the excluded asset only',
        'links': [{'nodeId': other_service['id'], 'relationship': 'describes'}]})

    doc = ctx.db['engagements'][engagement_id]
    template, options = validate_options(doc, {
        'templateId': 'technical-assessment', 'title': 'Scoped to one asset',
        'scope': {'mode': 'selected', 'assetIds': [first['id']]}, 'include': {'graph': True}})
    snapshot = build_snapshot(
        doc, operator, options, template, 'rep_scoped',
        graph_view={'positions': {node['id']: {'x': 1, 'y': 1} for node in doc['nodes'].values()}},
        now='2026-12-22T12:00:00.000Z', correlation_id='cor_scoped')

    assert snapshot['scope']['includedAssets'] == [first['identifier']]
    labels = json.dumps(snapshot.get('graphSnapshotReference') or {})
    assert 'EVIDENCE-ONLY-FOR-SECOND-ASSET' not in labels, \
        'evidence linked only to an excluded asset must not reach a scoped report'
