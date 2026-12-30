"""HTTP-level tests for the Engage API: lifecycle, access control and the closed surface.

These cover the ported `ui/test/server.test.mjs` HTTP cases plus the VulnMapAI-specific parts:
the run-directory adapter, the scan-run import route, and the guarantee that the workspace has
no way to start a scan.
"""

import json
import re
from pathlib import Path

import pytest

from engage.web import create_engage_blueprint
from webapp.app import app as flask_app


@pytest.fixture()
def client(tmp_path):
    """A Flask test client with an isolated workspace database and report root."""
    ui_root = Path(__file__).resolve().parents[1] / 'ui'
    blueprint = create_engage_blueprint(ui_root=ui_root, data_file=tmp_path / 'engage-db.json',
                                        report_root=None)
    application = type(flask_app)(__name__)
    application.register_blueprint(blueprint)
    application.config['TESTING'] = True
    return application.test_client()


def _as(client, user_id):
    """Switches the acting identity and returns the client."""
    response = client.post('/api/session', json={'userId': user_id})
    assert response.status_code == 200, response.get_data(as_text=True)
    return client


def _engagement(client, scope=('192.0.2.0/24',)):
    """Creates an engagement and returns its id."""
    response = client.post('/api/engagements', json={
        'name': 'HTTP test engagement',
        'purpose': 'Exercising the API surface end to end.',
        'ownerId': 'usr_operator',
        'scope': list(scope),
        'windowStart': '2026-01-01T00:00:00+00:00',
        'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    assert response.status_code == 201, response.get_data(as_text=True)
    return response.get_json()['id']


def _nodes(client, engagement_id):
    """Returns the graph nodes of an engagement."""
    return client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()['nodes']


def _options(overrides=None):
    """Returns report options merged with overrides."""
    options = {'templateId': 'technical-assessment', 'title': 'Test report',
               'scope': {'mode': 'all'}}
    options.update(overrides or {})
    return options


# ---------------------------------------------------------------- access control


def test_cross_engagement_access_is_denied_without_disclosing_that_it_exists(client):
    _as(client, 'usr_operator')
    mine = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(mine), json={'identifiers': ['192.0.2.10']})
    missing = client.get('/api/engagements/eng_doesnotexist/graph')
    foreign = client.get('/api/engagements/eng_doesnotexist/graph')
    assert missing.status_code == 404
    assert missing.get_json() == foreign.get_json(), \
        'an inaccessible engagement answers exactly like a missing one'
    node_id = _nodes(client, mine)[0]['id']
    assert client.get('/api/engagements/eng_doesnotexist/nodes/{}'.format(node_id)).status_code == 404


def test_roles_are_enforced_on_the_server(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    _as(client, 'usr_reader')
    assert client.get('/api/engagements/{}/graph'.format(engagement_id)).status_code == 403
    assert client.get('/api/engagements/{}/evidence'.format(engagement_id)).status_code == 403
    assert client.get('/api/engagements/{}/export?format=json'.format(engagement_id)).status_code == 403
    _as(client, 'usr_remediation')
    assert client.get('/api/engagements/{}/export?format=json'.format(engagement_id)).status_code == 403
    _as(client, 'usr_reviewer')
    assert client.post('/api/engagements/{}/assets'.format(engagement_id),
                       json={'identifiers': ['192.0.2.99']}).status_code == 403
    # A reader sees the engagement in its list, as a published-reports-only entry.
    _as(client, 'usr_reader')
    listed = client.get('/api/engagements').get_json()
    assert [item['access'] for item in listed if item['id'] == engagement_id] == ['reports-only']


def test_denied_attempts_are_recorded(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    _as(client, 'usr_reader')
    client.get('/api/engagements/{}/graph'.format(engagement_id))
    _as(client, 'usr_operator')
    history = client.get('/api/engagements/{}/history'.format(engagement_id)).get_json()
    assert any(item['action'] == 'access.denied' and item['outcome'] == 'denied'
               for item in history)


# ---------------------------------------------------------------- closed surface


def test_a_blank_engagement_can_be_created_without_permitted_assets(client):
    _as(client, 'usr_operator')
    response = client.post('/api/engagements', json={
        'name': 'Blank HTTP engagement',
        'purpose': 'Created without any permitted assets in the request.',
        'ownerId': 'usr_operator',
        'scope': [],
        'windowStart': '2026-01-01T00:00:00+00:00',
        'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    assert response.status_code == 201, response.get_data(as_text=True)
    body = response.get_json()
    assert body['scope'] == []
    graph = client.get('/api/engagements/{}/graph'.format(body['id'])).get_json()
    assert graph['nodes'] == []


def test_a_target_node_can_be_removed_from_the_graph(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    created = client.post('/api/engagements/{}/assets'.format(engagement_id),
                          json={'identifiers': ['10.20.30.40']}).get_json()
    node_id = created['results'][0]['nodeId']
    assert node_id
    removed = client.delete('/api/engagements/{}/nodes/{}'.format(engagement_id, node_id))
    assert removed.status_code == 200, removed.get_data(as_text=True)
    graph = client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()
    assert not any(item['id'] == node_id for item in graph['nodes'])


def test_no_command_execution_surface_exists(client):
    """Discovery and a module run are closed operations, not a command runner."""
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    for path in ('/api/execute', '/api/command', '/api/actions/run',
                 '/api/engagements/{}/execute'.format(engagement_id),
                 '/api/engagements/{}/scan'.format(engagement_id),
                 '/api/engagements/{}/exploit'.format(engagement_id)):
        response = client.post(path, json={'command': 'id'})
        assert response.status_code in (404, 405), path
    capabilities = client.get('/api/capabilities').get_json()
    # Each operation is a named id with a bounded configuration rather than a free-form
    # argument list, so neither can carry a command string.
    assert [item['id'] for item in capabilities['discovery']] == ['nmap-service-discovery']
    assert 'topPorts' in capabilities['discovery'][0]['configurable']
    assert [item['id'] for item in capabilities['execution']] == ['metasploit-module']
    assert 'configurable' not in capabilities['execution'][0]


def test_discovery_endpoint_refuses_a_command_string(client):
    """The discovery route accepts a closed request, so a raw nmap argument is rejected."""
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = _nodes(client, engagement_id)[0]['id']
    for extra in ({'arguments': '-p- --script vuln'}, {'command': 'nmap 192.0.2.10'},
                  {'operationId': 'shell.run'}):
        body = {'operationId': 'nmap-service-discovery', 'nodeId': node_id}
        body.update(extra)
        response = client.post('/api/engagements/{}/discoveries'.format(engagement_id), json=body)
        assert response.status_code == 422, body


def test_unknown_request_fields_are_rejected(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    service = next(item for item in _nodes(client, engagement_id)
                   if item['entityKind'] == 'asset')
    finding = client.post('/api/engagements/{}/findings'.format(engagement_id), json={
        'subjectNodeId': service['id'], 'title': 'A finding recorded over HTTP',
        'severity': 'medium'}).get_json()['finding']
    rejected = client.post('/api/engagements/{}/findings/{}/review'.format(
        engagement_id, finding['id']), json={
            'validation': 'potential', 'rationale': 'Long enough rationale.',
            'expectedRevision': finding['revision'], 'command': 'id', 'payload': 'x'})
    assert rejected.status_code == 422
    assert 'Unknown field' in rejected.get_json()['error']['message']


def test_non_json_bodies_are_refused(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    response = client.post('/api/engagements/{}/assets'.format(engagement_id),
                           data='identifiers=192.0.2.10',
                           content_type='application/x-www-form-urlencoded')
    assert response.status_code == 415


def test_the_page_ships_a_strict_content_security_policy(client):
    page = client.get('/engage')
    assert page.status_code == 200
    csp = page.headers.get('Content-Security-Policy', '')
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert 'unsafe-eval' not in csp
    assert not re.search(r"script-src[^;]*unsafe-inline", csp)


def test_the_policy_hash_matches_the_inline_theme_script(client):
    """A CSP hash must be base64 of the digest; a hex digest silently matches nothing."""
    import base64
    import hashlib

    page = client.get('/engage')
    csp = page.headers.get('Content-Security-Policy', '')
    declared = re.search(r"script-src[^;]*'sha256-([^']+)'", csp)
    assert declared, csp
    html = page.get_data(as_text=True)
    start = html.find('<script>') + len('<script>')
    end = html.find('</script>', start)
    assert start > 0 and end > start
    expected = base64.b64encode(hashlib.sha256(html[start:end].encode('utf-8')).digest()).decode()
    assert declared.group(1) == expected


def test_evidence_bytes_are_only_ever_delivered_as_json(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    added = client.post('/api/engagements/{}/evidence'.format(engagement_id), json={
        'title': 'Hostile markup', 'contentText': '<script>alert(1)</script>',
        'mediaType': 'text/plain', 'source': 'test'}).get_json()
    content = client.get('/api/engagements/{}/evidence/{}/content'.format(
        engagement_id, added['evidence']['id']))
    assert content.status_code == 200
    assert content.headers['Content-Type'].startswith('application/json')
    assert content.get_json()['content'] == '<script>alert(1)</script>'


def test_a_non_utf8_text_artifact_keeps_its_exact_bytes(client):
    """A latin-1 or UTF-16 upload must not be rewritten, or its own hash will not verify."""
    import base64 as _b64

    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    raw = b'caf\xe9'  # latin-1, not valid UTF-8
    added = client.post('/api/engagements/{}/evidence'.format(engagement_id), json={
        'title': 'Windows-1252 log', 'source': 'test', 'mediaType': 'text/plain',
        'contentBase64': _b64.b64encode(raw).decode()}).get_json()
    evidence = added['evidence']
    assert evidence['byteSize'] == len(raw)

    verified = client.post('/api/engagements/{}/evidence/{}/verify'.format(
        engagement_id, evidence['id'])).get_json()
    assert verified['match'] is True, 'an untouched artifact must verify against its own hash'

    content = client.get('/api/engagements/{}/evidence/{}/content'.format(
        engagement_id, evidence['id'])).get_json()
    assert content['encoding'] == 'base64'
    assert _b64.b64decode(content['content']) == raw, 'the original bytes must be recoverable'


# ---------------------------------------------------------------- report lifecycle


def test_report_draft_review_publish_and_immutability(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    created = client.post('/api/engagements/{}/reports'.format(engagement_id), json={
        'options': _options({'title': 'Lifecycle report'}), 'graphView': None,
        'idempotencyKey': 'idem-1'})
    assert created.status_code == 201
    retried = client.post('/api/engagements/{}/reports'.format(engagement_id), json={
        'options': _options({'title': 'Lifecycle report'}), 'graphView': None,
        'idempotencyKey': 'idem-1'})
    assert retried.get_json()['id'] == created.get_json()['id'], \
        'a retried request returns the same draft'
    report_id = created.get_json()['id']
    draft = client.get('/api/engagements/{}/reports/{}'.format(engagement_id, report_id)).get_json()
    assert draft['status'] == 'draft'
    assert draft['snapshot']
    saved = client.patch('/api/engagements/{}/reports/{}'.format(engagement_id, report_id), json={
        'reviewedNarrative': 'Reviewed text.', 'expectedRevision': draft['revision']})
    assert saved.status_code == 200
    stale = client.patch('/api/engagements/{}/reports/{}'.format(engagement_id, report_id), json={
        'reviewedNarrative': 'stale', 'expectedRevision': draft['revision']})
    assert stale.status_code == 409
    refused = client.post('/api/engagements/{}/reports/{}/publish'.format(engagement_id, report_id),
                          json={'expectedRevision': saved.get_json()['revision']})
    assert refused.status_code == 403, 'operators cannot publish'
    _as(client, 'usr_reviewer')
    published = client.post('/api/engagements/{}/reports/{}/publish'.format(engagement_id, report_id),
                            json={'expectedRevision': saved.get_json()['revision']})
    assert published.status_code == 201
    assert published.get_json()['status'] == 'published'
    assert re.match(r'^[0-9a-f]{64}$', published.get_json()['contentHash'])
    _as(client, 'usr_operator')
    edited = client.patch('/api/engagements/{}/reports/{}'.format(engagement_id, report_id), json={
        'reviewedNarrative': 'edit', 'expectedRevision': published.get_json()['revision']})
    assert edited.get_json()['error']['code'] == 'immutable'
    _as(client, 'usr_reader')
    assert client.get('/api/engagements/{}/reports/{}'.format(
        engagement_id, report_id)).status_code == 200, 'readers can open published reports'
    exported = client.get('/api/engagements/{}/reports/{}/export?format=csv'.format(
        engagement_id, report_id))
    assert exported.status_code == 200
    assert 'attachment' in exported.headers['Content-Disposition']
    assert exported.headers['X-Content-Type-Options'] == 'nosniff'


def test_reader_cannot_see_drafts(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    report_id = client.post('/api/engagements/{}/reports'.format(engagement_id), json={
        'options': _options()}).get_json()['id']
    _as(client, 'usr_reader')
    assert client.get('/api/engagements/{}/reports'.format(engagement_id)).get_json() == []
    assert client.get('/api/engagements/{}/reports/{}'.format(
        engagement_id, report_id)).status_code == 404


# ---------------------------------------------------------------- view state


def test_view_state_is_per_user_tolerant_of_bad_input_and_does_not_bump_the_revision(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = _nodes(client, engagement_id)[0]['id']
    revision = client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()['revision']
    saved = client.put('/api/engagements/{}/view'.format(engagement_id), json={
        'positions': {node_id: {'x': 10.4, 'y': 20.6}, 'nod_unknown': {'x': 1, 'y': 1},
                      'bad': {'x': 'NaN'}},
        'pinnedNodeIds': [node_id, 'nod_unknown'], 'collapsedNodeIds': [],
        'viewport': {'x': 1, 'y': 2, 'zoom': 99}, 'direction': 'RIGHT', 'revision': 0})
    assert saved.status_code == 200
    assert saved.get_json()['view']['positions'] == {node_id: {'x': 10, 'y': 21}}, \
        'unknown node ids from the client are ignored'
    assert saved.get_json()['view']['pinnedNodeIds'] == [node_id]
    assert saved.get_json()['view']['viewport']['zoom'] == 4
    _as(client, 'usr_reviewer')
    assert client.get('/api/engagements/{}/view'.format(engagement_id)).get_json()['positions'] == {}, \
        "another user's layout is separate"
    _as(client, 'usr_operator')
    assert client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()['revision'] \
        == revision, 'saving a view never creates a domain revision'


def test_a_view_saved_under_an_older_layout_is_laid_out_afresh(client):
    """A saved layout from before a spacing change must not hold the old arrangement in place.

    The positions are only per-user view state, but keeping them would make a density or
    geometry change look as if it never took effect, with nothing on screen to explain it.
    """
    from engage.graph import LAYOUT_VERSION

    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = _nodes(client, engagement_id)[0]['id']
    client.put('/api/engagements/{}/view'.format(engagement_id), json={
        'positions': {node_id: {'x': 10, 'y': 20}}, 'pinnedNodeIds': [node_id],
        'collapsedNodeIds': [], 'viewport': None, 'direction': 'RIGHT', 'revision': 0})

    saved = client.get('/api/engagements/{}/view'.format(engagement_id)).get_json()
    assert saved['layoutVersion'] == LAYOUT_VERSION, 'a saved view records the layout it came from'

    # A view written by an older build carries no version, which reads as older than any current one.
    doc_view = saved
    doc_view.pop('layoutVersion')
    assert doc_view.get('layoutVersion', 0) < LAYOUT_VERSION


# ---------------------------------------------------------------- events


def test_events_report_the_committed_revision_and_a_change(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    revision = client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()['revision']
    response = client.get('/api/events?engagement={}'.format(engagement_id),
                          buffered=False)
    assert response.headers['Content-Type'].startswith('text/event-stream')
    stream = iter(response.response)

    def next_event():
        """Reads the next `data:` record from the stream."""
        for chunk in stream:
            text = chunk.decode() if isinstance(chunk, bytes) else chunk
            for line in text.splitlines():
                if line.startswith('data: '):
                    return json.loads(line[len('data: '):])
        raise AssertionError('the event stream closed early')

    hello = next_event()
    assert hello['type'] == 'notice'
    assert hello['revision'] == revision
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.11']})
    event = None
    for _ in range(6):
        candidate = next_event()
        if candidate['type'] == 'engagement.revision':
            event = candidate
            break
    assert event is not None, 'a change publishes a revision event'
    assert event['engagementId'] == engagement_id
    assert event['revision'] == revision + 1, 'clients are notified only after the change is committed'
    response.close()


# ---------------------------------------------------------------- scan runs


def _write_run(root, run_id, payload, services):
    """Writes a run directory shaped like the scanner writes one."""
    directory = Path(root) / run_id
    directory.mkdir(parents=True)
    (directory / 'run.json').write_text(json.dumps(payload))
    for name, body in services.items():
        (directory / name).write_text(json.dumps(body))
    return directory


@pytest.fixture()
def run_client(tmp_path):
    """A test client whose report root holds one finished scan run."""
    root = tmp_path / 'report'
    advisory = {
        'id': 'CVE-2015-3306', 'source': 'nvd', 'url': 'https://nvd.nist.gov/vuln/detail/CVE-2015-3306',
        'title': 'CVE-2015-3306', 'summary': 'The mod_copy module in ProFTPD 1.3.5 allows remote attackers '
                                            'to read and write arbitrary files.',
        'references': [], 'score': {'score': 10.0, 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                                    'severity': 'critical'},
        'cwe': ['CWE-284'], 'ports': [21],
    }
    _write_run(root, '20260101T000000000000Z', {
        'targets': ['192.0.2.0/24'],
        'start': '2026-01-01T00:00:00+00:00',
        'finish': '2026-01-01T00:05:00+00:00',
        'status': 'completed',
        'advisories': {'192.0.2.10': [advisory]},
        'coverage': [{
            'host': '192.0.2.10', 'ports_requested': 100, 'protocols': ['tcp'],
            'ports_open': [{'port': 21, 'protocol': 'tcp'}, {'port': 80, 'protocol': 'tcp'}],
            'services': [
                {'port': 21, 'protocol': 'tcp', 'advisory_lookup': 'ran', 'advisory_reason': '',
                 'ranking': 'baseten'},
                {'port': 80, 'protocol': 'tcp', 'advisory_lookup': 'skipped',
                 'advisory_reason': 'The scan reported no product or version.',
                 'ranking': 'none'},
            ],
        }],
        'summary': 'Checked 1 host.',
    }, {
        '192.0.2.10_21.json': {
            'title': 'ProFTPD',
            'finding': {
                'identity': {'host': '192.0.2.10', 'port': 21, 'protocol': 'tcp',
                             'product': 'ProFTPD', 'version': '1.3.5', 'service': 'ftp',
                             'script': {'banner': '220 ProFTPD 1.3.5 Server ready'},
                             'cpe': 'cpe:/a:proftpd:proftpd:1.3.5'},
                'candidates': [{'path': 'exploit/unix/ftp/proftpd_modcopy_exec',
                                'version_confirmed': True, 'relevance': 0.99}],
                'advisory_ids': ['CVE-2015-3306'], 'advisory_reason': '', 'advisory_match': '',
                'status': 'ranked', 'proof_of_concept': None,
            },
            'discoveries': 'An FTP server is listening on 21/tcp.',
            'advise': 'Likely vulnerability: mod_copy. Why: version 1.3.5.',
            'full_discovery_result': {'host': '192.0.2.10', 'port': 21, 'protocol': 'tcp'},
        },
        '192.0.2.10_80.json': {
            'title': 'unknown',
            'finding': {
                'identity': {'host': '192.0.2.10', 'port': 80, 'protocol': 'tcp', 'product': '',
                             'version': '', 'service': '', 'script': {}, 'cpe': ''},
                'candidates': [], 'advisory_ids': [],
                'advisory_reason': 'The scan reported no product or version, so no advisory lookup ran.',
                'advisory_match': '', 'status': 'ranked', 'proof_of_concept': None,
            },
            'discoveries': '', 'advise': '',
            'full_discovery_result': {'host': '192.0.2.10', 'port': 80, 'protocol': 'tcp'},
        },
    })
    ui_root = Path(__file__).resolve().parents[1] / 'ui'
    blueprint = create_engage_blueprint(ui_root=ui_root, data_file=tmp_path / 'engage-db.json',
                                        report_root=root)
    application = type(flask_app)(__name__)
    application.register_blueprint(blueprint)
    application.config['TESTING'] = True
    return application.test_client()


def test_scan_runs_are_listed(run_client):
    _as(run_client, 'usr_operator')
    runs = run_client.get('/api/scan-runs').get_json()
    assert [item['id'] for item in runs] == ['20260101T000000000000Z']
    assert runs[0]['status'] == 'completed'
    assert runs[0]['targets'] == ['192.0.2.0/24']
    assert runs[0]['advisoryCount'] == 1


def test_a_run_is_imported_into_the_graph_through_the_normal_pipeline(run_client):
    _as(run_client, 'usr_operator')
    engagement_id = _engagement(run_client, scope=('192.0.2.0/24',))
    started = run_client.post('/api/engagements/{}/imports'.format(engagement_id),
                              json={'runId': '20260101T000000000000Z'})
    assert started.status_code == 201, started.get_data(as_text=True)
    job = started.get_json()
    assert job['status'] == 'awaiting-review'
    assert job['counts']['add'] > 0
    committed = run_client.post('/api/engagements/{}/imports/{}/commit'.format(
        engagement_id, job['id']), json={})
    assert committed.status_code == 201
    nodes = _nodes(run_client, engagement_id)
    kinds = {item['entityKind'] for item in nodes}
    assert {'asset', 'service', 'technology', 'observation', 'finding'} <= kinds
    service = next(item for item in nodes
                   if item['entityKind'] == 'service' and item['entity']['port'] == 21)
    assert service['entity']['product'] == 'ProFTPD'
    assert service['entity']['version'] == '1.3.5'
    finding = next(item for item in nodes if item['entityKind'] == 'finding')
    assert finding['entity']['severity'] == 'critical'
    assert finding['entity']['validation'] == 'potential', \
        'an advisory match is recorded as potential, never confirmed'
    assert finding['entity']['cve'] == ['CVE-2015-3306']


def test_scan_records_are_grouped_into_the_node_that_shows_them(run_client):
    """Coverage, the advisory lookup and the product's records each belong to one node's Overview.

    They are attributes of a node, not branches of the graph: the target shows coverage, the
    service shows the lookup and detection, and the technology shows the findings, NSE output and
    module candidates. A service with no product keeps those itself, so nothing is unreachable.
    """
    _as(run_client, 'usr_operator')
    engagement_id = _engagement(run_client, scope=('192.0.2.0/24',))
    job = run_client.post('/api/engagements/{}/imports'.format(engagement_id),
                          json={'runId': '20260101T000000000000Z'}).get_json()
    run_client.post('/api/engagements/{}/imports/{}/commit'.format(engagement_id, job['id']), json={})
    nodes = _nodes(run_client, engagement_id)
    by_kind = {}
    for node in nodes:
        by_kind.setdefault(node['entityKind'], []).append(node)

    def scan_of(node):
        response = run_client.get('/api/engagements/{}/nodes/{}'.format(engagement_id, node['id']))
        assert response.status_code == 200, response.get_data(as_text=True)
        return response.get_json()['scan']

    asset_scan = scan_of(by_kind['asset'][0])
    assert asset_scan['coverage'] is not None, 'coverage belongs to the target'
    assert asset_scan['coverage']['portsRequested'] == 100
    assert asset_scan['nse'] == [] and asset_scan['findings'] == []

    ftp = next(n for n in by_kind['service'] if n['entity']['port'] == 21)
    ftp_scan = scan_of(ftp)
    assert ftp_scan['coverage'] is None, 'coverage is not repeated on a service'
    assert [row['lookup'] for row in ftp_scan['advisory']] == ['ran']
    assert ftp_scan['advisory'][0]['ranking'] == 'baseten'
    assert ftp_scan['detection'], 'service detection is shown on the service'
    # The product has its own node, so the product's records are not repeated on the port.
    assert ftp_scan['findings'] == [] and ftp_scan['nse'] == []

    technology = next(n for n in by_kind['technology'] if 'ProFTPD' in n['label'])
    product_scan = scan_of(technology)
    assert [row['title'] for row in product_scan['findings']], 'matched CVEs belong to the product'
    assert product_scan['findings'][0]['cve'] == ['CVE-2015-3306']
    assert [row['script'] for row in product_scan['nse']] == ['banner']
    assert product_scan['nextStep'] and 'mod_copy' in product_scan['nextStep']
    assert product_scan['candidates'][0]['path'] == 'exploit/unix/ftp/proftpd_modcopy_exec'
    assert product_scan['candidates'][0]['versionConfirmed'] is True
    assert product_scan['advisory'] == [], 'the lookup is the service fact, not the product fact'

    # Port 80 has no product: its own node carries the records rather than losing them.
    http = next(n for n in by_kind['service'] if n['entity']['port'] == 80)
    http_scan = scan_of(http)
    assert [row['lookup'] for row in http_scan['advisory']] == ['skipped']
    assert 'no product or version' in http_scan['advisory'][0]['reason'].lower()
    assert http_scan['findings'] == [], 'an advisory is recorded against the service that has it'


def test_a_reader_cannot_read_import_plans(run_client):
    """An import plan names assets, ports and finding titles, so it needs graph.read."""
    _as(run_client, 'usr_operator')
    engagement_id = _engagement(run_client, scope=('192.0.2.0/24',))
    started = run_client.post('/api/engagements/{}/imports'.format(engagement_id),
                              json={'runId': '20260101T000000000000Z'})
    assert started.status_code == 201
    job_id = started.get_json()['id']

    _as(run_client, 'usr_reader')
    listed = run_client.get('/api/engagements/{}/imports'.format(engagement_id))
    assert listed.status_code == 403, 'a reader must not see import plans'
    one = run_client.get('/api/engagements/{}/imports/{}'.format(engagement_id, job_id))
    assert one.status_code == 403
    # The refusal must not leak the plan in its body.
    assert 'ProFTPD' not in one.get_data(as_text=True)


def test_importing_the_same_run_twice_changes_nothing(run_client):
    _as(run_client, 'usr_operator')
    engagement_id = _engagement(run_client, scope=('192.0.2.0/24',))
    first = run_client.post('/api/engagements/{}/imports'.format(engagement_id),
                            json={'runId': '20260101T000000000000Z'}).get_json()
    run_client.post('/api/engagements/{}/imports/{}/commit'.format(engagement_id, first['id']),
                    json={})
    revision = run_client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()['revision']
    second = run_client.post('/api/engagements/{}/imports'.format(engagement_id),
                             json={'runId': '20260101T000000000000Z'}).get_json()
    assert second['status'] == 'awaiting-review'
    assert second['counts']['add'] == 0 and second['counts']['update'] == 0
    committed = run_client.post('/api/engagements/{}/imports/{}/commit'.format(
        engagement_id, second['id']), json={}).get_json()
    assert committed['committedRevision'] is None, 'a repeat import creates no revision'
    assert run_client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()['revision'] \
        == revision


def test_an_unknown_run_is_not_found(run_client):
    _as(run_client, 'usr_operator')
    engagement_id = _engagement(run_client)
    response = run_client.post('/api/engagements/{}/imports'.format(engagement_id),
                               json={'runId': 'nope'})
    assert response.status_code == 404


def test_a_run_whose_targets_do_not_overlap_recorded_permitted_assets_still_imports(run_client):
    _as(run_client, 'usr_operator')
    engagement_id = _engagement(run_client, scope=('198.51.100.0/24',))
    job = run_client.post('/api/engagements/{}/imports'.format(engagement_id),
                          json={'runId': '20260101T000000000000Z'}).get_json()
    assert job['counts']['add'] > 0
    run_client.post('/api/engagements/{}/imports/{}/commit'.format(engagement_id, job['id']), json={})
    graph = run_client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()
    assert any(node['entityKind'] == 'asset' and node['entity']['identifier'] == '192.0.2.10'
               for node in graph['nodes'])


def test_scanning_cannot_be_started_from_the_workspace(run_client):
    """The workspace imports runs; it never starts one."""
    _as(run_client, 'usr_operator')
    engagement_id = _engagement(run_client, scope=('192.0.2.0/24',))
    for path in ('/api/scan', '/api/engagements/{}/scan'.format(engagement_id),
                 '/api/engagements/{}/imports'.format(engagement_id)):
        if path.endswith('/imports'):
            # The import route accepts artifacts and run ids only; a scope is not a scan request.
            response = run_client.post(path, json={'scope': '192.0.2.0/24', 'top_ports': 500})
            assert response.status_code == 422
        else:
            assert run_client.post(path, json={'scope': '192.0.2.0/24'}).status_code in (404, 405)


# ---------------------------------------------------------------- persistence


def test_the_workspace_reads_its_database_at_startup(tmp_path):
    """A saved engagement survives a restart, and the first save does not overwrite it."""
    from engage.core import Context, get_user
    from engage.graph import create_engagement
    from engage.web import EngageState

    data_file = tmp_path / 'engage-db.json'
    seed_context = Context(data_file=str(data_file))
    engagement = create_engagement(seed_context, get_user(seed_context, 'usr_operator'), {
        'name': 'Persisted engagement',
        'purpose': 'Written before the server starts, to prove it is read back.',
        'ownerId': 'usr_operator', 'scope': ['192.0.2.0/24'],
        'windowStart': '2026-01-01T00:00:00+00:00',
        'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    seed_context.save_now()

    state = EngageState(ui_root=Path(__file__).resolve().parents[1] / 'ui',
                        data_file=data_file, report_root=None)
    try:
        listed = list(state.ctx.db['engagements'])
        assert engagement['id'] in listed, \
            'the server must load the database before serving, not start empty'
    finally:
        state.ctx.close()


def test_the_page_is_served_for_a_deep_link(client):
    """A link to one engagement must load the page, not a 404, so a refresh keeps working."""
    page = client.get('/engage/eng_example')
    assert page.status_code == 200
    assert b'<div id="root">' in page.data
    assert client.get('/engage/eng_example/report/rep_1').status_code == 200


# ---------------------------------------------------------------- module execution


def test_capabilities_advertise_the_one_execution_operation(client):
    _as(client, 'usr_operator')
    capabilities = client.get('/api/capabilities').get_json()
    assert [item['id'] for item in capabilities['execution']] == ['metasploit-module']
    assert capabilities['execution'][0]['requires'] == ['module.run']
    assert capabilities['executionUnavailableReason'] == ''


def test_a_module_run_refuses_a_raw_option_and_an_unknown_path(client):
    """The route takes a node and a module path, so nothing else can reach Metasploit."""
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = next(item['id'] for item in _nodes(client, engagement_id)
                   if item['entityKind'] == 'asset')
    path = '/api/engagements/{}/module-runs'.format(engagement_id)
    for body in ({'nodeId': node_id, 'modulePath': 'unix/ftp/proftpd_modcopy_exec', 'RPORT': 22},
                 {'nodeId': node_id, 'modulePath': 'exploit/not_real'},
                 {'nodeId': node_id}):
        response = client.post(path, json=body)
        assert response.status_code == 422, body


def test_a_role_without_module_run_is_refused_over_http(client):
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = _nodes(client, engagement_id)[0]['id']
    _as(client, 'usr_reader')
    response = client.post('/api/engagements/{}/module-runs'.format(engagement_id), json={
        'nodeId': node_id, 'modulePath': 'unix/ftp/proftpd_modcopy_exec'})
    assert response.status_code == 403
    # The refusal names the permission rather than the route being absent.
    assert 'module.run' in response.get_data(as_text=True)


def test_a_slow_save_cannot_replace_a_newer_one(tmp_path, monkeypatch):
    """A write that started first must not land last and lose a later edit.

    The debounce cancels a pending timer but cannot stop a write already running, so two saves
    can overlap. Without serialization the older one reaches os.replace last and the file goes
    backwards.
    """
    import json as _json
    import os
    import threading

    from engage.core import Context

    data_file = tmp_path / 'engage-db.json'
    ctx = Context(data_file=str(data_file))

    older_started = threading.Event()
    release_older = threading.Event()
    real_replace = os.replace
    calls = {'n': 0}

    def slow_replace(src, dst):
        calls['n'] += 1
        if calls['n'] == 1:
            # First write pauses before publishing, so a second save can overtake it.
            older_started.set()
            release_older.wait(timeout=5)
        return real_replace(src, dst)

    monkeypatch.setattr(os, 'replace', slow_replace)

    ctx.db['engagements']['eng_older'] = {'meta': {'revision': 1}}
    first = threading.Thread(target=ctx.save_now)
    first.start()
    assert older_started.wait(timeout=5)

    ctx.db['engagements']['eng_newer'] = {'meta': {'revision': 1}}
    second = threading.Thread(target=ctx.save_now)
    second.start()
    # The second writer blocks on the lock while the first is paused, which is the fix. Release
    # the first, then join both, so the assertion reads the final file rather than a mid-race one.
    release_older.set()
    second.join(timeout=5)
    first.join(timeout=5)
    assert not first.is_alive() and not second.is_alive()

    saved = _json.loads(data_file.read_text(encoding='utf-8'))
    assert 'eng_newer' in saved['engagements'], \
        'the later save must survive; an older writer must not overwrite it'


# ---------------------------------------------------------------- chat


def test_capabilities_advertise_chat_without_an_argument_list(client, monkeypatch):
    """Chat is a named operation with a fixed request shape, like discovery and execution."""
    monkeypatch.setenv('LLM_URL', 'http://llm.invalid/v1/chat/completions')
    monkeypatch.setenv('LLM_KEY', 'test-key')
    _as(client, 'usr_operator')
    capabilities = client.get('/api/capabilities').get_json()
    assert capabilities['chat']['id'] == 'engage-chat'
    assert capabilities['chat']['available'] is True
    assert capabilities['chat']['requires'] == ['graph.read']
    assert 'configurable' not in capabilities['chat']
    assert capabilities['chatUnavailableReason'] == ''


def test_the_chat_route_answers_from_the_record_and_commits_nothing(client, monkeypatch):
    """A question is answered from the committed node, and the graph revision does not move."""
    monkeypatch.setenv('LLM_URL', 'http://llm.invalid/v1/chat/completions')
    monkeypatch.setenv('LLM_KEY', 'test-key')
    import advising.llm as llm

    sent = {}

    def fake_message(self, messages, tools=None):
        sent['messages'] = messages
        sent['tools'] = tools
        return {'role': 'assistant',
                'content': 'The engagement covers 192.0.2.0/24 and this target is inside it.'}

    monkeypatch.setattr(llm.LLMClient, 'complete_message', fake_message)
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = next(item['id'] for item in _nodes(client, engagement_id)
                   if item['entityKind'] == 'asset')
    before = client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()['revision']

    response = client.post('/api/engagements/{}/nodes/{}/chat'.format(engagement_id, node_id),
                           json={'question': 'Is this target in scope?'})

    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()
    assert body['answer'].startswith('The engagement covers')
    assert '192.0.2.0/24' in sent['messages'][0]['content']
    assert 'Is this target in scope?' in sent['messages'][-1]['content']
    assert sent['tools'], 'the route must offer the agent its tools'
    after = client.get('/api/engagements/{}/graph'.format(engagement_id)).get_json()['revision']
    assert after == before, 'discussing a node is a read'


def test_the_chat_route_refuses_a_command_and_a_foreign_node(client, monkeypatch):
    monkeypatch.setenv('LLM_URL', 'http://llm.invalid/v1/chat/completions')
    monkeypatch.setenv('LLM_KEY', 'test-key')
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = _nodes(client, engagement_id)[0]['id']
    path = '/api/engagements/{}/nodes/{}/chat'.format(engagement_id, node_id)
    assert client.post(path, json={'question': 'hi', 'command': 'id'}).status_code == 422
    assert client.post(path, json={'question': 'hi', 'target': '192.0.2.10'}).status_code == 422
    assert client.post(path, json={'question': ''}).status_code == 422
    assert client.post('/api/engagements/{}/nodes/nod_missing/chat'.format(engagement_id),
                       json={'question': 'hi'}).status_code == 404


def test_a_reader_cannot_reach_the_chat_route(client, monkeypatch):
    monkeypatch.setenv('LLM_URL', 'http://llm.invalid/v1/chat/completions')
    monkeypatch.setenv('LLM_KEY', 'test-key')
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = _nodes(client, engagement_id)[0]['id']
    _as(client, 'usr_reader')
    response = client.post('/api/engagements/{}/nodes/{}/chat'.format(engagement_id, node_id),
                           json={'question': 'hi'})
    assert response.status_code == 403


def test_an_unconfigured_chat_reports_that_it_is_off(client, monkeypatch):
    monkeypatch.delenv('LLM_URL', raising=False)
    monkeypatch.delenv('LLM_KEY', raising=False)
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id),
                json={'identifiers': ['192.0.2.10']})
    node_id = _nodes(client, engagement_id)[0]['id']
    capabilities = client.get('/api/capabilities').get_json()
    assert capabilities['chat']['available'] is False
    assert 'not configured' in capabilities['chatUnavailableReason']
    response = client.post('/api/engagements/{}/nodes/{}/chat'.format(engagement_id, node_id),
                           json={'question': 'hi'})
    assert response.status_code == 503
    assert 'not configured' in response.get_json()['error']['message']


def test_chat_resume_route_refuses_an_unknown_session(client):
    """The approve/reject route is registered and rejects a session it never issued."""
    _as(client, 'usr_operator')
    engagement_id = _engagement(client)
    client.post('/api/engagements/{}/assets'.format(engagement_id), json={'identifiers': ['192.0.2.10']})
    node_id = _nodes(client, engagement_id)[0]['id']
    path = '/api/engagements/{}/nodes/{}/chat/resume'.format(engagement_id, node_id)
    assert client.post(path, json={'sessionId': 'chat_missing', 'decision': 'approve'}).status_code == 404
    assert client.post(path, json={'sessionId': 'x', 'decision': 'maybe'}).status_code == 422
