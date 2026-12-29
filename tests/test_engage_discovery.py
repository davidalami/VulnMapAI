"""Tests for approved discovery: the one workspace operation that touches the network.

The policy is the point. These check that a request is parsed into a closed vocabulary and that a scan which
fails or finds nothing leaves the engagement usable.
"""

import json
import time
import types

import pytest

from engage.core import ApiError, Context, get_user
from engage.discovery import discovery_capabilities, start_discovery
from engage.graph import add_assets, create_engagement, read_graph


def _engagement(ctx, scope=('192.0.2.0/24',)):
    """Creates an engagement with one target and returns `(engagement_id, node_id)`."""
    operator = get_user(ctx, 'usr_operator')
    engagement = create_engagement(ctx, operator, {
        'name': 'Discovery test',
        'purpose': 'Exercising the approved discovery operation.',
        'ownerId': operator['id'], 'scope': list(scope),
        'windowStart': '2026-01-01T00:00:00+00:00',
        'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    result = add_assets(ctx, operator, engagement['id'], {'identifiers': ['192.0.2.10']})
    return engagement['id'], result['results'][0]['nodeId']


@pytest.fixture()
def store(tmp_path, monkeypatch):
    """A store whose runs are written to a temporary report directory, with no network lookup."""
    monkeypatch.setattr('config.REPORT_DIR', tmp_path / 'report')
    monkeypatch.setattr('orchestration.pentest.lookup_advisories',
                        lambda *a, **k: types.SimpleNamespace(records=[{'id': 'CVE-2024-0001', 'source': 'nvd', 'url': 'https://x/'}], reason='', match=''))
    for name in ('LLM_URL', 'LLM_KEY', 'BASETEN_API_KEY'):
        monkeypatch.delenv(name, raising=False)
    return Context()


def store_runs(ctx, engagement_id, job_id):
    """Returns the run directory one discovery job wrote."""
    import config
    return config.REPORT_DIR / ctx.db['engagements'][engagement_id]['discoveries'][job_id]['runId']


def _no_scan(_run, _request):
    """A runner that would fail the test if a real scan were ever started."""
    raise AssertionError('a scan was started for a request that should have been refused')


def _raises(fn, status):
    """Asserts that a call raises an ApiError with a given status."""
    with pytest.raises(ApiError) as caught:
        fn()
    assert caught.value.status == status, 'expected {}, got {}'.format(status, caught.value.status)
    return caught.value


def test_discovery_is_advertised_with_bounded_settings():
    capabilities = discovery_capabilities()
    assert [item['id'] for item in capabilities['discovery']] == ['nmap-service-discovery']
    ports = capabilities['discovery'][0]['configurable']['topPorts']
    assert ports['min'] == 1 and ports['max'] == 8367 and ports['default'] == 300
    assert capabilities['discoveryUnavailableReason'] == ''


def test_an_unknown_operation_is_refused(store):
    engagement_id, node_id = _engagement(store)
    error = _raises(lambda: start_discovery(store, get_user(store, 'usr_operator'), engagement_id, {
        'operationId': 'shell.run', 'nodeId': node_id}, runner=_no_scan), 422)
    assert error.details['field'] == 'operationId'


def test_the_port_count_must_be_a_whole_number_in_range(store):
    engagement_id, node_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    for bad in (0, -1, 8368, 'many', 1.5):
        _raises(lambda bad=bad: start_discovery(store, operator, engagement_id, {
            'operationId': 'nmap-service-discovery', 'nodeId': node_id, 'topPorts': bad},
            runner=_no_scan), 422)


def test_unknown_fields_are_refused_so_no_raw_nmap_flag_reaches_the_scanner(store):
    engagement_id, node_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    for extra in ({'arguments': '-sS -p- --script vuln'}, {'command': 'nmap 192.0.2.10'},
                  {'script': 'vuln'}, {'targets': ['10.0.0.0/8']}):
        body = {'operationId': 'nmap-service-discovery', 'nodeId': node_id}
        body.update(extra)
        _raises(lambda body=body: start_discovery(store, operator, engagement_id, body,
                                                 runner=_no_scan), 422)


def test_a_hostname_target_is_refused_because_it_could_resolve_elsewhere(store):
    operator = get_user(store, 'usr_operator')
    engagement = create_engagement(store, operator, {
        'name': 'Hostname discovery', 'purpose': 'Checking that a name is refused for discovery.',
        'ownerId': operator['id'], 'scope': ['*.example.test'],
        'windowStart': '2026-01-01T00:00:00+00:00', 'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    node_id = add_assets(store, operator, engagement['id'],
                         {'identifiers': ['app.example.test']})['results'][0]['nodeId']
    error = _raises(lambda: start_discovery(store, operator, engagement['id'], {
        'operationId': 'nmap-service-discovery', 'nodeId': node_id}, runner=_no_scan), 422)
    assert error.details['field'] == 'nodeId'


def test_discovery_against_a_non_asset_node_is_refused(store):
    engagement_id, node_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    asset = store.db['engagements'][engagement_id]['nodes'][node_id]['entityId']
    # A service node is not a target, even inside the engagement.
    from engage.graph import create_entity
    from engage.core import commit

    def mutator(tx):
        return create_entity(tx, 'service', {
            'assetId': asset, 'transport': 'tcp', 'port': 80, 'name': 'http', 'product': None,
            'version': None, 'confidence': 'low', 'firstSeen': tx.now, 'lastSeen': tx.now})

    service = commit(store, engagement_id, operator, mutator)
    service_node = store.db['engagements'][engagement_id]['nodeByEntity'][service['id']]
    error = _raises(lambda: start_discovery(store, operator, engagement_id, {
        'operationId': 'nmap-service-discovery', 'nodeId': service_node}, runner=_no_scan), 422)
    assert error.details['field'] == 'nodeId'


def test_a_role_without_import_run_cannot_start_discovery(store):
    engagement_id, node_id = _engagement(store)
    _raises(lambda: start_discovery(store, get_user(store, 'usr_reader'), engagement_id, {
        'operationId': 'nmap-service-discovery', 'nodeId': node_id}, runner=_no_scan), 403)


def test_a_scan_is_recorded_and_its_results_imported(store, monkeypatch):
    """A run that finds a service grows the graph, through the ordinary import pipeline."""
    engagement_id, node_id = _engagement(store)
    operator = get_user(store, 'usr_operator')

    class FakeScanner:
        """Stands in for NetworkScanner: no network, a fixed discovery result."""

        observed_hosts = ['192.0.2.10']
        open_ports = [{'host': '192.0.2.10', 'port': 22, 'protocol': 'tcp'}]
        top_ports = 50

        def execute_scan(self):
            yield {'host': '192.0.2.10', 'port': 22, 'protocol': 'tcp', 'name': 'ssh',
                   'product': 'OpenSSH', 'version': '9.6p1', 'script': {}, 'cpe': ''}

    job = start_discovery(store, operator, engagement_id, {
        'operationId': 'nmap-service-discovery', 'nodeId': node_id, 'topPorts': 50},
        scanner_factory=FakeScanner)
    assert job['status'] == 'running'

    deadline = time.time() + 10
    while time.time() < deadline:
        current = store.db['engagements'][engagement_id]['discoveries'][job['id']]
        if current['status'] != 'running':
            break
        time.sleep(0.05)
    assert current['status'] == 'complete', current.get('error')
    assert current['runId'], 'the run directory is recorded'
    kinds = {item['entityKind'] for item in read_graph(store, operator, engagement_id)['nodes']}
    assert 'service' in kinds, 'the discovered service reached the graph'
    service = next(item for item in read_graph(store, operator, engagement_id)['nodes']
                   if item['entityKind'] == 'service')
    assert service['entity']['product'] == 'OpenSSH'
    assert service['entity']['version'] == '9.6p1'
    assert service['entity']['name'] == 'ssh', 'the scanner reports the service under `name`'
    run = store_runs(store, engagement_id, job['id'])
    assert json.loads((run / 'run.json').read_text())['status'] == 'completed'
    report = json.loads((run / '192.0.2.10_22.json').read_text())
    assert report['title'] == 'OpenSSH 9.6p1'
    assert report['finding']['identity']['service'] == 'ssh'
    # The workspace scan now ranks and looks advisories up, like a hand-started batch scan.
    row = json.loads((run / 'run.json').read_text())['coverage'][0]['services'][0]
    assert row['advisory_lookup'] == 'ran' and row['ranking'] in ('baseten', 'heuristic')
    assert 'candidates' in report['finding']


def test_a_failed_scan_leaves_the_engagement_usable(store):
    """A scanner that raises marks the job failed and changes nothing else."""
    engagement_id, node_id = _engagement(store)
    operator = get_user(store, 'usr_operator')
    before = len(read_graph(store, operator, engagement_id)['nodes'])

    def explode(_run, _request):
        raise RuntimeError('nmap is not installed')

    job = start_discovery(store, operator, engagement_id, {
        'operationId': 'nmap-service-discovery', 'nodeId': node_id}, runner=explode)

    deadline = time.time() + 10
    while time.time() < deadline:
        current = store.db['engagements'][engagement_id]['discoveries'][job['id']]
        if current['status'] != 'running':
            break
        time.sleep(0.05)
    assert current['status'] == 'failed'
    assert 'nmap is not installed' in current['error']['message']
    record = json.loads((store_runs(store, engagement_id, job['id']) / 'run.json').read_text())
    assert record['status'] == 'failed' and record['finish'], 'the run must not stay running'
    assert len(read_graph(store, operator, engagement_id)['nodes']) == before, \
        'a failed scan must not change the graph'


def test_discovery_runs_are_listed_per_engagement(store):
    engagement_id, node_id = _engagement(store)
    operator = get_user(store, 'usr_operator')

    def noop(_run, _request):
        """A runner that records nothing, so the job fails cleanly."""

    start_discovery(store, operator, engagement_id, {
        'operationId': 'nmap-service-discovery', 'nodeId': node_id}, runner=noop)
    time.sleep(0.2)
    listed = store.db['engagements'][engagement_id]['discoveries']
    assert len(listed) == 1
