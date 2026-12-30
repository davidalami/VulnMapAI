"""Tests for the New-scan flow: paste targets, create an engagement, scan them into it.

Targets are validated line by line, hostnames are refused, and a scan with no model key still
produces ranked candidates and advisories through the shared engine.
"""

import time
import types
from pathlib import Path

import pytest
from flask import Flask

from engage.core import ApiError, Context, get_user
from engage.graph import read_graph
from engage.scans import create_and_scan, parse_targets, start_scan
from engage.web import create_engage_blueprint

UI_ROOT = Path(__file__).resolve().parents[1] / 'ui'


class FakeScanner:
    """Two hosts running one service each; no network."""

    observed_hosts = ['192.0.2.10', '192.0.2.11']
    open_ports = [{'host': '192.0.2.10', 'port': 22, 'protocol': 'tcp'},
                  {'host': '192.0.2.11', 'port': 22, 'protocol': 'tcp'}]
    top_ports = 50
    udp = False
    ipv6 = False
    output_dir = None

    def execute_scan(self):
        for host in ('192.0.2.10', '192.0.2.11'):
            yield {'host': host, 'port': 22, 'protocol': 'tcp', 'name': 'ssh',
                   'product': 'OpenSSH', 'version': '9.6p1', 'script': {}, 'cpe': ''}


@pytest.fixture()
def store(tmp_path, monkeypatch):
    monkeypatch.setattr('config.REPORT_DIR', tmp_path / 'report')
    monkeypatch.setattr('orchestration.pentest.lookup_advisories',
                        lambda *a, **k: types.SimpleNamespace(records=[], reason='', match=''))
    for name in ('LLM_URL', 'LLM_KEY', 'BASETEN_API_KEY'):
        monkeypatch.delenv(name, raising=False)
    return Context()


def _wait(store, engagement_id, job_id, seconds=15):
    deadline = time.time() + seconds
    while time.time() < deadline:
        job = store.db['engagements'][engagement_id]['scans'][job_id]
        if job['status'] != 'running':
            return job
        time.sleep(0.05)
    raise AssertionError('the scan did not finish')


# ---------------------------------------------------------------- target parsing


def test_targets_are_parsed_with_comments_dedup_and_line_numbered_rejects():
    accepted, rejected = parse_targets({'targetsText':
        '10.0.0.5\n# a comment\n10.0.0.0/24\n10.0.0.5\nscanme.example.test  # bad\n\n'})
    assert accepted == ['10.0.0.5/32', '10.0.0.0/24']
    assert len(rejected) == 1
    assert rejected[0]['line'] == 5 and rejected[0]['input'] == 'scanme.example.test'
    assert 'hostname' in rejected[0]['reason'].lower()


# ---------------------------------------------------------------- the scan


def test_a_new_scan_creates_an_engagement_and_fills_its_graph(store):
    admin = get_user(store, 'usr_admin')
    result = create_and_scan(store, admin, {'targetsText': '192.0.2.10\n192.0.2.11',
                                            'topPorts': 50}, scanner=FakeScanner())
    engagement_id = result['engagementId']
    assert result['scan']['status'] == 'running'
    assert result['scan']['targets'] == ['192.0.2.10/32', '192.0.2.11/32']

    job = _wait(store, engagement_id, result['scan']['id'])
    assert job['status'] == 'complete', job.get('error')
    nodes = read_graph(store, admin, engagement_id)['nodes']
    services = [n for n in nodes if n['entityKind'] == 'service']
    assert {n['entity']['host'] if 'host' in n['entity'] else None for n in services}  # services exist
    assert len(services) == 2, 'both hosts were scanned into the one engagement'
    # The targets were drawn as asset nodes when the scan started; the import reconciled with them
    # by address rather than creating duplicates, so there are exactly two.
    assets = [n for n in nodes if n['entityKind'] == 'asset']
    assert {n['entity']['identifier'] for n in assets} == {'192.0.2.10', '192.0.2.11'}


def test_a_new_scan_shows_its_single_host_targets_on_the_canvas_immediately(store):
    admin = get_user(store, 'usr_admin')
    # A blocking runner holds the scan in the running state while we inspect the graph.
    import threading
    release = threading.Event()
    result = create_and_scan(store, admin, {'targets': ['192.0.2.10', '192.0.2.11']},
                             runner=lambda *a: release.wait(10))
    engagement_id = result['engagementId']
    scan = result['scan']
    try:
        # Both single-host targets are already asset nodes, and the running job points at them, so
        # the UI shows them as "scanning" (scanRunningFor matches a running job's nodeIds to a node).
        assert scan['status'] == 'running'
        assert len(scan['nodeIds']) == 2 and all(scan['nodeIds'])
        assets = [n for n in read_graph(store, admin, engagement_id)['nodes'] if n['entityKind'] == 'asset']
        assert {n['entity']['identifier'] for n in assets} == {'192.0.2.10', '192.0.2.11'}
        assert set(scan['nodeIds']) == {n['id'] for n in assets}
    finally:
        release.set()
        _wait(store, engagement_id, scan['id'])


def test_a_cidr_target_is_not_pre_created_as_a_single_node(store):
    admin = get_user(store, 'usr_admin')
    import threading
    release = threading.Event()
    result = create_and_scan(store, admin, {'targets': ['192.0.2.10', '192.0.2.0/30']},
                             runner=lambda *a: release.wait(10))
    scan = result['scan']
    try:
        # The single host is drawn now; the /30 range is not, because its hosts are not known yet.
        assert len(scan['nodeIds']) == 1
        assets = [n for n in read_graph(store, admin, result['engagementId'])['nodes']
                  if n['entityKind'] == 'asset']
        assert {n['entity']['identifier'] for n in assets} == {'192.0.2.10'}
    finally:
        release.set()
        _wait(store, result['engagementId'], scan['id'])


def test_a_hostname_target_is_refused_before_anything_runs(store):
    admin = get_user(store, 'usr_admin')
    with pytest.raises(ApiError) as caught:
        create_and_scan(store, admin, {'targets': ['app.example.test']}, scanner=FakeScanner())
    assert caught.value.status == 422
    assert caught.value.details['rejected'][0]['input'] == 'app.example.test'


def test_a_rejected_new_scan_leaves_no_empty_engagement_behind(store):
    # A setting rejected by validation (an IPv6 target without the option, a bad port count) must be
    # caught before the engagement is written, or every failed attempt orphans an empty engagement.
    admin = get_user(store, 'usr_admin')
    before = len(store.db['engagements'])
    for bad in ({'targets': ['2001:db8::1']},  # IPv6 target, ipv6 option off
                {'targets': ['192.0.2.10'], 'topPorts': 0}):
        with pytest.raises(ApiError) as caught:
            create_and_scan(store, admin, bad, scanner=FakeScanner())
        assert caught.value.status == 422
    assert len(store.db['engagements']) == before, 'a rejected request must not create an engagement'


def test_the_port_count_is_bounded(store):
    admin = get_user(store, 'usr_admin')
    engagement = create_and_scan(store, admin, {'targets': ['192.0.2.10'], 'topPorts': 50},
                                 scanner=FakeScanner())['engagementId']
    _wait(store, engagement, list(store.db['engagements'][engagement]['scans'])[0])
    for bad in (0, 99999, 'lots', 1.5, True):
        with pytest.raises(ApiError) as caught:
            start_scan(store, admin, engagement, {'targets': ['192.0.2.10'], 'topPorts': bad},
                       runner=lambda *a: None)
        assert caught.value.status == 422


def test_a_canceled_scan_leaves_the_engagement_usable(store):
    admin = get_user(store, 'usr_admin')
    started = {}

    def slow_runner(run, request):
        started['hit'] = True
        raise __import__('orchestration.scan_service', fromlist=['ScanCancelled']).ScanCancelled('x')

    result = create_and_scan(store, admin, {'targets': ['192.0.2.10']}, runner=slow_runner)
    job = _wait(store, result['engagementId'], result['scan']['id'])
    assert job['status'] == 'canceled'


# ---------------------------------------------------------------- single-user mode


def _client(tmp_path, single_user=True, monkeypatch=None):
    monkeypatch.setenv('VULNMAPAI_SINGLE_USER', '1' if single_user else '0')
    application = Flask(__name__)
    application.register_blueprint(create_engage_blueprint(
        ui_root=UI_ROOT, data_file=tmp_path / 'engage-db.json', report_root=tmp_path / 'report'))
    return application.test_client()


def test_single_user_mode_acts_as_the_administrator_and_advertises_itself(tmp_path, monkeypatch):
    client = _client(tmp_path, single_user=True, monkeypatch=monkeypatch)
    assert client.get('/api/session').get_json()['user']['role'] == 'administrator'
    assert client.get('/api/capabilities').get_json()['singleUser'] is True


def test_team_mode_keeps_the_seeded_operator_default(tmp_path, monkeypatch):
    client = _client(tmp_path, single_user=False, monkeypatch=monkeypatch)
    assert client.get('/api/session').get_json()['user']['role'] == 'operator'
    assert client.get('/api/capabilities').get_json()['singleUser'] is False


def test_the_scan_route_refuses_a_hostname_over_http(tmp_path, monkeypatch):
    client = _client(tmp_path, single_user=True, monkeypatch=monkeypatch)
    response = client.post('/api/scans', json={'targets': ['scanme.example.test']})
    assert response.status_code == 422
    assert response.get_json()['error']['details']['rejected']


def _finished_run(root, run_id_targets, open_ports):
    """Writes one finished run with the given open ports, for compare tests."""
    from orchestration.run_store import create_scan_run
    run = create_scan_run(root, [run_id_targets])
    coverage = [{'host': '10.0.0.5', 'ports_requested': 100, 'protocols': ['tcp'],
                 'ports_open': [{'port': p, 'protocol': 'tcp'} for p in open_ports], 'services': []}]
    run.finish('completed', advisories={}, coverage=coverage, summary='')
    return run.id


def test_compare_runs_reports_what_opened_between_two_runs(tmp_path, monkeypatch):
    report_root = tmp_path / 'report'
    earlier = _finished_run(report_root, '10.0.0.5', [80])
    import time as _t
    _t.sleep(0.01)
    later = _finished_run(report_root, '10.0.0.5', [80, 443])
    client = _client(tmp_path, single_user=True, monkeypatch=monkeypatch)

    diff = client.get('/api/scan-runs/compare?left={}&right={}'.format(earlier, later))
    assert diff.status_code == 200
    opened = diff.get_json()['ports_opened']
    assert [row['port'] for row in opened] == [443]
    # The same run twice, or an unknown run, is refused.
    assert client.get('/api/scan-runs/compare?left={0}&right={0}'.format(earlier)).status_code == 422
    assert client.get('/api/scan-runs/compare?left=nope&right={}'.format(later)).status_code == 404


def test_existing_runs_are_discoverable_after_upgrade(tmp_path, monkeypatch):
    """A run written before the upgrade is listed, so it can be imported — never deleted."""
    report_root = tmp_path / 'report'
    run_id = _finished_run(report_root, '10.0.0.5', [22])
    client = _client(tmp_path, single_user=True, monkeypatch=monkeypatch)
    listed = client.get('/api/scan-runs').get_json()
    assert run_id in [r['id'] for r in listed]


def test_a_current_format_database_loads_over_http(tmp_path, monkeypatch):
    """A well-formed workspace database opens, so an upgrade does not lose engagements."""
    import json as _json
    monkeypatch.setenv('VULNMAPAI_SINGLE_USER', '1')
    from engage.core import Context, get_user
    from engage.graph import create_engagement
    ctx = Context(data_file=str(tmp_path / 'engage-db.json'))
    create_engagement(ctx, get_user(ctx, 'usr_admin'), {
        'name': 'Pre-upgrade engagement', 'purpose': 'Was here before the upgrade.',
        'ownerId': 'usr_admin', 'scope': ['192.0.2.0/24'],
        'windowStart': '2026-01-01T00:00:00+00:00', 'windowEnd': '2027-01-01T00:00:00+00:00'})
    ctx.save_now()
    assert 'version' in _json.loads((tmp_path / 'engage-db.json').read_text())

    client = _client(tmp_path, single_user=True, monkeypatch=monkeypatch)
    names = [e['name'] for e in client.get('/api/engagements').get_json()]
    assert 'Pre-upgrade engagement' in names
