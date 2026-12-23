"""Tests for authorized module execution: the workspace's only active operation.

The operator's click is the whole safety argument, so these check the guards rather than the
happy path alone: a closed vocabulary, a module the index already holds, a target re-checked
against the engagement's scope at the point of effect, and a role that holds `module.run`.
A session becomes a finding; a run that opens none is recorded as an attempt.
"""

import json
import time

import pytest

from engage.core import ApiError, Context, get_user
from engage.execution import (
    NO_SESSION,
    SESSION_OPENED,
    execution_capabilities,
    list_module_runs,
    read_module_run,
    start_module_run,
)
from engage.graph import add_assets, create_engagement, read_graph
from engage.ingest import run_import_sync

MODULE = 'unix/ftp/proftpd_modcopy_exec'


def _engagement(ctx, scope=('192.0.2.0/24',)):
    """Creates an engagement with one ProFTPD service and returns `(engagement_id, node ids)`."""
    operator = get_user(ctx, 'usr_operator')
    engagement = create_engagement(ctx, operator, {
        'name': 'Module run test',
        'purpose': 'Exercising authorized module execution.',
        'ownerId': operator['id'], 'scope': list(scope),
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
    doc = ctx.db['engagements'][engagement_id]
    technology = next(node['id'] for node in doc['nodes'].values()
                      if node['entityKind'] == 'technology')
    return engagement_id, technology


class Outcome:
    """Stands in for one `ExploitRun`: what a module launch produced."""

    def __init__(self, session, detail='', commands=None, log=''):
        self.path = MODULE
        self.session = session
        self.detail = detail
        self.commands = commands or []
        self.log = log

    def transcript(self):
        """Mirrors ExploitRun.transcript for the parts a test cares about."""
        parts = []
        if self.commands:
            parts.append('\n'.join(self.commands))
        if self.log:
            parts.append(self.log)
        return '\n\n'.join(parts)


def _no_launch(_target, _module):
    """A runner that would fail the test if a module were launched for a refused request."""
    raise AssertionError('a module was launched for a request that should have been refused')


def _raises(fn, status):
    """Asserts that a call raises an ApiError with a given status."""
    with pytest.raises(ApiError) as caught:
        fn()
    assert caught.value.status == status, 'expected {}, got {}'.format(status, caught.value.status)
    return caught.value


def _wait(ctx, engagement_id, job_id, seconds=10):
    """Waits for a job to leave `running` and returns it."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        current = ctx.db['engagements'][engagement_id]['moduleRuns'][job_id]
        if current['status'] != 'running':
            return current
        time.sleep(0.05)
    raise AssertionError('the module run did not finish')


@pytest.fixture()
def store():
    """A fresh in-memory store."""
    return Context()


def test_execution_is_advertised_as_one_operation():
    capabilities = execution_capabilities()
    assert [item['id'] for item in capabilities['execution']] == ['metasploit-module']
    assert capabilities['execution'][0]['requires'] == ['module.run']
    assert capabilities['executionUnavailableReason'] == ''


def test_unknown_fields_are_refused_so_no_module_option_reaches_metasploit(store):
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    for extra in ({'RPORT': 22}, {'datastore': {'LHOST': '10.0.0.1'}},
                  {'payload': 'cmd/unix/generic'}, {'arguments': '-x'},
                  {'targets': ['10.0.0.0/8']}):
        body = {'nodeId': technology, 'modulePath': MODULE}
        body.update(extra)
        _raises(lambda body=body: start_module_run(store, operator, engagement_id, body,
                                                   runner=_no_launch), 422)


def test_a_module_outside_the_index_is_refused(store):
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    for path in ('exploit/not_in_the_index', 'unix/ftp/', '../../etc/passwd', ''):
        error = _raises(lambda path=path: start_module_run(store, operator, engagement_id, {
            'nodeId': technology, 'modulePath': path}, runner=_no_launch), 422)
        assert error.details['field'] == 'modulePath'


def test_a_hostname_target_is_refused_because_it_could_resolve_elsewhere(store):
    operator = get_user(store, 'usr_operator')
    engagement = create_engagement(store, operator, {
        'name': 'Hostname run', 'purpose': 'Checking that a name is refused for a module run.',
        'ownerId': operator['id'], 'scope': ['*.example.test'],
        'windowStart': '2026-01-01T00:00:00+00:00', 'windowEnd': '2027-01-01T00:00:00+00:00',
    })
    add_assets(store, operator, engagement['id'], {'identifiers': ['app.example.test']})
    artifact = json.dumps({
        'format': 'vulnmapai-fixture', 'version': 1, 'tool': 'test',
        'records': [{'type': 'service', 'asset': 'app.example.test', 'port': 21,
                     'transport': 'tcp', 'name': 'ftp', 'product': 'ProFTPD',
                     'version': '1.3.5', 'confidence': 'high',
                     'observedAt': '2026-01-01T00:00:00+00:00'}],
    })
    run_import_sync(store, operator, engagement['id'], None, 'h.json', artifact)
    doc = store.db['engagements'][engagement['id']]
    service = next(node['id'] for node in doc['nodes'].values() if node['entityKind'] == 'service')
    error = _raises(lambda: start_module_run(store, operator, engagement['id'], {
        'nodeId': service, 'modulePath': MODULE}, runner=_no_launch), 422)
    assert error.details['field'] == 'nodeId'


def test_an_asset_node_is_not_a_runnable_subject(store):
    """A module needs a host and port, so a bare target is refused rather than guessed at."""
    engagement_id, _technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    asset = next(node['id'] for node in store.db['engagements'][engagement_id]['nodes'].values()
                 if node['entityKind'] == 'asset')
    error = _raises(lambda: start_module_run(store, operator, engagement_id, {
        'nodeId': asset, 'modulePath': MODULE}, runner=_no_launch), 422)
    assert error.details['field'] == 'nodeId'


def test_a_role_without_module_run_cannot_launch(store):
    engagement_id, technology = _engagement(store)
    for user_id in ('usr_reader', 'usr_reviewer', 'usr_remediation'):
        _raises(lambda user_id=user_id: start_module_run(
            store, get_user(store, user_id), engagement_id,
            {'nodeId': technology, 'modulePath': MODULE}, runner=_no_launch), 403)


def test_a_session_becomes_a_critical_finding_and_the_run_becomes_evidence(store):
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    job = start_module_run(store, operator, engagement_id,
                           {'nodeId': technology, 'modulePath': MODULE},
                           runner=lambda target, path: [Outcome(True, 'session 3 opened')])
    assert job['status'] == 'running'
    assert job['identifier'] == '192.0.2.10' and job['port'] == 21

    finished = _wait(store, engagement_id, job['id'])
    assert finished['status'] == 'complete'
    assert finished['outcome'] == SESSION_OPENED
    assert finished['findingId'] and finished['evidenceId']

    graph = read_graph(store, operator, engagement_id)
    finding = next(node for node in graph['nodes'] if node['entityKind'] == 'finding')
    assert finding['entity']['severity'] == 'critical'
    assert 'session' in finding['entity']['title']
    evidence = next(node for node in graph['nodes'] if node['entityKind'] == 'evidence')
    assert MODULE in evidence['entity']['title']


def test_a_module_that_opens_no_session_is_an_attempt_not_a_finding(store):
    """Running a module and getting nothing is a result, but it is not a weakness."""
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    job = start_module_run(store, operator, engagement_id,
                           {'nodeId': technology, 'modulePath': MODULE},
                           runner=lambda target, path: [Outcome(False, 'no session')])
    finished = _wait(store, engagement_id, job['id'])
    assert finished['status'] == 'complete'
    assert finished['outcome'] == NO_SESSION
    assert finished['findingId'] is None
    assert finished['evidenceId'], 'the attempt is still recorded'
    kinds = {node['entityKind'] for node in
             read_graph(store, operator, engagement_id)['nodes']}
    assert 'finding' not in kinds


def test_a_failed_launch_leaves_the_engagement_usable(store):
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    before = len(read_graph(store, operator, engagement_id)['nodes'])

    def explode(_target, _module):
        raise RuntimeError('msfrpcd is not running')

    job = start_module_run(store, operator, engagement_id,
                           {'nodeId': technology, 'modulePath': MODULE}, runner=explode)
    finished = _wait(store, engagement_id, job['id'])
    assert finished['status'] == 'failed'
    assert 'msfrpcd is not running' in finished['error']['message']
    assert len(read_graph(store, operator, engagement_id)['nodes']) == before


def test_the_service_a_technology_was_observed_on_is_the_target(store):
    """A technology resolves to its service, because that is where the port lives."""
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    seen = {}

    def record(target, path):
        seen.update(target)
        return [Outcome(False, 'no session')]

    job = start_module_run(store, operator, engagement_id,
                           {'nodeId': technology, 'modulePath': MODULE}, runner=record)
    _wait(store, engagement_id, job['id'])
    assert seen == {'host': '192.0.2.10', 'port': 21}


def test_runs_are_listed_and_readable_per_engagement(store):
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    job = start_module_run(store, operator, engagement_id,
                           {'nodeId': technology, 'modulePath': MODULE},
                           runner=lambda target, path: [Outcome(False, 'no session')])
    _wait(store, engagement_id, job['id'])
    listed = list_module_runs(store, operator, engagement_id)
    assert [item['id'] for item in listed] == [job['id']]
    assert read_module_run(store, operator, engagement_id, job['id'])['modulePath'] == MODULE


def test_the_evidence_records_the_commands_and_the_metasploit_output(store):
    """A run's evidence must say what was executed and what MSF said, not just the outcome."""
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    commands = ['use unix/ftp/proftpd_modcopy_exec', 'set RHOSTS 192.0.2.10',
                'set PAYLOAD cmd/unix/reverse_perl', 'run']
    log = ('[*] 192.0.2.10:21 - Connected to FTP server\n'
           '[-] 192.0.2.10:21 - Failure copying PHP payload to website path, '
           'directory not writable?\n')
    job = start_module_run(store, operator, engagement_id,
                           {'nodeId': technology, 'modulePath': MODULE},
                           runner=lambda target, path: [Outcome(False, 'it failed',
                                                               commands=commands, log=log)])
    finished = _wait(store, engagement_id, job['id'])

    assert finished['commands'] == commands
    assert 'Connected to FTP server' in finished['log']

    from engage.evidence import read_evidence_content
    content = read_evidence_content(store, operator, engagement_id,
                                    finished['evidenceId'])['content']
    assert 'use unix/ftp/proftpd_modcopy_exec' in content, content
    assert 'set PAYLOAD cmd/unix/reverse_perl' in content
    assert 'directory not writable' in content
    assert 'Module run record' in content


def test_evidence_says_plainly_when_no_transcript_was_captured(store):
    engagement_id, technology = _engagement(store)
    operator = get_user(store, 'usr_operator')
    job = start_module_run(store, operator, engagement_id,
                           {'nodeId': technology, 'modulePath': MODULE},
                           runner=lambda target, path: [Outcome(False, 'no session')])
    finished = _wait(store, engagement_id, job['id'])

    from engage.evidence import read_evidence_content
    content = read_evidence_content(store, operator, engagement_id,
                                    finished['evidenceId'])['content']
    assert 'Not captured' in content
