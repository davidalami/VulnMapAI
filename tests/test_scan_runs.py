import json
import types
from datetime import datetime, timezone

import pytest

import main
from recon.scope import ScopeError, TargetScope
from constants import PenetrationTesterConstants, RetrievalConstants
from exploit.metasploit import ExploitCandidate, ExploitOutcome, ExploitRun
from orchestration.pentest import PenetrationTester
from orchestration.run_store import (
    create_scan_run,
    list_runs,
    service_filename,
    write_json_atomic,
)

IN_SCOPE = {
    'host': '10.0.0.5',
    'port': 80,
    'name': 'http',
    'product': 'Apache',
    'version': '2.4.49',
}

SECOND_SERVICE = {
    'host': '10.0.0.6',
    'port': 22,
    'name': 'ssh',
    'product': 'Apache',
    'version': '2.4.49',
}

OUT_OF_SCOPE = {
    'host': '192.168.0.9',
    'port': 80,
    'name': 'http',
    'product': 'Apache',
    'version': '2.4.49',
}

HOSTNAME = {
    'host': 'scanme.nmap.org',
    'port': 80,
    'name': 'http',
    'product': 'Apache',
    'version': '2.4.49',
}


class ScriptedScanner:
    """Stands in for NetworkScanner and yields whatever the test queued."""

    results = []
    observed_hosts = []
    created = []

    def __init__(self, targets, top_ports):
        self.targets = list(targets)
        self.top_ports = top_ports
        self.observed_hosts = list(ScriptedScanner.observed_hosts)
        ScriptedScanner.created.append(self)

    def execute_scan(self):
        return iter(ScriptedScanner.results)


class FailingScanner:
    """Raises before any discovery is produced."""

    def __init__(self, targets, top_ports):
        pass

    def execute_scan(self):
        raise RuntimeError('nmap failed')


class InterruptScanner:
    """Cancels the scan the way a keyboard interrupt would."""

    def __init__(self, targets, top_ports):
        pass

    def execute_scan(self):
        raise KeyboardInterrupt()


class RecordingExploitManager:
    """Records ranking calls and never starts Metasploit."""

    seen = []
    runs = []

    def __init__(self):
        pass

    def exploit_target(self, target, product, version, authorized_modules=None, cpe="",
                       authorize_all_modules=False):
        RecordingExploitManager.seen.append(
            (target, product, version, authorized_modules, authorize_all_modules))
        return ExploitOutcome(
            candidates=[ExploitCandidate(path='unix/http/example', name='example',
                                         version_confirmed=False, relevance=3)],
            runs=list(RecordingExploitManager.runs),
            ranking='heuristic',
        )


class RecordingAdvisor:
    """Supplies prose without an LLM. Advisory records come from the mocked lookup_advisories.

    `records` and `reason` are read by the patched lookup in the batch fixture, so these class
    attributes stay the single place a test controls what advisories a scan sees.
    """

    records = []
    reason = RetrievalConstants.REASON_NONE_FOUND

    def __init__(self, discovery_result, title, finding=None, **kwargs):
        self.discovery_result = discovery_result
        self.title = title
        self.finding = finding
        self.configured = True
        self.usage = {'prompt_tokens': 0, 'completion_tokens': 0}

    def summarize_discoveries(self, evidence_block):
        return 'summary'

    def advise_attack(self, evidence_block):
        return 'advice'


class BoomAdvisor(RecordingAdvisor):
    """Fails while the report is still in memory, before any service file should exist."""

    def summarize_discoveries(self, evidence_block):
        raise RuntimeError('llm down')


@pytest.fixture
def batch(monkeypatch, tmp_path):
    """Points a batch scan at tmp_path and replaces nmap, Metasploit, and the LLM."""
    ScriptedScanner.results = [IN_SCOPE]
    ScriptedScanner.observed_hosts = []
    ScriptedScanner.created = []
    RecordingExploitManager.seen = []
    RecordingExploitManager.runs = []
    RecordingAdvisor.records = []
    RecordingAdvisor.reason = RetrievalConstants.REASON_NONE_FOUND
    monkeypatch.setattr('orchestration.pentest.REPORT_DIR', tmp_path)
    monkeypatch.setattr('orchestration.pentest.NetworkScanner', ScriptedScanner)
    monkeypatch.setattr('orchestration.pentest.ExploitManager', RecordingExploitManager)
    monkeypatch.setattr('orchestration.pentest.Advisor', RecordingAdvisor)
    monkeypatch.setattr('orchestration.pentest.lookup_advisories',
                        lambda *a, **k: types.SimpleNamespace(
                            records=list(RecordingAdvisor.records), reason=RecordingAdvisor.reason,
                            match=''))
    # A configured endpoint, so prose runs and RecordingAdvisor is exercised. No request is made.
    monkeypatch.setenv('LLM_URL', 'http://llm.invalid/v1/chat/completions')
    monkeypatch.setenv('LLM_KEY', 'test-key')
    started = []
    monkeypatch.setattr(main.app, 'run', lambda **kwargs: started.append(kwargs))
    return {'root': tmp_path, 'started': started}


def _run_dirs(root):
    return sorted(path for path in root.iterdir() if path.is_dir())


def _only_run(root):
    runs = list_runs(root)
    assert len(runs) == 1
    return runs[0], root / runs[0]['id']


# --- run directory ---

def test_service_filename_uses_host_and_port():
    assert service_filename('10.0.0.5', 80) == '10.0.0.5_80.json'
    assert service_filename('FD00::1', 443) == 'fd00__1_443.json'
    assert service_filename('10.0.0.5', 53, 'udp') == '10.0.0.5_53_udp.json'


def test_service_filename_rejects_a_hostname_and_a_bad_port():
    with pytest.raises(ScopeError):
        service_filename('scanme.nmap.org', 80)
    with pytest.raises(ValueError):
        service_filename('10.0.0.5', 0)
    with pytest.raises(ValueError):
        service_filename('10.0.0.5', True)
    with pytest.raises(ValueError):
        service_filename('10.0.0.5', 53, 'sctp')


def test_atomic_write_leaves_nothing_when_serialization_fails(tmp_path, monkeypatch):
    destination = tmp_path / '10.0.0.5_80.json'

    def fail_after_a_partial_write(payload, handle):
        handle.write('{')
        raise RuntimeError('disk')

    monkeypatch.setattr('orchestration.run_store.json.dump', fail_after_a_partial_write)

    with pytest.raises(RuntimeError, match='disk'):
        write_json_atomic(destination, {'title': 'Apache'})

    assert list(tmp_path.iterdir()) == []


def test_run_record_starts_running_and_can_be_finished(tmp_path):
    run = create_scan_run(tmp_path, ['10.0.0.0/24'])
    record = json.loads((run.directory / 'run.json').read_text())

    assert record['targets'] == ['10.0.0.0/24']
    assert record['status'] == PenetrationTesterConstants.STATUS_RUNNING
    assert record['start']
    assert record['finish'] is None

    run.finish(PenetrationTesterConstants.STATUS_COMPLETED)
    finished = json.loads((run.directory / 'run.json').read_text())
    assert finished['status'] == PenetrationTesterConstants.STATUS_COMPLETED
    assert finished['finish'] >= finished['start']
    assert finished['targets'] == ['10.0.0.0/24']


def test_colliding_start_times_get_a_suffix(tmp_path, monkeypatch):
    frozen = datetime(2026, 12, 18, 6, 21, 30, 123456, tzinfo=timezone.utc)

    class Clock:
        @staticmethod
        def now(tz=None):
            return frozen

    monkeypatch.setattr('orchestration.run_store.datetime', Clock)
    (tmp_path / '20261218T062130123456Z').mkdir()

    run = create_scan_run(tmp_path, ['10.0.0.5/32'])

    assert run.directory.name == '20261218T062130123456Z-2'
    assert (run.directory / 'run.json').is_file()


def test_list_runs_returns_the_newest_start_first_and_skips_junk(tmp_path):
    def write(name, start, body=None):
        directory = tmp_path / name
        directory.mkdir()
        (directory / 'run.json').write_text(json.dumps(body or {
            'targets': ['10.0.0.0/24'],
            'start': start,
            'finish': start,
            'status': 'completed',
        }))

    write('older', '2026-01-01T00:00:00+00:00')
    write('newer', '2026-06-01T00:00:00+00:00')
    write('broken', '2026-07-01T00:00:00+00:00', body='{')
    (tmp_path / 'notes').mkdir()
    (tmp_path / 'Apache.json').write_text('{}')

    assert [item['id'] for item in list_runs(tmp_path)] == ['newer', 'older']


# --- batch scan ---

def test_scan_writes_one_file_per_host_and_port_and_keeps_older_runs(batch):
    older = batch['root'] / '20200101T000000000000Z'
    older.mkdir()
    (older / 'run.json').write_text(json.dumps({
        'targets': ['10.0.0.0/24'],
        'start': '2020-01-01T00:00:00+00:00',
        'finish': '2020-01-01T00:01:00+00:00',
        'status': 'completed',
    }))
    (older / '10.0.0.9_22.json').write_text('{}\n')
    (batch['root'] / 'Apache.json').write_text('{}\n')
    ScriptedScanner.results = [IN_SCOPE, SECOND_SERVICE, OUT_OF_SCOPE, HOSTNAME]

    scope = TargetScope.parse(['10.0.0.0/24', '10.1.1.5'])
    PenetrationTester(scope, 17, ['unix/ftp/proftpd_modcopy_exec'], report_root=batch['root']).scan_and_report()

    assert ScriptedScanner.created[-1].targets == ['10.0.0.0/24', '10.1.1.5/32']
    assert ScriptedScanner.created[-1].top_ports == 17
    summary, directory = _only_new_run(batch['root'])
    names = sorted(path.name for path in directory.iterdir())
    assert names == ['10.0.0.5_80.json', '10.0.0.6_22.json', 'run.json']
    assert summary['status'] == 'completed'
    assert summary['targets'] == ['10.0.0.0/24', '10.1.1.5/32']
    assert summary['finish']
    saved = json.loads((directory / '10.0.0.5_80.json').read_text())
    assert saved['title'] == 'Apache 2.4.49'
    assert saved['full_discovery_result']['host'] == '10.0.0.5'
    assert saved['full_discovery_result']['port'] == 80
    assert saved['finding']['identity'] == {
        'host': '10.0.0.5', 'port': 80, 'protocol': 'tcp',
        'product': 'Apache', 'version': '2.4.49', 'service': 'http', 'script': {}, 'cpe': '',
    }
    assert saved['finding']['candidates'] == [
        {'path': 'unix/http/example', 'version_confirmed': False, 'relevance': 3},
    ]
    assert saved['finding']['status'] == 'ranked'
    assert saved['finding']['proof_of_concept'] is None
    assert [call[0]['host'] for call in RecordingExploitManager.seen] == ['10.0.0.5', '10.0.0.6']
    assert RecordingExploitManager.seen[0][3] == ['unix/ftp/proftpd_modcopy_exec']
    assert (older / '10.0.0.9_22.json').is_file()
    assert (batch['root'] / 'Apache.json').is_file()


def test_advisories_are_stored_once_per_host_and_reachable_from_each_service(batch):
    record = {
        'id': 'CVE-2021-41773', 'source': 'nvd', 'url': 'https://nvd.nist.gov/vuln/detail/CVE-2021-41773',
        'title': 'Apache path traversal', 'summary': 'Apache HTTP Server 2.4.49.',
        'references': [], 'score': {'score': 7.5, 'vector': 'CVSS:3.1/AV:N', 'severity': 'high'},
        'cwe': ['CWE-22'],
    }
    RecordingAdvisor.records = [record]
    # The same host exposes the same product on two ports, so both findings cite the same advisory.
    ScriptedScanner.results = [
        {**IN_SCOPE, 'port': 80},
        {**IN_SCOPE, 'port': 443, 'name': 'https'},
    ]

    PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 1, report_root=batch['root']).scan_and_report()

    summary, directory = _only_run(batch['root'])
    # Stored once, with both ports attached, rather than copied into each service file.
    assert summary['advisories'] == {'10.0.0.5': [{**record, 'ports': [80, 443]}]}
    for name in ('10.0.0.5_80.json', '10.0.0.5_443.json'):
        saved = json.loads((directory / name).read_text())
        assert 'evidence' not in saved
        assert saved['finding']['advisory_ids'] == ['CVE-2021-41773']
    # The workspace reads these records back per service through advisories_for().
    from orchestration.run_store import advisories_for
    reattached = advisories_for(batch['root'], summary['id'], '10.0.0.5', 443)
    assert [item['id'] for item in reattached] == ['CVE-2021-41773']


def test_an_advisory_is_not_attached_to_a_port_it_did_not_match(batch):
    RecordingAdvisor.records = [{
        'id': 'CVE-2021-41773', 'source': 'nvd', 'url': 'https://nvd.nist.gov/vuln/detail/CVE-2021-41773',
        'title': 'Apache path traversal', 'summary': 'Apache HTTP Server 2.4.49.',
        'references': [], 'score': {}, 'cwe': [],
    }]
    ScriptedScanner.results = [{**IN_SCOPE, 'port': 80}]

    PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 1, report_root=batch['root']).scan_and_report()

    summary, _ = _only_run(batch['root'])
    from orchestration.run_store import advisories_for
    assert [item['id'] for item in advisories_for(batch['root'], summary['id'], '10.0.0.5', 80)] == [
        'CVE-2021-41773']
    assert advisories_for(batch['root'], summary['id'], '10.0.0.5', 443) == []
    assert advisories_for(batch['root'], summary['id'], '10.0.0.6', 80) == []


def _only_new_run(root):
    runs = [item for item in list_runs(root) if item['id'] != '20200101T000000000000Z']
    assert len(runs) == 1
    return runs[0], root / runs[0]['id']


def test_a_later_failure_keeps_only_service_files_that_finished(batch, monkeypatch):
    class SecondBoomAdvisor(RecordingAdvisor):
        def summarize_discoveries(self, evidence_block):
            if json.loads(self.discovery_result)['host'] == '10.0.0.6':
                raise RuntimeError('llm down')
            return super().summarize_discoveries(evidence_block)

    monkeypatch.setattr('orchestration.pentest.Advisor', SecondBoomAdvisor)
    ScriptedScanner.results = [IN_SCOPE, SECOND_SERVICE]

    with pytest.raises(RuntimeError, match='llm down'):
        PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 1, report_root=batch['root']).scan_and_report()

    summary, directory = _only_run(batch['root'])
    assert summary['status'] == 'failed'
    assert sorted(path.name for path in directory.iterdir()) == ['10.0.0.5_80.json', 'run.json']


def test_failed_report_writes_no_service_file(batch, monkeypatch):
    monkeypatch.setattr('orchestration.pentest.Advisor', BoomAdvisor)
    scope = TargetScope.parse(['10.0.0.0/24'])

    with pytest.raises(RuntimeError, match='llm down'):
        PenetrationTester(scope, 1, report_root=batch['root']).scan_and_report()

    summary, directory = _only_run(batch['root'])
    assert summary['status'] == 'failed'
    assert summary['finish']
    assert [path.name for path in directory.iterdir()] == ['run.json']


def test_coverage_records_lookup_ranking_and_a_host_with_no_open_ports(batch):
    RecordingAdvisor.records = []
    RecordingAdvisor.reason = RetrievalConstants.REASON_GENERIC_SERVICE
    ScriptedScanner.results = [IN_SCOPE]
    ScriptedScanner.observed_hosts = ['10.0.0.5', '10.0.0.8']

    PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 17, report_root=batch['root']).scan_and_report()

    summary, directory = _only_run(batch['root'])
    record = json.loads((directory / 'run.json').read_text())
    rows = {row['host']: row for row in record['coverage']}
    assert set(rows) == {'10.0.0.5', '10.0.0.8'}
    assert rows['10.0.0.5']['ports_requested'] == 17
    assert rows['10.0.0.5']['ports_open'] == [{'port': 80, 'protocol': 'tcp'}]
    assert rows['10.0.0.5']['services'] == [{
        'port': 80,
        'protocol': 'tcp',
        'advisory_lookup': 'skipped',
        'advisory_reason': RetrievalConstants.REASON_GENERIC_SERVICE,
        'ranking': 'heuristic',
    }]
    assert rows['10.0.0.8']['ports_open'] == []
    assert rows['10.0.0.8']['services'] == []
    assert '10.0.0.8: requested 17 TCP ports; no open ports.' in record['summary']
    assert 'advisory lookup skipped' in record['summary']
    assert RetrievalConstants.REASON_GENERIC_SERVICE in record['summary']
    assert 'ranking used the local heuristic' in record['summary']
    assert summary['summary'] == record['summary']
    assert not (directory / '10.0.0.8_80.json').exists()


def test_a_completed_scan_of_one_address_records_that_host_when_nothing_answered(batch):
    ScriptedScanner.results = []
    ScriptedScanner.observed_hosts = []

    PenetrationTester(TargetScope.parse(['10.0.0.5']), 4, report_root=batch['root']).scan_and_report()

    _, directory = _only_run(batch['root'])
    record = json.loads((directory / 'run.json').read_text())
    assert record['status'] == 'completed'
    assert record['coverage'] == [{
        'host': '10.0.0.5',
        'ports_requested': 4,
        'protocols': ['tcp'],
        'ports_open': [],
        'services': [],
    }]
    assert '10.0.0.5: requested 4 TCP ports; no open ports.' in record['summary']
    assert [path.name for path in directory.iterdir()] == ['run.json']


def test_summary_lists_stored_advisories_and_a_lookup_that_ran(batch):
    record = {
        'id': 'CVE-2021-41773', 'source': 'nvd', 'url': 'https://nvd.nist.gov/vuln/detail/CVE-2021-41773',
        'title': 'Apache path traversal', 'summary': 'Apache HTTP Server 2.4.49.',
        'references': [], 'score': {}, 'cwe': [],
    }
    RecordingAdvisor.records = [record]
    ScriptedScanner.results = [IN_SCOPE]

    PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 1, report_root=batch['root']).scan_and_report()

    _, directory = _only_run(batch['root'])
    saved = json.loads((directory / 'run.json').read_text())
    assert saved['coverage'][0]['services'][0]['advisory_lookup'] == 'ran'
    assert saved['coverage'][0]['services'][0]['advisory_reason'] == ''
    assert 'advisory lookup ran' in saved['summary']
    assert 'CVE-2021-41773 on 10.0.0.5 ports 80' in saved['summary']


def test_failed_version_detection_keeps_the_pass_one_open_port(batch, monkeypatch):
    class VersionFailScanner(ScriptedScanner):
        def __init__(self, targets, top_ports):
            super().__init__(targets, top_ports)
            self.observed_hosts = ['10.0.0.5']
            self.open_ports = [{'host': '10.0.0.5', 'port': 80, 'protocol': 'tcp'}]

        def execute_scan(self):
            raise RuntimeError('version detection failed')

    monkeypatch.setattr('orchestration.pentest.NetworkScanner', VersionFailScanner)

    with pytest.raises(RuntimeError, match='version detection failed'):
        PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 17, report_root=batch['root']).scan_and_report()

    _, directory = _only_run(batch['root'])
    saved = json.loads((directory / 'run.json').read_text())
    assert saved['status'] == 'failed'
    assert saved['coverage'] == [{
        'host': '10.0.0.5',
        'ports_requested': 17,
        'protocols': ['tcp'],
        'ports_open': [{'port': 80, 'protocol': 'tcp'}],
        'services': [],
    }]
    assert 'no open ports' not in saved['summary']
    assert 'open 80/tcp' in saved['summary']
    assert 'advisory lookup and ranking did not finish' in saved['summary']


def test_a_failed_scan_keeps_coverage_for_hosts_already_checked(batch, monkeypatch):
    class SecondBoomAdvisor(RecordingAdvisor):
        def summarize_discoveries(self, evidence_block):
            if json.loads(self.discovery_result)['host'] == '10.0.0.6':
                raise RuntimeError('llm down')
            return super().summarize_discoveries(evidence_block)

    monkeypatch.setattr('orchestration.pentest.Advisor', SecondBoomAdvisor)
    ScriptedScanner.results = [IN_SCOPE, SECOND_SERVICE]
    ScriptedScanner.observed_hosts = ['10.0.0.5']

    with pytest.raises(RuntimeError, match='llm down'):
        PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 1, report_root=batch['root']).scan_and_report()

    _, directory = _only_run(batch['root'])
    saved = json.loads((directory / 'run.json').read_text())
    assert saved['status'] == 'failed'
    rows = {row['host']: row for row in saved['coverage']}
    assert rows['10.0.0.5']['services'][0]['advisory_lookup'] == 'ran'
    assert rows['10.0.0.6']['ports_open'] == [{'port': 22, 'protocol': 'tcp'}]
    assert rows['10.0.0.6']['services'][0]['advisory_lookup'] == 'pending'
    assert saved['summary'].startswith('The scan did not finish.')
    assert '10.0.0.8' not in rows


# --- LLM-assisted fingerprinting ---

_GITEA = {
    'host': '10.0.0.5', 'port': 3000, 'name': 'http',
    'product': 'Golang net/http server', 'version': '',
    'script': {'http-title': 'Gitea: Git with a cup of tea',
               'http-set-cookie': 'i_like_gitea=abc; Path=/'},
}


def test_the_model_refines_a_generic_service_fingerprint(batch):
    ScriptedScanner.results = [dict(_GITEA)]
    seen = {}

    def fake_fingerprint(identity, evidence):
        seen['identity'] = identity
        seen['evidence'] = evidence
        return {'service': 'http', 'product': 'Gitea', 'version': '1.21.3', 'cpe': '',
                'confidence': 'high', 'reason': 'The http-title and i_like_gitea cookie identify Gitea.'}

    PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 17, report_root=batch['root'],
                      fingerprint=fake_fingerprint, enable_fingerprint=True).scan_and_report()

    _, directory = _only_run(batch['root'])
    saved = json.loads((directory / '10.0.0.5_3000.json').read_text())
    identity = saved['finding']['identity']
    assert identity['product'] == 'Gitea' and identity['version'] == '1.21.3'
    assert saved['title'] == 'Gitea 1.21.3'
    # The reasoning is recorded as an observation, never silently applied.
    assert 'ai-fingerprint' in identity['script']
    assert 'Gitea' in identity['script']['ai-fingerprint'] and 'nmap read this as' in identity['script']['ai-fingerprint']
    # The model saw nmap's own evidence, and the refined product reached the exploit ranker.
    assert 'i_like_gitea' in seen['evidence']
    assert RecordingExploitManager.seen[0][1] == 'Gitea'


def test_fingerprinting_is_skipped_when_no_model_is_configured(batch):
    ScriptedScanner.results = [dict(_GITEA)]

    def must_not_run(identity, evidence):
        raise AssertionError('the model must not be called when fingerprinting is off')

    PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 17, report_root=batch['root'],
                      fingerprint=must_not_run, enable_fingerprint=False).scan_and_report()

    _, directory = _only_run(batch['root'])
    identity = json.loads((directory / '10.0.0.5_3000.json').read_text())['finding']['identity']
    assert identity['product'] == 'Golang net/http server'
    assert 'ai-fingerprint' not in identity['script']


def test_a_low_confidence_or_empty_refinement_keeps_nmaps_identity(batch):
    ScriptedScanner.results = [dict(_GITEA)]

    PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 17, report_root=batch['root'],
                      enable_fingerprint=True,
                      fingerprint=lambda i, e: {'product': 'Gitea', 'confidence': 'low', 'reason': 'maybe'}).scan_and_report()

    _, directory = _only_run(batch['root'])
    identity = json.loads((directory / '10.0.0.5_3000.json').read_text())['finding']['identity']
    assert identity['product'] == 'Golang net/http server'  # low confidence is not applied
    assert 'ai-fingerprint' not in identity['script']


def test_a_confidently_identified_service_is_not_sent_to_the_model(batch):
    # Nmap already names a specific, non-web product, so there is nothing to refine.
    ScriptedScanner.results = [{'host': '10.0.0.5', 'port': 22, 'name': 'ssh', 'product': 'OpenSSH',
                                'version': '9.6p1', 'script': {'ssh-hostkey': 'ssh-ed25519 AAAA...'}}]

    def must_not_run(identity, evidence):
        raise AssertionError('a well-identified service must not be refined')

    PenetrationTester(TargetScope.parse(['10.0.0.0/24']), 17, report_root=batch['root'],
                      fingerprint=must_not_run, enable_fingerprint=True).scan_and_report()

    _, directory = _only_run(batch['root'])
    identity = json.loads((directory / '10.0.0.5_22.json').read_text())['finding']['identity']
    assert identity['product'] == 'OpenSSH'
