import json
import types
from datetime import datetime, timezone

import pytest

import main
import webapp.app as webapp
from advising.finding import HostAdvisories
from attack.scope import ScopeError, TargetScope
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

    # The viewer puts the records back for the service that cites them.
    webapp.app.config['REPORT_FOLDER'] = str(batch['root'])
    body = webapp.app.test_client().get(f"/run/{summary['id']}/10.0.0.5_443.json").get_data(as_text=True)
    assert 'CVE-2021-41773' in body
    assert 'CVSS 7.5' in body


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


def test_failed_scan_exits_nonzero_and_does_not_serve(batch, monkeypatch, capsys):
    monkeypatch.setattr('orchestration.pentest.NetworkScanner', FailingScanner)

    code = main.run(['--scope', '10.0.0.0/24', '--top_ports', '1'])

    assert code == 1
    assert 'nmap failed' in capsys.readouterr().out
    assert batch['started'] == []
    summary, directory = _only_run(batch['root'])
    assert summary['status'] == 'failed'
    assert [path.name for path in directory.iterdir()] == ['run.json']


def test_cancelled_scan_is_recorded_as_failed(batch, monkeypatch):
    monkeypatch.setattr('orchestration.pentest.NetworkScanner', InterruptScanner)

    code = main.run(['--scope', '10.0.0.0/24', '--top_ports', '1', '--no-serve'])

    assert code == 130
    assert list_runs(batch['root'])[0]['status'] == 'failed'


def test_no_serve_exits_zero_without_starting_the_viewer(batch):
    code = main.run(['--scope', '10.0.0.0/24', '--top_ports', '17', '--no-serve'])

    assert code == 0
    assert batch['started'] == []
    summary, directory = _only_run(batch['root'])
    assert summary['status'] == 'completed'
    assert summary['targets'] == ['10.0.0.0/24']
    assert (directory / '10.0.0.5_80.json').is_file()
    assert ScriptedScanner.created[-1].top_ports == 17


def test_completed_scan_starts_the_viewer(batch):
    code = main.run(['--scope', '10.0.0.5', '--top_ports', '1'])

    assert code == 0
    assert batch['started'] == [{'debug': False, 'host': '127.0.0.1', 'port': 1337}]
    assert list_runs(batch['root'])[0]['targets'] == ['10.0.0.5/32']


def test_the_viewer_address_can_be_opened_up_explicitly(batch, monkeypatch):
    monkeypatch.setenv('VULNMAPAI_HOST', '0.0.0.0')

    assert main.run(['--scope', '10.0.0.5', '--top_ports', '1']) == 0
    assert batch['started'] == [{'debug': False, 'host': '0.0.0.0', 'port': 1337}]


def test_unbounded_scope_warns_and_still_scans(batch, capsys):
    code = main.run(['--scope', '0.0.0.0/0', '--top_ports', '1', '--no-serve'])

    assert code == 0
    assert 'every address' in capsys.readouterr().out
    assert list_runs(batch['root'])[0]['status'] == 'completed'


def test_hostname_scope_is_rejected_before_a_run_is_written(batch, capsys):
    code = main.run(['--scope', 'localhost', '--top_ports', '1', '--no-serve'])

    assert code == 2
    assert 'not a valid CIDR' in capsys.readouterr().out
    assert list(batch['root'].iterdir()) == []


def test_invalid_scope_is_rejected_before_a_run_is_written(batch):
    code = main.run(['--scope', '10.0.0.0/99', '--no-serve'])

    assert code == 2
    assert list(batch['root'].iterdir()) == []


def test_positional_targets_are_rejected(capsys):
    with pytest.raises(SystemExit) as caught:
        main.run(['10.0.0.1', '--scope', '10.0.0.0/24'])

    assert caught.value.code == 2
    assert '--scope' in capsys.readouterr().err


def test_batch_requires_scope(capsys):
    with pytest.raises(SystemExit) as caught:
        main.run(['--top_ports', '1'])

    assert caught.value.code == 2
    assert '--scope' in capsys.readouterr().err


def test_serve_starts_the_viewer_without_scanning(batch):
    webapp.app.config['REPORT_FOLDER'] = str(batch['root'])
    webapp.app.config['OPEN_RUN'] = 'stale'
    before = sorted(path.name for path in batch['root'].iterdir())

    code = main.run(['--serve'])

    assert code == 0
    assert batch['started'] == [{'debug': False, 'host': '127.0.0.1', 'port': 1337}]
    assert sorted(path.name for path in batch['root'].iterdir()) == before
    assert ScriptedScanner.created == []
    assert webapp.app.config['OPEN_RUN'] is None


def test_serve_opens_the_named_run(batch):
    _write_run(batch['root'], 'older', '2026-01-01T00:00:00+00:00', {
        '10.0.0.1_80.json': {
            'title': 'older service', 'exploits': [], 'discoveries': '', 'advise': '',
            'full_discovery_result': {'host': '10.0.0.1', 'port': 80},
        },
    })
    _write_run(batch['root'], 'newer', '2026-06-01T00:00:00+00:00', {
        '10.0.0.8_22.json': {
            'title': 'newer service', 'exploits': [], 'discoveries': '', 'advise': '',
            'full_discovery_result': {'host': '10.0.0.8', 'port': 22},
        },
    })
    webapp.app.config['REPORT_FOLDER'] = str(batch['root'])

    code = main.run(['--serve', 'older'])

    assert code == 0
    assert batch['started'] == [{'debug': False, 'host': '127.0.0.1', 'port': 1337}]
    assert ScriptedScanner.created == []
    body = webapp.app.test_client().get('/').get_data(as_text=True)
    assert '/run/older/10.0.0.1_80.json' in body
    assert '10.0.0.8_22.json' not in body
    webapp.app.config['OPEN_RUN'] = None


def test_serve_unknown_run_exits_without_starting_the_viewer(batch, capsys):
    webapp.app.config['REPORT_FOLDER'] = str(batch['root'])

    code = main.run(['--serve', 'missing'])

    assert code == 2
    assert "Scan 'missing' was not found." in capsys.readouterr().out
    assert batch['started'] == []
    assert ScriptedScanner.created == []


def test_serve_rejects_scan_flags(batch, capsys):
    with pytest.raises(SystemExit) as caught:
        main.run(['--serve', '--scope', '10.0.0.0/24'])

    assert caught.value.code == 2
    assert '--scope' in capsys.readouterr().err
    assert ScriptedScanner.created == []
    assert list(batch['root'].iterdir()) == []


def test_no_serve_is_rejected_for_interactive_mode(capsys):
    with pytest.raises(SystemExit) as caught:
        main.run(['--interactive', '--scope', '10.0.0.0/24', '--no-serve'])

    assert caught.value.code == 2
    assert '--no-serve' in capsys.readouterr().err


def test_ipv6_discovery_is_named_by_host_and_port(batch):
    ScriptedScanner.results = [{
        'host': 'fd00::1',
        'port': 443,
        'name': 'https',
        'product': 'nginx',
        'version': '1.18',
    }]

    code = main.run(['--scope', 'fd00::/64', '--top_ports', '1', '--no-serve', '--ipv6'])

    assert code == 0
    _, directory = _only_run(batch['root'])
    assert (directory / 'fd00__1_443.json').is_file()
    assert ScriptedScanner.created[-1].targets == ['fd00::/64']
    assert ScriptedScanner.created[-1].ipv6 is True


def test_ipv6_scope_is_refused_without_the_flag(batch, capsys):
    code = main.run(['--scope', 'fd00::/64', '--top_ports', '1', '--no-serve'])

    assert code == 2
    assert '--ipv6' in capsys.readouterr().out
    assert list_runs(batch['root']) == []


def test_batch_scan_saves_nmap_output_in_the_run_directory(batch):
    code = main.run(['--scope', '10.0.0.5', '--top_ports', '1', '--no-serve'])

    assert code == 0
    _, directory = _only_run(batch['root'])
    scanner = ScriptedScanner.created[-1]
    assert scanner.output_dir == directory
    assert scanner.udp is False
    assert scanner.ipv6 is False


def test_tcp_and_udp_on_the_same_port_keep_separate_reports(batch):
    ScriptedScanner.results = [
        {'host': '10.0.0.5', 'port': 53, 'protocol': 'tcp', 'name': 'domain',
         'product': 'dnsmasq', 'version': '2.80'},
        {'host': '10.0.0.5', 'port': 53, 'protocol': 'udp', 'name': 'domain',
         'product': 'dnsmasq', 'version': '2.80'},
    ]

    code = main.run(['--scope', '10.0.0.5', '--top_ports', '1', '--no-serve', '--udp'])

    assert code == 0
    _, directory = _only_run(batch['root'])
    assert (directory / '10.0.0.5_53.json').is_file()
    assert (directory / '10.0.0.5_53_udp.json').is_file()
    tcp = json.loads((directory / '10.0.0.5_53.json').read_text())
    udp = json.loads((directory / '10.0.0.5_53_udp.json').read_text())
    assert tcp['finding']['identity']['protocol'] == 'tcp'
    assert udp['finding']['identity']['protocol'] == 'udp'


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


def test_udp_flag_is_passed_to_the_scanner(batch):
    code = main.run(['--scope', '10.0.0.5', '--top_ports', '1', '--no-serve', '--udp'])

    assert code == 0
    assert ScriptedScanner.created[-1].udp is True


# --- viewer ---

def _write_run(root, run_id, start, services, status='completed', finish='__default__'):
    directory = root / run_id
    directory.mkdir()
    (directory / 'run.json').write_text(json.dumps({
        'targets': ['10.0.0.0/24'],
        'start': start,
        'finish': start if finish == '__default__' else finish,
        'status': status,
    }))
    for name, payload in services.items():
        (directory / name).write_text(json.dumps(payload))
    return directory


@pytest.fixture
def viewer(tmp_path):
    """A Flask client whose report folder holds two runs and one stray file."""
    _write_run(tmp_path, 'older', '2026-01-01T00:00:00+00:00', {
        '10.0.0.1_80.json': {
            'title': 'older service', 'exploits': [], 'discoveries': '', 'advise': '',
            'full_discovery_result': {'host': '10.0.0.1', 'port': 80},
        },
    })
    _write_run(tmp_path, 'newer', '2026-06-01T00:00:00+00:00', {
        '10.0.0.8_22.json': {
            'title': 'newer service', 'exploits': [], 'discoveries': '', 'advise': '',
            'full_discovery_result': {'host': '10.0.0.8', 'port': 22},
        },
    })
    (tmp_path / 'Apache.json').write_text(json.dumps({'title': 'stray'}))
    (tmp_path / 'broken').mkdir()
    (tmp_path / 'broken' / 'run.json').write_text('{')
    webapp.app.config['REPORT_FOLDER'] = str(tmp_path)
    webapp.app.config['OPEN_RUN'] = None
    return webapp.app.test_client()


def test_index_opens_the_latest_run_and_lists_the_others(viewer):
    body = viewer.get('/').get_data(as_text=True)

    assert '/run/newer/10.0.0.8_22.json' in body
    assert 'newer service' not in body
    assert '10.0.0.1_80.json' not in body
    assert '/run/older' in body
    assert '(open)' in body
    assert 'Apache.json' not in body
    assert 'No scans yet.' not in body


def test_older_run_page_lists_only_that_run(viewer):
    body = viewer.get('/run/older').get_data(as_text=True)

    assert '/run/older/10.0.0.1_80.json' in body
    assert '10.0.0.8_22.json' not in body


def test_service_page_renders_the_stored_report(viewer):
    body = viewer.get('/run/newer/10.0.0.8_22.json').get_data(as_text=True)

    assert 'newer service' in body
    assert 'Back to this scan' in body
    assert 'href="/run/newer"' in body


def test_a_report_written_before_findings_still_renders(tmp_path):
    """Older reports carry their own evidence and a plain exploits list, with no finding block."""
    _write_run(tmp_path, 'old', '2026-01-01T00:00:00+00:00', {
        '10.0.0.1_80.json': {
            'title': 'legacy service',
            'exploits': ['unix/http/x [version-confirmed]'],
            'discoveries': 'd', 'advise': 'a',
            'evidence': [{'id': 'CVE-2021-41773', 'source': 'osv', 'url': 'https://osv.dev/vulnerability/x',
                          'title': 't', 'summary': 's', 'references': []}],
            'full_discovery_result': {'host': '10.0.0.1', 'port': 80},
        },
    })
    webapp.app.config['REPORT_FOLDER'] = str(tmp_path)
    body = webapp.app.test_client().get('/run/old/10.0.0.1_80.json').get_data(as_text=True)

    assert 'legacy service' in body
    assert 'unix/http/x [version-confirmed]' in body
    # Its own evidence list survives, rather than being replaced by an empty lookup.
    assert 'https://osv.dev/vulnerability/x' in body


def test_missing_run_and_run_record_are_not_reports(viewer):
    assert viewer.get('/run/missing').status_code == 404
    assert viewer.get('/run/newer/run.json').status_code == 404
    assert viewer.get('/run/newer/../Apache.json').status_code == 404


def test_empty_report_folder_says_there_are_no_scans(tmp_path):
    webapp.app.config['REPORT_FOLDER'] = str(tmp_path)
    body = webapp.app.test_client().get('/').get_data(as_text=True)

    assert 'No scans yet.' in body


def test_run_page_shows_coverage_for_a_host_with_no_open_ports(tmp_path):
    directory = tmp_path / 'covered'
    directory.mkdir()
    (directory / 'run.json').write_text(json.dumps({
        'targets': ['10.0.0.0/24'],
        'start': '2026-06-01T00:00:00+00:00',
        'finish': '2026-06-01T00:01:00+00:00',
        'status': 'completed',
        'summary': 'Checked 1 host.\n10.0.0.8: requested 17 TCP ports; no open ports.',
        'coverage': [{
            'host': '10.0.0.8',
            'ports_requested': 17,
            'protocols': ['tcp'],
            'ports_open': [],
            'services': [],
        }],
    }))
    webapp.app.config['REPORT_FOLDER'] = str(tmp_path)

    body = webapp.app.test_client().get('/run/covered').get_data(as_text=True)

    assert 'Scan summary' in body
    assert '10.0.0.8: requested 17 TCP ports; no open ports.' in body
    assert 'no open ports' in body
    assert 'No services were recorded.' in body


def test_running_run_with_no_services_is_listed(tmp_path):
    _write_run(
        tmp_path, 'open-run', '2026-06-01T00:00:00+00:00', {},
        status='running', finish=None,
    )
    webapp.app.config['REPORT_FOLDER'] = str(tmp_path)

    body = webapp.app.test_client().get('/').get_data(as_text=True)

    assert 'Status: running' in body
    assert 'not yet' in body
    assert 'No services were recorded.' in body


def test_index_offers_compare_when_two_runs_exist(viewer):
    body = viewer.get('/').get_data(as_text=True)

    assert 'href="/compare"' in body
    assert 'name="left"' in body
    assert 'name="right"' in body


def test_compare_page_reports_change_from_the_earlier_run(viewer):
    body = viewer.get('/compare/newer/older').get_data(as_text=True)

    assert 'Earlier: older' in body
    assert 'Later: newer' in body
    assert '10.0.0.8 22/tcp' in body
    assert '10.0.0.1 80/tcp' in body


def test_compare_rejects_a_missing_run_and_the_same_run_twice(viewer):
    assert viewer.get('/compare/missing/newer').status_code == 404
    assert viewer.get('/compare/newer/newer').status_code == 404
    assert viewer.get('/compare/newer/../older').status_code == 404


def test_compare_rejects_a_run_that_is_still_running(tmp_path):
    _write_run(tmp_path, 'older', '2026-01-01T00:00:00+00:00', {
        '10.0.0.1_80.json': {
            'title': 'older service', 'exploits': [], 'discoveries': '', 'advise': '',
            'full_discovery_result': {'host': '10.0.0.1', 'port': 80},
        },
    })
    _write_run(
        tmp_path, 'open-run', '2026-06-01T00:00:00+00:00', {},
        status='running', finish=None,
    )
    webapp.app.config['REPORT_FOLDER'] = str(tmp_path)
    webapp.app.config['OPEN_RUN'] = None
    client = webapp.app.test_client()

    assert client.get('/compare/older/open-run').status_code == 404
    body = client.get('/compare').get_data(as_text=True)
    assert 'open-run' not in body
    assert 'Two saved scans are needed before they can be compared.' in body
