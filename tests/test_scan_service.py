"""Tests for the shared scan engine: de-duplication, caching, and that a scan with no model key
still ranks modules and looks up advisories."""

import json
import types

import pytest

from orchestration.run_store import create_scan_run
from orchestration.scan_service import dedupe_networks, run_scan


def _net(text):
    import ipaddress
    return ipaddress.ip_network(text, strict=False)


def test_overlapping_and_duplicate_networks_are_scanned_once():
    networks = [_net('10.0.0.0/24'), _net('10.0.0.0/24'), _net('10.0.0.5/32'),
                _net('10.1.0.0/16'), _net('10.1.2.3/32')]
    assert [str(n) for n in dedupe_networks(networks)] == ['10.0.0.0/24', '10.1.0.0/16']


class _Candidate:
    def __init__(self, path, version_confirmed=False, relevance=0.9):
        self.path = path
        self.version_confirmed = version_confirmed
        self.relevance = relevance


class _Outcome:
    def __init__(self, ranking='heuristic'):
        self.candidates = [_Candidate('exploit/linux/http/sample', version_confirmed=True)]
        self.runs = []
        self.ranking = ranking

    def proof_of_concept(self):
        return None


class _CountingManager:
    """An exploit manager that ranks without a module index or Metasploit, and counts calls."""

    def __init__(self):
        self.calls = 0

    def exploit_target(self, target, product, version, authorized_modules, cpe='',
                       authorize_all_modules=False):
        self.calls += 1
        return _Outcome()


class _Scanner:
    """A scanner double: two hosts running the same service, no network."""

    def __init__(self, results):
        self._results = results
        self.observed_hosts = sorted({r['host'] for r in results})
        self.open_ports = [{'host': r['host'], 'port': r['port'], 'protocol': 'tcp'} for r in results]
        self.top_ports = 100
        self.udp = False
        self.ipv6 = False
        self.output_dir = None

    def execute_scan(self):
        for result in self._results:
            yield result


@pytest.fixture()
def offline(monkeypatch):
    """Advisory lookup returns one record without touching the network."""
    monkeypatch.setattr('orchestration.pentest.lookup_advisories',
                        lambda *a, **k: types.SimpleNamespace(
                            records=[{'id': 'CVE-2024-0001', 'source': 'nvd', 'url': 'https://x/'}],
                            reason='', match=''))
    for name in ('LLM_URL', 'LLM_KEY', 'BASETEN_API_KEY'):
        monkeypatch.delenv(name, raising=False)


def _run(tmp_path, results, **kwargs):
    manager = _CountingManager()
    run = run_scan(['192.0.2.0/24'], top_ports=100, report_root=tmp_path / 'report',
                   scanner=_Scanner(results), exploit_manager=manager, enable_prose=False,
                   **kwargs)
    return run, manager


def test_a_scan_without_a_model_still_ranks_and_looks_up_advisories(tmp_path, offline):
    run, _ = _run(tmp_path, [{'host': '192.0.2.10', 'port': 8080, 'protocol': 'tcp',
                              'name': 'http', 'product': 'Acme', 'version': '1.0', 'script': {},
                              'cpe': ''}])
    report = json.loads((run.directory / '192.0.2.10_8080.json').read_text())
    assert report['finding']['candidates'], 'modules were ranked with no LLM key'
    assert report['finding']['advisory_ids'] == ['CVE-2024-0001']
    assert report['discoveries'] == '' and report['advise'] == '', 'no prose without a model'
    record = json.loads((run.directory / 'run.json').read_text())
    assert record['coverage'][0]['services'][0]['advisory_lookup'] == 'ran'
    assert 'usage' in record


def test_the_same_service_on_two_hosts_is_enriched_once(tmp_path, offline):
    results = [{'host': '192.0.2.10', 'port': 8080, 'protocol': 'tcp', 'name': 'http',
                'product': 'Acme', 'version': '1.0', 'script': {}, 'cpe': ''},
               {'host': '192.0.2.11', 'port': 8080, 'protocol': 'tcp', 'name': 'http',
                'product': 'Acme', 'version': '1.0', 'script': {}, 'cpe': ''}]
    run, manager = _run(tmp_path, results)
    assert manager.calls == 1, 'ranking is reused across hosts with the same service identity'
    for host in ('192.0.2.10', '192.0.2.11'):
        report = json.loads((run.directory / '{}_8080.json'.format(host)).read_text())
        assert report['finding']['identity']['host'] == host
        assert report['finding']['candidates'], 'both hosts carry the shared ranking'


def test_prose_is_skipped_when_disabled_without_building_an_advisor(tmp_path, offline):
    def forbidden_factory(*args, **kwargs):
        raise AssertionError('the advisor must not be built when prose is off')

    run, _ = _run(tmp_path, [{'host': '192.0.2.10', 'port': 8080, 'protocol': 'tcp',
                              'name': 'http', 'product': 'Acme', 'version': '1.0', 'script': {},
                              'cpe': ''}], advisor_factory=forbidden_factory)
    assert json.loads((run.directory / '192.0.2.10_8080.json').read_text())['advise'] == ''


def test_a_cancel_flag_stops_the_scan_and_marks_the_run_failed(tmp_path, offline):
    from orchestration.scan_service import ScanCancelled
    results = [{'host': '192.0.2.10', 'port': 8080, 'protocol': 'tcp', 'name': 'http',
                'product': 'Acme', 'version': '1.0', 'script': {}, 'cpe': ''}]
    run = create_scan_run(tmp_path / 'report', ['192.0.2.0/24'])
    with pytest.raises(ScanCancelled):
        _run(tmp_path, results, run=run, cancelled=lambda: True)
    assert json.loads((run.directory / 'run.json').read_text())['status'] == 'failed'
