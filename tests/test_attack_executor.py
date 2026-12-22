import pytest

from attack.actions import ACTION_FINISH, ACTION_RUN_EXPLOIT, ACTION_SCAN, ACTION_SUGGEST_EXPLOITS, ACTION_SUMMARIZE, Action
from recon.async_scanner import ScanFailed
from attack.executor import ActionExecutor
from attack.policy import ActionPolicy
from attack.scope import TargetScope
from attack.state import AssessmentState
from constants import RetrievalConstants
from exploit.metasploit import ExploitCandidate, ExploitOutcome, ExploitRun

SCOPE = TargetScope.parse(['10.10.10.0/24'])
HOST = '10.10.10.5'
MODULE = 'unix/ftp/proftpd_modcopy_exec'


class FakeScanner:
    """Stands in for NetworkScanner, recording what it was asked to do."""

    instances = []

    def __init__(self, host, top_ports, results=None):
        self.host = host
        self.top_ports = top_ports
        self.results = results if results is not None else [
            {'host': host, 'port': 21, 'name': 'ftp', 'product': 'ProFTPD', 'version': '1.3.3c'},
            {'host': host, 'port': 80, 'name': 'http', 'product': 'Apache httpd', 'version': '2.4.49'},
        ]
        FakeScanner.instances.append(self)

    def execute_scan(self):
        return iter(self.results)


class FakeExploitManager:
    """Stands in for ExploitManager and records every execution request."""

    def __init__(self, candidates=None, runs=None):
        self.candidates = candidates if candidates is not None else [
            ExploitCandidate(path=MODULE, name='ProFTPD', version_confirmed=True, relevance=7),
            ExploitCandidate(path='unix/ftp/other', name='ftp', version_confirmed=False, relevance=1),
        ]
        self.runs = runs if runs is not None else []
        self.calls = []
        self.find_calls = []

    def find_candidate_modules(self, service, version, cpe=""):
        self.find_calls.append((service, version))
        return self.candidates

    def exploit_target(self, target, product, version, authorized_modules=None, cpe="",
                       authorize_all_modules=False):
        self.calls.append({'target': dict(target), 'product': product, 'version': version,
                           'authorized_modules': list(authorized_modules or []),
                           'authorize_all_modules': authorize_all_modules})
        return ExploitOutcome(candidates=list(self.candidates), runs=list(self.runs))


class FakeAdvisoryLookup:
    """Returns a scripted lookup without touching the network."""

    def __init__(self, records=None, reason=RetrievalConstants.REASON_NONE_FOUND, match=""):
        self.records = list(records or [])
        self.reason = '' if self.records else reason
        self.match = match or ""
        self.calls = []

    def __call__(self, identity):
        self.calls.append(identity)
        return self


@pytest.fixture(autouse=True)
def reset_scanners():
    FakeScanner.instances = []


def build(authorized_modules=(), auto_approve=False, authorize_all_modules=False,
          scanner_results=None, candidates=None, runs=None, lookup=None):
    policy = ActionPolicy(SCOPE, authorized_modules, auto_approve=auto_approve,
                          authorize_all_modules=authorize_all_modules)
    state = AssessmentState(scope_description=SCOPE.describe())
    manager = FakeExploitManager(candidates=candidates, runs=runs)
    lookup = lookup or FakeAdvisoryLookup()

    if callable(scanner_results):
        factory = scanner_results
    else:
        factory = lambda host, count: FakeScanner(host, count, scanner_results)

    executor = ActionExecutor(
        policy=policy, state=state,
        scanner_factory=factory,
        exploit_manager=manager, default_top_ports=100,
        advisory_lookup=lookup,
    )
    return executor, state, manager


# --- scan -----------------------------------------------------------------------------------------

def test_scan_records_discoveries_and_reports_them():
    executor, state, _ = build()

    result = executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert state.findings[(HOST, 21, 'tcp')].label == 'ProFTPD'
    assert state.findings[(HOST, 80, 'tcp')].version == '2.4.49'
    assert any('Found 2 open port(s)' in line for line in result.lines)


def test_scan_warns_when_every_port_is_tcpwrapped():
    executor, _, _ = build(scanner_results=[
        {'host': HOST, 'port': 21, 'name': 'tcpwrapped', 'product': '', 'version': ''},
        {'host': HOST, 'port': 80, 'name': 'tcpwrapped', 'product': '', 'version': ''},
    ])

    result = executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert any('tcpwrapped' in line.lower() and 'warning' in line.lower() for line in result.lines)


def test_scan_warns_when_names_were_inferred_after_tcpwrapped():
    # The scanner replaces tcpwrapped with the pass-one name and marks it unverified; the
    # warning must still fire on those inferred names.
    executor, _, _ = build(scanner_results=[
        {'host': HOST, 'port': 21, 'name': 'ftp', 'product': '', 'version': '', 'unverified': True},
    ])

    result = executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert any('tcpwrapped' in line.lower() and 'warning' in line.lower() for line in result.lines)


def test_scan_uses_the_clamped_port_count():
    executor, _, _ = build()

    executor.execute(Action(kind=ACTION_SCAN, host=HOST, top_ports=10 ** 6))

    assert FakeScanner.instances[0].top_ports == ActionPolicy.MAX_TOP_PORTS


def test_scan_drops_results_for_another_host():
    executor, state, _ = build(scanner_results=[
        {'host': HOST, 'port': 21, 'name': 'ftp', 'product': 'ProFTPD', 'version': '1.3.3c'},
        {'host': '8.8.8.8', 'port': 53, 'name': 'domain', 'product': '', 'version': ''},
    ])

    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert not any(key[0] == '8.8.8.8' for key in state.findings)


def test_a_crashed_scanner_is_not_reported_as_no_open_ports():
    class CrashedScanner:
        def execute_scan(self):
            raise ScanFailed('The scan did not finish; a scanner process exited with status 1.')

    executor, state, _ = build(scanner_results=lambda host, count: CrashedScanner())

    result = executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert any('did not finish' in line for line in result.lines)
    assert not any('No open ports' in line for line in result.lines)
    assert state.findings == {}
    assert any('did not finish' in note for note in state.notes)


def test_empty_scan_is_reported_and_noted():
    executor, state, _ = build(scanner_results=[])

    result = executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert any('No open ports' in line for line in result.lines)
    assert any('no open ports' in note.lower() for note in state.notes)


def test_tcp_and_udp_on_the_same_port_are_both_kept():
    executor, state, _ = build(scanner_results=[
        {'host': HOST, 'port': 53, 'protocol': 'tcp', 'name': 'domain', 'product': 'dnsmasq', 'version': '2.80'},
        {'host': HOST, 'port': 53, 'protocol': 'udp', 'name': 'domain', 'product': 'dnsmasq', 'version': '2.80'},
    ])

    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert set(state.findings) == {(HOST, 53, 'tcp'), (HOST, 53, 'udp')}
    ambiguous = executor.execute(Action(kind=ACTION_SUGGEST_EXPLOITS, host=HOST, port=53))
    assert any('both TCP and UDP' in line for line in ambiguous.lines)
    named = executor.execute(Action(kind=ACTION_SUGGEST_EXPLOITS, host=HOST, port=53, protocol='udp'))
    assert any('53/udp' in line for line in named.lines)


def test_rescan_replaces_rather_than_accumulates():
    scans = [
        [{'host': HOST, 'port': 21, 'name': 'ftp', 'product': 'ProFTPD', 'version': '1.3.3c'}],
        [{'host': HOST, 'port': 22, 'name': 'ssh', 'product': 'OpenSSH', 'version': '8.2'}],
    ]
    executor, state, _ = build(scanner_results=lambda host, count: FakeScanner(host, count, scans.pop(0)))

    executor.execute(Action(kind=ACTION_SCAN, host=HOST))
    assert set(state.findings) == {(HOST, 21, 'tcp')}

    executor.execute(Action(kind=ACTION_SCAN, host=HOST))
    # The stale port 21 must be gone, not merged with the new scan.
    assert set(state.findings) == {(HOST, 22, 'tcp')}


# --- suggestions ----------------------------------------------------------------------------------

def test_suggest_requires_a_recorded_discovery():
    executor, _, manager = build()

    result = executor.execute(Action(kind=ACTION_SUGGEST_EXPLOITS, host=HOST, port=21))

    assert any('scan that host first' in line for line in result.lines)
    assert manager.find_calls == []


def test_suggest_lists_candidates_for_the_discovered_service():
    executor, state, manager = build()
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_SUGGEST_EXPLOITS, host=HOST, port=21))

    assert manager.find_calls == [('ProFTPD', '1.3.3c')]
    assert any(MODULE in line for line in result.lines)
    assert state.findings[(HOST, 21, 'tcp')].candidates == [
        {'path': MODULE, 'version_confirmed': True, 'relevance': 7},
        {'path': 'unix/ftp/other', 'version_confirmed': False, 'relevance': 1},
    ]
    assert state.findings[(HOST, 21, 'tcp')].status == 'version-confirmed'


def test_suggest_loads_advisories_and_keeps_the_nmap_script_output():
    record = {
        'id': 'CVE-2021-41773', 'source': 'nvd', 'url': 'https://nvd.nist.gov/vuln/detail/CVE-2021-41773',
        'title': 'Apache path traversal', 'summary': 'Apache HTTP Server 2.4.49.',
        'references': [], 'score': {'score': 7.5, 'vector': 'CVSS:3.1/AV:N', 'severity': 'high'},
        'cwe': ['CWE-22'],
    }
    lookup = FakeAdvisoryLookup(records=[record])
    executor, state, _ = build(scanner_results=[
        {'host': HOST, 'port': 80, 'name': 'http', 'product': 'Apache httpd', 'version': '2.4.49',
         'script': {'http-title': 'It works'}},
    ], lookup=lookup)
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_SUGGEST_EXPLOITS, host=HOST, port=80))

    # The advisory lookup sees the script output, so it can read a CVE id from it.
    assert lookup.calls[0]['script'] == {'http-title': 'It works'}
    assert state.findings[(HOST, 80, 'tcp')].advisory_ids == ['CVE-2021-41773']
    assert any('CVE-2021-41773' in line for line in result.lines)
    assert any('CVSS 7.5' in line for line in result.lines)


def test_suggest_records_why_a_service_has_no_advisory():
    lookup = FakeAdvisoryLookup(reason=RetrievalConstants.REASON_GENERIC_SERVICE)
    executor, state, _ = build(lookup=lookup)
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_SUGGEST_EXPLOITS, host=HOST, port=21))

    assert state.findings[(HOST, 21, 'tcp')].advisory_reason == RetrievalConstants.REASON_GENERIC_SERVICE
    assert any(RetrievalConstants.REASON_GENERIC_SERVICE in line for line in result.lines)


def test_suggest_with_no_matches_says_so():
    executor, _, _ = build(candidates=[])
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_SUGGEST_EXPLOITS, host=HOST, port=21))

    assert any('No candidate modules' in line for line in result.lines)


# --- execution ------------------------------------------------------------------------------------

def test_authorized_run_keeps_the_ranking_and_records_a_confirmed_run():
    executor, state, manager = build(
        authorized_modules=[MODULE],
        runs=[ExploitRun(path=MODULE, session=True, detail='session opened')],
    )
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert manager.calls[0]['authorized_modules'] == [MODULE]
    assert manager.calls[0]['target'] == {'host': HOST, 'port': 21}
    assert any('session opened' in line for line in result.lines)
    finding = state.findings[(HOST, 21, 'tcp')]
    assert finding.proof_of_concept == {'module': MODULE, 'detail': 'session opened'}
    assert finding.status == 'executed'
    # The ranking survives the authorized run.
    assert [candidate['path'] for candidate in finding.candidates] == [MODULE, 'unix/ftp/other']


def test_run_refuses_a_module_without_version_confirmation_and_never_calls_metasploit():
    executor, _, manager = build(authorized_modules=['unix/ftp/other'])
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module='unix/ftp/other'))

    assert manager.calls == []
    assert any('not a version-confirmed candidate' in line for line in result.lines)


def test_run_allows_an_authorized_auxiliary_candidate_without_version_confirmation():
    aux = 'auxiliary/scanner/ftp/ftp_login'
    executor, state, manager = build(
        authorized_modules=[aux],
        candidates=[ExploitCandidate(path=aux, name='FTP Login Module',
                                     version_confirmed=False, relevance=1)],
        runs=[ExploitRun(path=aux, session=True, detail='session opened')],
    )
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=aux))

    assert manager.calls[0]['authorized_modules'] == [aux]
    assert any('session opened' in line for line in result.lines)
    # The run itself is recorded on the finding, not only its proof of concept.
    finding = state.findings[(HOST, 21, 'tcp')]
    assert finding.runs == [{'module': aux, 'session': True, 'detail': 'session opened'}]
    assert finding.to_dict()['runs'] == finding.runs


def test_repeated_runs_accumulate_on_the_finding():
    executor, state, _manager = build(
        authorized_modules=[MODULE],
        runs=[ExploitRun(path=MODULE, session=False, detail='opened no session')],
    )
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))
    executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    finding = state.findings[(HOST, 21, 'tcp')]
    assert finding.runs == [
        {'module': MODULE, 'session': False, 'detail': 'opened no session'},
        {'module': MODULE, 'session': False, 'detail': 'opened no session'},
    ]


def test_run_with_no_session_is_reported_and_is_not_a_proof_of_concept():
    executor, state, _ = build(
        authorized_modules=[MODULE],
        runs=[ExploitRun(path=MODULE, session=False, detail='opened no session')],
    )
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert any('no session' in line.lower() for line in result.lines)
    finding = state.findings[(HOST, 21, 'tcp')]
    assert finding.proof_of_concept is None
    assert finding.status == 'version-confirmed'


def test_run_without_prior_discovery_is_refused_before_metasploit():
    executor, _, manager = build(authorized_modules=[MODULE],
                                 candidates=[ExploitCandidate(path=MODULE, name='x',
                                                              version_confirmed=True, relevance=1)])

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert manager.calls == []
    assert any('scan that host before running a module' in line for line in result.lines)


# --- other actions --------------------------------------------------------------------------------

def test_finish_ends_the_assessment():
    executor, _, _ = build()
    result = executor.execute(Action(kind=ACTION_FINISH))
    assert result.finished


def test_summarize_is_a_no_op_for_the_executor():
    executor, _, _ = build()
    result = executor.execute(Action(kind=ACTION_SUMMARIZE))
    assert result.lines == []
    assert not result.finished


def test_unknown_action_kind_is_a_programming_error_not_a_silent_no_op():
    executor, _, _ = build()
    with pytest.raises(ValueError, match="no implementation"):
        executor.execute(Action(kind='sudo rm -rf /'))


# --- independent enforcement ----------------------------------------------------------------------
# The session screens actions before calling the executor, but the executor must not rely on that: it
# re-evaluates the policy itself, so any path to an effect passes the same gate.

def test_executor_refuses_out_of_scope_work_even_when_called_directly():
    executor, state, _ = build()

    with pytest.raises(PermissionError, match="outside the authorized scope"):
        executor.execute(Action(kind=ACTION_SCAN, host='192.168.1.5'))

    # Nothing was scanned and nothing was recorded.
    assert FakeScanner.instances == []
    assert state.findings == {}


def test_executor_refuses_an_unauthorized_module_even_when_called_directly():
    executor, _, manager = build()
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    with pytest.raises(PermissionError, match="not authorized"):
        executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert manager.calls == []


def test_executor_allows_run_exploit_when_authorize_all_modules():
    executor, state, manager = build(authorize_all_modules=True)
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))
    executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert manager.calls


def test_executor_allows_out_of_scope_refusal_to_name_the_scope():
    executor, _, _ = build()
    with pytest.raises(PermissionError) as error:
        executor.execute(Action(kind=ACTION_SCAN, host='192.168.1.5'))
    assert '10.10.10.0/24' in str(error.value)
