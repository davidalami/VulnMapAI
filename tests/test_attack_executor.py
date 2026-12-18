import pytest

from attack.actions import ACTION_FINISH, ACTION_RUN_EXPLOIT, ACTION_SCAN, ACTION_SUGGEST_EXPLOITS, ACTION_SUMMARIZE, Action
from recon.async_scanner import ScanFailed
from attack.executor import ActionExecutor
from attack.policy import ActionPolicy
from attack.scope import TargetScope
from attack.state import AssessmentState
from exploit.metasploit import ExploitCandidate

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

    def __init__(self, candidates=None, outcomes=None):
        self.candidates = candidates if candidates is not None else [
            ExploitCandidate(path=MODULE, name='ProFTPD', version_confirmed=True, relevance=7),
            ExploitCandidate(path='unix/ftp/other', name='ftp', version_confirmed=False, relevance=1),
        ]
        self.outcomes = outcomes if outcomes is not None else []
        self.runs = []
        self.find_calls = []

    def find_candidate_modules(self, service, version):
        self.find_calls.append((service, version))
        return self.candidates

    def exploit_target(self, target, product, version, authorized_modules=None):
        self.runs.append({'target': dict(target), 'product': product, 'version': version,
                          'authorized_modules': list(authorized_modules or [])})
        return list(self.outcomes)


@pytest.fixture(autouse=True)
def reset_scanners():
    FakeScanner.instances = []


def build(authorized_modules=(), auto_approve=False, scanner_results=None,
          candidates=None, outcomes=None):
    policy = ActionPolicy(SCOPE, authorized_modules, auto_approve=auto_approve)
    state = AssessmentState(scope_description=SCOPE.describe())
    manager = FakeExploitManager(candidates=candidates, outcomes=outcomes)

    if callable(scanner_results):
        factory = scanner_results
    else:
        factory = lambda host, count: FakeScanner(host, count, scanner_results)

    executor = ActionExecutor(
        policy=policy, state=state,
        scanner_factory=factory,
        exploit_manager=manager, default_top_ports=100,
    )
    return executor, state, manager


# --- scan -----------------------------------------------------------------------------------------

def test_scan_records_discoveries_and_reports_them():
    executor, state, _ = build()

    result = executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert state.discoveries[(HOST, 21)].service == 'ProFTPD'
    assert state.discoveries[(HOST, 80)].version == '2.4.49'
    assert any('Found 2 open port(s)' in line for line in result.lines)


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

    assert not any(key[0] == '8.8.8.8' for key in state.discoveries)


def test_a_crashed_scanner_is_not_reported_as_no_open_ports():
    class CrashedScanner:
        def execute_scan(self):
            raise ScanFailed('The scan did not finish; a scanner process exited with status 1.')

    executor, state, _ = build(scanner_results=lambda host, count: CrashedScanner())

    result = executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert any('did not finish' in line for line in result.lines)
    assert not any('No open ports' in line for line in result.lines)
    assert state.discoveries == {}
    assert any('did not finish' in note for note in state.notes)


def test_empty_scan_is_reported_and_noted():
    executor, state, _ = build(scanner_results=[])

    result = executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    assert any('No open ports' in line for line in result.lines)
    assert any('no open ports' in note.lower() for note in state.notes)


def test_rescan_replaces_rather_than_accumulates():
    scans = [
        [{'host': HOST, 'port': 21, 'name': 'ftp', 'product': 'ProFTPD', 'version': '1.3.3c'}],
        [{'host': HOST, 'port': 22, 'name': 'ssh', 'product': 'OpenSSH', 'version': '8.2'}],
    ]
    executor, state, _ = build(scanner_results=lambda host, count: FakeScanner(host, count, scans.pop(0)))

    executor.execute(Action(kind=ACTION_SCAN, host=HOST))
    assert set(state.discoveries) == {(HOST, 21)}

    executor.execute(Action(kind=ACTION_SCAN, host=HOST))
    # The stale port 21 must be gone, not merged with the new scan.
    assert set(state.discoveries) == {(HOST, 22)}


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
    assert len(state.exploit_candidates[(HOST, 21)]) == 2


def test_suggest_with_no_matches_says_so():
    executor, _, _ = build(candidates=[])
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_SUGGEST_EXPLOITS, host=HOST, port=21))

    assert any('No candidate modules' in line for line in result.lines)


# --- execution ------------------------------------------------------------------------------------

def test_authorized_run_passes_only_that_module_to_metasploit():
    executor, state, manager = build(authorized_modules=[MODULE], outcomes=['session opened'])
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert manager.runs[0]['authorized_modules'] == [MODULE]
    assert manager.runs[0]['target'] == {'host': HOST, 'port': 21}
    assert any('session opened' in line for line in result.lines)
    assert state.execution_results[(HOST, 21)] == ['session opened']


def test_run_refuses_a_module_without_version_confirmation_and_never_calls_metasploit():
    executor, _, manager = build(authorized_modules=['unix/ftp/other'])
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module='unix/ftp/other'))

    assert manager.runs == []
    assert any('not a version-confirmed candidate' in line for line in result.lines)


def test_run_with_no_session_is_reported():
    executor, _, _ = build(authorized_modules=[MODULE], outcomes=[])
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert any('no session' in line.lower() for line in result.lines)


def test_run_without_prior_discovery_is_refused_before_metasploit():
    executor, _, manager = build(authorized_modules=[MODULE],
                                 candidates=[ExploitCandidate(path=MODULE, name='x',
                                                              version_confirmed=True, relevance=1)])

    result = executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert manager.runs == []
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
    assert state.discoveries == {}


def test_executor_refuses_an_unauthorized_module_even_when_called_directly():
    executor, _, manager = build()
    executor.execute(Action(kind=ACTION_SCAN, host=HOST))

    with pytest.raises(PermissionError, match="not authorized"):
        executor.execute(Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE))

    assert manager.runs == []


def test_executor_allows_out_of_scope_refusal_to_name_the_scope():
    executor, _, _ = build()
    with pytest.raises(PermissionError) as error:
        executor.execute(Action(kind=ACTION_SCAN, host='192.168.1.5'))
    assert '10.10.10.0/24' in str(error.value)
