from typing import Callable, List, Optional, Protocol

from advising.finding import Finding, candidate_lines, candidate_record, run_record
from advising.retrieval import format_evidence, lookup_advisories
from attack.actions import (
    ACTION_FINISH,
    ACTION_RUN_EXPLOIT,
    ACTION_SCAN,
    ACTION_SUGGEST_EXPLOITS,
    SUPPORTED_ACTIONS,
    Action,
)
from attack.policy import ActionPolicy
from attack.state import AssessmentState
from constants import AttackModeConstants, ExploitManagerConstants, ScannerConstants
from recon.async_scanner import ScanFailed
from utils.logger import Logger


class Scanner(Protocol):
    """The narrow slice of NetworkScanner the executor needs."""

    def execute_scan(self):
        """Yields raw scan result dicts."""


class ExploitManager(Protocol):
    """The narrow slice of ExploitManager the executor needs."""

    def find_candidate_modules(self, service: str, version: str, cpe: str = "") -> List:
        """Returns ranked candidates for a service."""

    def exploit_target(self, target: dict, product: str, version: str,
                       authorized_modules: Optional[List[str]] = None, cpe: str = "",
                       authorize_all_modules: bool = False):
        """Runs authorized modules, or returns an outcome holding only candidates."""


class ExecutionResult:
    """What one executed action produced, for display and for the planner's state."""

    def __init__(self, lines: List[str], finished: bool = False):
        """
        Args:
            lines (List[str]): Lines to show the operator.
            finished (bool): Whether the assessment is complete.
        """
        self.lines = lines
        self.finished = finished


class ActionExecutor:
    """
    Carries out policy-approved actions against the target scope.

    Every reachable branch is a fixed tool operation driven by already-recorded facts: the executor never
    builds a shell command and never runs a module the policy has not approved, so the model cannot turn
    this into arbitrary code execution. Scanning and exploitation are injected so they can be tested
    without nmap or Metasploit.
    """

    def __init__(self, policy: ActionPolicy, state: AssessmentState,
                 scanner_factory: Callable[[str, int], Scanner],
                 exploit_manager: ExploitManager,
                 default_top_ports: int = 300,
                 advisory_lookup: Callable = None):
        """
        Args:
            policy (ActionPolicy): The same policy used to screen actions.
            state (AssessmentState): Where results are recorded.
            scanner_factory (Callable): Builds a scanner for one host and port count.
            exploit_manager (ExploitManager): Source of candidates and module runs.
            default_top_ports (int): Port count used when the model does not specify one.
            advisory_lookup (Callable): Replacement for the advisory lookup, used by tests.
        """
        self.policy = policy
        self.state = state
        self.scanner_factory = scanner_factory
        self.exploit_manager = exploit_manager
        self.default_top_ports = default_top_ports
        self.advisory_lookup = advisory_lookup or lookup_advisories
        self.logger = Logger(__name__).get_logger()

    def execute(self, action: Action) -> ExecutionResult:
        """
        Runs one action, re-checking it against the policy at the point of effect.

        The session already screened the action, but this re-evaluates it here so the guarantee does not
        depend on the caller having done so: any path to an effect passes the same policy. Confirmation is
        deliberately not re-checked, because consent is the session's concern, not the executor's.

        Args:
            action (Action): The action to run.

        Returns:
            ExecutionResult: Output lines, and whether the assessment should end.

        Raises:
            PermissionError: If the policy would not allow this action.
            ValueError: If given an action kind the executor does not implement, which keeps the mapping
                between policy and executor explicit rather than silently ignoring a step.
        """
        if action.kind not in SUPPORTED_ACTIONS:
            raise ValueError(f"executor has no implementation for action '{action.kind}'")

        decision = self.policy.evaluate(action)
        if not decision.allowed:
            raise PermissionError(decision.reason or AttackModeConstants.OUT_OF_SCOPE.format(
                host=action.host, scope=self.policy.scope.describe()))

        if action.kind == ACTION_SCAN:
            return self._scan(action)
        if action.kind == ACTION_SUGGEST_EXPLOITS:
            return self._suggest_exploits(action)
        if action.kind == ACTION_RUN_EXPLOIT:
            return self._run_exploit(action)
        if action.kind == ACTION_FINISH:
            return ExecutionResult([AttackModeConstants.FINISHED], finished=True)

        # Only ACTION_SUMMARIZE remains: summaries are produced by the planner, not the executor.
        return ExecutionResult([])

    def _scan(self, action: Action) -> ExecutionResult:
        """
        Scans one in-scope host and records the discoveries.

        Args:
            action (Action): A scan action.

        Returns:
            ExecutionResult: Scan progress and a summary of what was found.
        """
        top_ports = self.policy.clamp_top_ports(action.top_ports, self.default_top_ports)
        self.logger.info(f"Scanning {action.host} with top_ports={top_ports}")
        lines = [AttackModeConstants.SCAN_STARTED.format(host=action.host, count=top_ports)]

        scanner = self.scanner_factory(action.host, top_ports)
        results = []
        try:
            for result in scanner.execute_scan():
                # The scanner is told a single host, but filter anyway: the scope check is the only thing
                # standing between a scanner bug and touching an unauthorized address.
                if result.get('host') != action.host:
                    self.logger.error(f"Discarding scan result for unexpected host {result.get('host')}")
                    continue
                results.append(result)
        except ScanFailed as error:
            # A crashed worker is not an empty scan. Keep any ports it did report, and say the scan failed.
            if results:
                discoveries = self.state.record_scan(action.host, results)
                lines.extend(f"  {discovery.describe()}" for discovery in discoveries)
            lines.append(str(error))
            self.state.add_note(str(error))
            return ExecutionResult(lines)

        discoveries = self.state.record_scan(action.host, results)
        if not discoveries:
            lines.append(AttackModeConstants.SCAN_EMPTY.format(host=action.host))
            self.state.add_note(f"Scan of {action.host} found no open ports.")
            return ExecutionResult(lines)

        lines.append(AttackModeConstants.SCAN_FOUND.format(count=len(discoveries), host=action.host))
        lines.extend(f"  {discovery.describe()}" for discovery in discoveries)
        if results and all(
                result.get('unverified')
                or (result.get('name') == ScannerConstants.UNIDENTIFIED_SERVICE and not result.get('product'))
                for result in results):
            lines.append(AttackModeConstants.TCPWRAPPED_WARNING.format(host=action.host))
        return ExecutionResult(lines)

    def _recorded_service(self, action: Action, unknown_message: str):
        """
        Finds the recorded service an action refers to.

        A port found on only one protocol can be named by host and port. When both TCP and UDP
        were recorded, the action must name the protocol so one finding is not used for the other.

        Args:
            action (Action): A suggest or run action.
            unknown_message (str): What to say when that service was not recorded.

        Returns:
            tuple: (finding, None) or (None, message).
        """
        if action.protocol:
            discovery = self.state.find_discovery(action.host, action.port, action.protocol)
            if discovery is None:
                return None, unknown_message
            return discovery, None

        matches = self.state.findings_on_port(action.host, action.port)
        if len(matches) == 1:
            return matches[0], None
        if len(matches) > 1:
            return None, AttackModeConstants.SERVICE_PROTOCOL_AMBIGUOUS.format(
                host=action.host, port=action.port)
        return None, unknown_message

    def _suggest_exploits(self, action: Action) -> ExecutionResult:
        """
        Lists ranked exploit candidates and the advisories retrieved for an already-discovered service.

        The advisory lookup runs here rather than only in the batch report, so an interactive session
        names the same authoritative records. A lookup that found nothing says why.

        Args:
            action (Action): A suggest_exploits action.

        Returns:
            ExecutionResult: The candidate and advisory lines, or what is missing.
        """
        discovery, problem = self._recorded_service(
            action, AttackModeConstants.SUGGEST_UNKNOWN_SERVICE.format(
                host=action.host, port=action.port))
        if problem:
            return ExecutionResult([problem])

        candidates = self.exploit_manager.find_candidate_modules(
            discovery.label, discovery.version, cpe=discovery.cpe)
        records = [candidate_record(candidate.path, candidate.version_confirmed, candidate.relevance)
                   for candidate in candidates]
        self.state.record_candidates(action.host, action.port, records, discovery.protocol)

        lookup = self.advisory_lookup(discovery.identity())
        self.state.record_advisories(
            action.host, action.port, lookup.records, lookup.reason, discovery.protocol,
            match=getattr(lookup, "match", ""))

        lines = [f"Candidates for {discovery.describe()}:"]
        if records:
            lines.extend(f"  {description}" for description in candidate_lines(records))
        else:
            lines.append("  " + AttackModeConstants.SUGGEST_NONE.format(
                host=action.host, port=action.port))

        lines.append(AttackModeConstants.SUGGEST_ADVISORIES.format(count=len(lookup.records)))
        lines.append(format_evidence(lookup.records) if lookup.records else lookup.reason)
        if getattr(lookup, "match", ""):
            lines.append(lookup.match)
        return ExecutionResult(lines)

    def _run_exploit(self, action: Action) -> ExecutionResult:
        """
        Runs one operator-authorized module against one in-scope target.

        Args:
            action (Action): A run_exploit action that the policy already allowed.

        Returns:
            ExecutionResult: The module's outcome.
        """
        discovery, problem = self._recorded_service(
            action, AttackModeConstants.RUN_UNKNOWN_SERVICE.format(
                host=action.host, port=action.port))
        if problem:
            return ExecutionResult([problem])

        service = discovery.label
        version = discovery.version

        self.logger.info(f"Running authorized module {action.module} against {action.host}:{action.port}")
        target = {'host': action.host, 'port': action.port}

        # Check the same gate exploit_target applies, so a refusal is explained instead of looking like a
        # failed exploit: only version-confirmed, authorized candidates are ever launched — plus
        # auxiliary candidates, whose gate is ranked candidacy plus authorization (no version text
        # exists to confirm an enumeration or login check against).
        candidates = self.exploit_manager.find_candidate_modules(service, version, cpe=discovery.cpe)
        self.state.record_candidates(action.host, action.port, [
            candidate_record(candidate.path, candidate.version_confirmed, candidate.relevance)
            for candidate in candidates
        ], discovery.protocol)
        eligible = {
            candidate.path for candidate in candidates
            if candidate.version_confirmed
            or candidate.path.startswith(ExploitManagerConstants.AUXILIARY_PREFIX)
        }
        if action.module not in eligible:
            return ExecutionResult([AttackModeConstants.MODULE_NOT_VERSION_CONFIRMED.format(
                module=action.module, host=action.host, port=action.port)])

        # Pass only the single authorized module: exploit_target re-filters to eligible,
        # authorized candidates, so this call can only ever launch the module the operator approved.
        outcome = self.exploit_manager.exploit_target(
            target, service, version, authorized_modules=[action.module], cpe=discovery.cpe)

        proof = outcome.proof_of_concept()
        # Append, never replace: an assessment may run several modules against one
        # service, and every attempt stays on the finding.
        discovery.runs = [*discovery.runs, *[run_record(run) for run in outcome.runs]]
        self.state.record_proof_of_concept(action.host, action.port, proof, discovery.protocol)
        if proof is None:
            return ExecutionResult([AttackModeConstants.RUN_NO_SESSION.format(
                module=action.module, host=action.host, port=action.port)])
        return ExecutionResult([AttackModeConstants.RUN_RESULT.format(module=proof['module'],
                                                                     outcome=proof['detail'])])
