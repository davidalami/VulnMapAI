import argparse

from attack.executor import ActionExecutor
from attack.planner import Planner
from attack.policy import ActionPolicy
from attack.scope import ScopeError, TargetScope
from attack.session import InteractiveSession
from attack.state import AssessmentState
from exploit.metasploit import ExploitManager
from orchestration.pentest import PenetrationTester
from recon.async_scanner import NetworkScanner
from webapp.app import app


def main(targets, top_ports, authorized_modules):
    pentester = PenetrationTester(targets, top_ports, authorized_modules)
    pentester.scan_and_report()
    app.run(debug=False, host='0.0.0.0', port=1337)


def build_interactive_session(scope_entries, top_ports, authorized_modules, auto_approve=False):
    """
    Assembles the interactive attack mode from operator-supplied scope and authorizations.

    Kept as a separate factory so the loop can be exercised in tests with fake scanners instead of nmap.

    Args:
        scope_entries (list): CIDRs/IPs the assessment may touch.
        top_ports (int): Default number of most-common ports to scan.
        authorized_modules (list): Module paths the operator authorized for execution.
        auto_approve (bool): Run in-scope actions without a per-action confirmation.

    Returns:
        InteractiveSession: A ready-to-run session.

    Raises:
        ScopeError: If the scope is missing or not parseable.
    """
    scope = TargetScope.parse(scope_entries)
    policy = ActionPolicy(scope, authorized_modules, auto_approve=auto_approve)
    state = AssessmentState(scope_description=scope.describe())

    def scanner_factory(host, port_count):
        return NetworkScanner([host], port_count)

    executor = ActionExecutor(policy=policy, state=state, scanner_factory=scanner_factory,
                              exploit_manager=ExploitManager(), default_top_ports=top_ports)
    planner = Planner(policy=policy, state=state)
    return InteractiveSession(policy=policy, executor=executor, planner=planner, state=state)


def run_interactive_mode(scope_entries, top_ports, authorized_modules, auto_approve=False):
    """
    Runs interactive attack mode, turning scope/config errors into a clean exit message.

    Args:
        scope_entries (list): CIDRs/IPs the assessment may touch.
        top_ports (int): Default number of most-common ports to scan.
        authorized_modules (list): Module paths the operator authorized for execution.
        auto_approve (bool): Run in-scope actions without a per-action confirmation.

    Returns:
        int: Process exit code.
    """
    try:
        session = build_interactive_session(scope_entries, top_ports, authorized_modules, auto_approve)
    except ScopeError as error:
        print(f"Error: {error}")
        return 2

    try:
        session.run()
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Run penetration tests on the given target subnets.')

    # Targets Argument
    parser.add_argument('targets', nargs='*', help='List of target subnets.')

    # Top Ports Argument
    parser.add_argument('-p', '--top_ports', type=int, default=300, help='Number of most common ports to scan.')

    # Active exploitation is opt-in: each flag authorizes one Metasploit module path to actually run.
    # Without any, the tool only ranks and reports candidate exploits and never launches one.
    parser.add_argument('--authorize-module', action='append', dest='authorized_modules', metavar='MODULE_PATH',
                        help='Authorize a Metasploit module path for active exploitation (repeatable).')

    # Interactive mode: a natural-language loop instead of one batch scan-and-report pass.
    parser.add_argument('--interactive', action='store_true',
                        help='Start the natural-language interactive assessment loop instead of a batch scan.')
    parser.add_argument('--scope', action='append', dest='scope', metavar='CIDR',
                        help='Authorized target scope for interactive mode, e.g. 10.10.10.0/24 (repeatable).')
    parser.add_argument('--auto-approve', action='store_true', dest='auto_approve',
                        help='In interactive mode, run in-scope actions without asking for confirmation. '
                             'The target scope and --authorize-module allowlist are still enforced.')

    # Parse the arguments
    args = parser.parse_args()

    # Validate top_ports
    if args.top_ports < 1:
        parser.error("top_ports must be a positive integer.")

    # Maximum limit of top_ports
    if args.top_ports > 8367:
        parser.error("top_ports must be less than or equal to 8367.")

    if args.interactive:
        # The scope is what authorizes every action in this mode, so it is required rather than defaulted
        # to the positional targets: silently widening the boundary is exactly the mistake to avoid.
        if not args.scope:
            parser.error("--interactive requires at least one --scope (e.g. --scope 10.10.10.0/24).")
        if args.targets:
            parser.error("--interactive uses --scope for targets; drop the positional targets.")

        exit_code = run_interactive_mode(args.scope, args.top_ports, args.authorized_modules,
                                         args.auto_approve)
        raise SystemExit(exit_code)

    if not args.targets:
        parser.error("at least one target subnet is required (or use --interactive with --scope).")

    # Run the main function with parsed arguments
    main(args.targets, args.top_ports, args.authorized_modules)
