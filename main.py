import argparse
from pathlib import Path

from attack.executor import ActionExecutor
from attack.planner import Planner
from attack.policy import ActionPolicy
from attack.scope import ScopeError, TargetScope
from attack.session import InteractiveSession
from attack.state import AssessmentState
from config import SERVER_PORT, server_host
from constants import AttackModeConstants, CompareConstants, ScannerConstants
from exploit.metasploit import ExploitManager
from orchestration.pentest import PenetrationTester
from orchestration.run_store import run_directory
from recon.async_scanner import NetworkScanner
from webapp.app import app


def _ipv6_scope_error(scope, ipv6):
    """
    Refuses an IPv6 scope unless the operator enabled IPv6 scanning.

    Args:
        scope (TargetScope): The parsed scope.
        ipv6 (bool): Whether --ipv6 was set.

    Returns:
        str: An error message, or None when the scope may be scanned.
    """
    if ipv6:
        return None
    if any(network.version == 6 for network in scope.networks):
        return ScannerConstants.IPV6_REQUIRED
    return None


def run_batch(scope_entries, top_ports, authorized_modules, serve, authorize_all_modules=False,
              udp=False, ipv6=False):
    """
    Runs one batch scan and, by default, leaves the report viewer up.

    Args:
        scope_entries (list): CIDRs and IPs the scan may touch.
        top_ports (int): Number of most-common ports to scan.
        authorized_modules (list): Module paths the operator authorized for execution.
        serve (bool): When True, start the viewer after a completed scan.

    Returns:
        int: 0 when the scan finished, 1 when it failed, 2 when the scope is unusable,
        130 when the scan was cancelled.
    """
    try:
        scope = TargetScope.parse(scope_entries)
    except ScopeError as error:
        print('Error: {}'.format(error))
        return 2

    if scope.is_unbounded():
        print(AttackModeConstants.UNBOUNDED_SCOPE.format(scope=scope.describe()))

    ipv6_error = _ipv6_scope_error(scope, ipv6)
    if ipv6_error:
        print('Error: {}'.format(ipv6_error))
        return 2

    pentester = PenetrationTester(
        scope, top_ports, authorized_modules, authorize_all_modules=authorize_all_modules,
        udp=udp, ipv6=ipv6)
    try:
        pentester.scan_and_report()
    except KeyboardInterrupt:
        print('\nCancelled.')
        return 130
    except Exception as error:
        print('Error: {}'.format(error))
        return 1

    if serve:
        app.config['OPEN_RUN'] = None
        app.run(debug=False, host=server_host(), port=SERVER_PORT, threaded=True)
    return 0


def run_serve(run_id=None):
    """
    Starts the report viewer without scanning.

    Args:
        run_id (str): Run directory to open, or None to open the latest run.

    Returns:
        int: 0 when the viewer stops, 2 when the named run is missing, 130 when cancelled.
    """
    if run_id:
        try:
            run_directory(Path(app.config['REPORT_FOLDER']), run_id)
        except FileNotFoundError:
            print('Error: {}'.format(CompareConstants.SCAN_NOT_FOUND.format(run=run_id)))
            return 2
        app.config['OPEN_RUN'] = run_id
    else:
        app.config['OPEN_RUN'] = None

    try:
        app.run(debug=False, host=server_host(), port=SERVER_PORT, threaded=True)
    except KeyboardInterrupt:
        print('\nCancelled.')
        return 130
    return 0


def build_interactive_session(scope_entries, top_ports, authorized_modules, auto_approve=False,
                             authorize_all_modules=False, udp=False, ipv6=False):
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
    policy = ActionPolicy(scope, authorized_modules, auto_approve=auto_approve,
                          authorize_all_modules=authorize_all_modules)
    state = AssessmentState(scope_description=scope.describe())

    def scanner_factory(host, port_count):
        return NetworkScanner([host], port_count, udp=udp, ipv6=ipv6)

    executor = ActionExecutor(policy=policy, state=state, scanner_factory=scanner_factory,
                              exploit_manager=ExploitManager(), default_top_ports=top_ports)
    planner = Planner(policy=policy, state=state)
    return InteractiveSession(policy=policy, executor=executor, planner=planner, state=state)


def run_interactive_mode(scope_entries, top_ports, authorized_modules, auto_approve=False,
                        authorize_all_modules=False, udp=False, ipv6=False):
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
        scope = TargetScope.parse(scope_entries)
        ipv6_error = _ipv6_scope_error(scope, ipv6)
        if ipv6_error:
            print('Error: {}'.format(ipv6_error))
            return 2
        session = build_interactive_session(
            scope_entries, top_ports, authorized_modules, auto_approve,
            authorize_all_modules=authorize_all_modules, udp=udp, ipv6=ipv6)
    except ScopeError as error:
        print('Error: {}'.format(error))
        return 2

    try:
        session.run()
    except KeyboardInterrupt:
        print('\nCancelled.')
        return 130
    return 0


def build_parser():
    """
    Builds the command-line parser shared by batch scans and interactive mode.

    Returns:
        argparse.ArgumentParser: The parser.
    """
    parser = argparse.ArgumentParser(description='Run penetration tests on the given target scope.')
    # Accepted only so an old positional invocation can name --scope in the error.
    parser.add_argument('targets', nargs='*', help=argparse.SUPPRESS)
    parser.add_argument('-p', '--top_ports', type=int, default=300, help='Number of most common ports to scan.')
    parser.add_argument('--authorize-module', action='append', dest='authorized_modules',
                        default=None, metavar='MODULE_PATH',
                        help='Authorize a Metasploit module path for active exploitation (repeatable).')
    parser.add_argument('--authorize-all-modules', action='store_true', dest='authorize_all_modules',
                        help='Authorize every ranked candidate that is version-confirmed or an auxiliary. '
                             'Cannot be combined with --authorize-module.')
    parser.add_argument('--interactive', action='store_true',
                        help='Start the natural-language interactive assessment loop instead of a batch scan.')
    parser.add_argument('--scope', action='append', dest='scope', metavar='CIDR',
                        help='Authorized target scope, e.g. 10.10.10.0/24 (repeatable). IPs and CIDRs only.')
    parser.add_argument('--auto-approve', action='store_true', dest='auto_approve',
                        help='In interactive mode, run in-scope actions without asking for confirmation. '
                             'The target scope and module authorization flags are still enforced.')
    parser.add_argument('--no-serve', action='store_true', dest='no_serve',
                        help='Write the batch scan and exit. By default the report viewer stays up on port 1337.')
    parser.add_argument('--udp', action='store_true',
                        help='Also scan UDP with the same two passes and timeouts. Off by default.')
    parser.add_argument('--ipv6', action='store_true',
                        help='Scan IPv6 targets. Off by default. IPv6 scope is refused without this flag.')
    parser.add_argument('--serve', nargs='?', const='', default=None, metavar='RUN',
                        help='Open the report viewer without scanning. Optionally name a run directory to open.')
    return parser


def run(argv=None):
    """
    Parses CLI arguments and runs a batch scan, the interactive session, or the viewer alone.

    Batch and interactive modes take targets only from `--scope`. A batch scan writes one directory
    under `report/` and serves the viewer unless `--no-serve` is set. `--serve` opens that viewer
    without scanning.

    Args:
        argv (list): Arguments, excluding the program name. Defaults to the process arguments.

    Returns:
        int: Process exit code.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.authorized_modules is None:
        args.authorized_modules = []

    if args.authorize_all_modules and args.authorized_modules:
        parser.error(CompareConstants.AUTHORIZE_ALL_CONFLICTS)

    if args.top_ports < 1:
        parser.error('top_ports must be a positive integer.')
    if args.top_ports > 8367:
        parser.error('top_ports must be less than or equal to 8367.')

    # The scope is the only target list. A positional address must not widen it, and a hostname
    # must not be scanned under a name that could resolve somewhere else.
    if args.targets:
        parser.error('Targets are set with --scope; drop the positional targets.')
    if args.serve is not None:
        if args.scope:
            parser.error(CompareConstants.SERVE_NO_SCOPE)
        if args.interactive:
            parser.error(CompareConstants.SERVE_NO_INTERACTIVE)
        if args.no_serve:
            parser.error(CompareConstants.SERVE_NO_NO_SERVE)
        if args.authorized_modules or args.authorize_all_modules:
            parser.error(CompareConstants.SERVE_NO_MODULES)
        if args.udp or args.ipv6:
            parser.error(CompareConstants.SERVE_NO_SCAN_FLAGS)
        return run_serve(args.serve or None)
    if not args.scope:
        parser.error('at least one --scope is required (e.g. --scope 10.10.10.0/24).')
    if args.interactive and args.no_serve:
        parser.error('--no-serve applies to a batch scan.')

    if args.interactive:
        return run_interactive_mode(
            args.scope, args.top_ports, args.authorized_modules, args.auto_approve,
            authorize_all_modules=args.authorize_all_modules, udp=args.udp, ipv6=args.ipv6)

    return run_batch(
        args.scope, args.top_ports, args.authorized_modules, serve=not args.no_serve,
        authorize_all_modules=args.authorize_all_modules, udp=args.udp, ipv6=args.ipv6)


if __name__ == '__main__':
    raise SystemExit(run())
