"""The scan engine the report viewer and the Engage workspace both drive.

`PenetrationTester` does the work; this module is the thin, side-effect-free entry the rest of the
code calls. It parses and de-duplicates targets, so the same network is never scanned twice, and it
hands back the finished run. It prints nothing and prompts for nothing, so it is safe to call from a
request handler or a background thread.
"""

from __future__ import annotations

import ipaddress

from attack.scope import ScopeError, TargetScope
from orchestration.pentest import PenetrationTester, ScanCancelled

__all__ = ['ScanCancelled', 'dedupe_networks', 'run_scan']


def dedupe_networks(networks):
    """
    Drops duplicate and already-contained networks from a parsed scope.

    Two `--scope 10.0.0.0/24` entries, or a host that falls inside a network also named, would
    otherwise be scanned twice. The widest network that covers an address is kept, and ordering is
    preserved so the result is stable.

    Args:
        networks (list): `ipaddress` network objects.

    Returns:
        list: The networks to scan, each covering a distinct set of addresses.
    """
    ordered = sorted(networks, key=lambda net: (net.version, net.prefixlen))
    kept = []
    for network in ordered:
        if any(other.version == network.version and network.subnet_of(other) for other in kept):
            continue
        kept.append(network)
    # Preserve the caller's order among the networks that survived, each one once.
    survivors = set(kept)
    result, seen = [], set()
    for network in networks:
        if network in survivors and network not in seen:
            seen.add(network)
            result.append(network)
    return result


def run_scan(targets, *, top_ports, report_root, udp=False, ipv6=False,
             authorized_modules=None, authorize_all_modules=False, enable_prose=None,
             on_progress=None, cancelled=None, scanner=None, exploit_manager=None,
             advisor_factory=None, run=None):
    """
    Runs one scan over a de-duplicated target scope and returns the finished run.

    Args:
        targets (list): IPs and CIDRs to scan. Hostnames are refused by the scope parser.
        top_ports (int): Number of most-common ports to scan.
        report_root (Path): Directory each run is written under.
        udp (bool): Also scan UDP.
        ipv6 (bool): Allow IPv6 targets.
        authorized_modules (list): Module paths authorized for execution, or None to only rank.
        authorize_all_modules (bool): Run every eligible ranked candidate.
        enable_prose (bool): Write model prose. None auto-detects from the configured endpoint.
        on_progress (callable): Receives a progress dict as the scan advances.
        cancelled (callable): Returns True to stop the scan at the next checkpoint.
        scanner: A prebuilt scanner, injected by tests in place of nmap.
        exploit_manager: An exploit manager, injected by tests.
        advisor_factory (callable): Builds the prose advisor, injected by tests.
        run (ScanRun): An existing run to write into, or None to create one.

    Returns:
        ScanRun: The finished run.

    Raises:
        ScopeError: If no usable target was given.
    """
    scope = TargetScope.parse(targets)
    scope = TargetScope(networks=tuple(dedupe_networks(list(scope.networks))))
    if not scope.networks:
        raise ScopeError('No usable target was given.')
    tester = PenetrationTester(
        scope, top_ports, authorized_modules=authorized_modules,
        authorize_all_modules=authorize_all_modules, report_root=report_root, udp=udp, ipv6=ipv6,
        scanner=scanner, exploit_manager=exploit_manager, advisor_factory=advisor_factory,
        on_progress=on_progress, cancelled=cancelled, enable_prose=enable_prose)
    return tester.scan_and_report(run=run)
