"""
Per-host coverage for one batch scan, and the summary written from that coverage.

A finished run used to show only the services that produced a finding. A host with no open
ports, a skipped advisory lookup, or a ranking fallback then looked the same as a host that
was checked and had nothing to report. Each host the scan checked gets one row, and the
summary is written from those rows and from the advisories that were stored.
"""

import ipaddress
import json
from pathlib import Path

from config import COMMON_PORTS
from constants import CoverageConstants, DecisionRankConstants, PenetrationTesterConstants, RetrievalConstants

_SKIPPED_REASONS = frozenset({
    RetrievalConstants.REASON_NO_PRODUCT,
    RetrievalConstants.REASON_GENERIC_SERVICE,
    RetrievalConstants.REASON_USELESS_VERSION,
    RetrievalConstants.REASON_SOURCE_LIMITED,
})


def lookup_outcome(advisory_ids, reason):
    """
    Classifies one service's advisory lookup from the finding that was stored.

    Args:
        advisory_ids (list): Ids the lookup returned.
        reason (str): The fixed reason stored when the lookup produced nothing.

    Returns:
        tuple: (`ran`, `skipped`, or `failed`, and the reason, empty when records were stored).
    """
    if advisory_ids:
        return CoverageConstants.LOOKUP_RAN, ""
    text = reason or ""
    if text in _SKIPPED_REASONS:
        return CoverageConstants.LOOKUP_SKIPPED, text
    if text == RetrievalConstants.REASON_FAILED:
        return CoverageConstants.LOOKUP_FAILED, text
    if text == RetrievalConstants.REASON_NONE_FOUND:
        return CoverageConstants.LOOKUP_RAN, text
    if text:
        return CoverageConstants.LOOKUP_RAN, text
    return CoverageConstants.LOOKUP_PENDING, ""


def requested_hosts(scope):
    """
    Returns the single addresses the operator named.

    A CIDR is not expanded. Hosts inside it are recorded when the scan reports them.

    Args:
        scope (TargetScope): The authorized scope.

    Returns:
        list: Canonical addresses for /32 and /128 scope entries.
    """
    hosts = []
    for network in scope.networks:
        if network.num_addresses == 1:
            hosts.append(str(network.network_address))
    return hosts


def host_sort_key(host):
    """
    Orders coverage rows by address, with anything that is not an IP last.

    Args:
        host (str): The host recorded on a row.

    Returns:
        tuple: Sort key.
    """
    try:
        address = ipaddress.ip_address(str(host))
    except ValueError:
        return (1, str(host))
    return (0, address.version, int(address))


def scan_summary(coverage, advisories, status):
    """
    Writes the scan summary from coverage rows and stored advisories.

    The text does not read service files or the log. A host with no open ports, a skipped
    lookup, and a ranking fallback are stated from the rows themselves.

    Args:
        coverage (list): One row per host.
        advisories (dict): Host to advisory records stored for the run.
        status (str): `completed` or `failed`.

    Returns:
        str: The summary stored in `run.json`.
    """
    lines = []
    if status == PenetrationTesterConstants.STATUS_FAILED:
        lines.append(CoverageConstants.SCAN_FAILED)
    rows = [row for row in (coverage or []) if isinstance(row, dict) and row.get("host")]
    if not rows:
        lines.append(CoverageConstants.NO_HOSTS)
    else:
        noun = "host" if len(rows) == 1 else "hosts"
        lines.append(CoverageConstants.CHECKED.format(count=len(rows), noun=noun))
        for row in rows:
            lines.extend(_host_lines(row))
    lines.extend(_advisory_lines(advisories))
    return "\n".join(lines)


def _slice_note(requested):
    """
    Notes when only a top slice of the listed ports was probed.

    Args:
        requested: Ports requested for this host, from the coverage row.

    Returns:
        list: The note line, or empty when the full listed set was requested.
    """
    if not isinstance(requested, int) or requested <= 0:
        return []
    try:
        total = len(json.loads(Path(COMMON_PORTS).read_text()))
    except Exception:
        return []
    if requested < total:
        return [CoverageConstants.PORTS_NOT_PROBED.format(requested=requested, total=total)]
    return []


def _host_lines(row):
    """
    Describes one coverage row.

    Args:
        row (dict): One host's coverage.

    Returns:
        list: Lines for that host.
    """
    host = row.get("host")
    requested = row.get("ports_requested")
    protocols = row.get("protocols") if isinstance(row.get("protocols"), list) else ["tcp"]
    protocol_text = " and ".join(str(item).upper() for item in protocols) or "TCP"
    opened = row.get("ports_open") if isinstance(row.get("ports_open"), list) else []
    if opened:
        open_text = ", ".join(_port_label(item) for item in opened)
        lines = ["{}: requested {} {} ports; open {}.".format(host, requested, protocol_text, open_text)]
        os_info = row.get("os")
        if isinstance(os_info, dict) and os_info.get("name"):
            lines.append(CoverageConstants.OS_MATCH.format(
                name=os_info["name"], accuracy=os_info.get("accuracy") or "?"))
        lines.extend(_slice_note(requested))
    else:
        lines = [
            "{}: requested {} {} ports; no open ports. Advisory lookup and ranking did not run.".format(
                host, requested, protocol_text)
        ]
        lines.extend(_slice_note(requested))
        return lines

    services = row.get("services") if isinstance(row.get("services"), list) else []
    recorded = set()
    for service in services:
        if isinstance(service, dict):
            recorded.add((service.get("port"), service.get("protocol") or "tcp"))
            lines.append("  {}".format(_service_line(service)))
    for item in opened:
        if not isinstance(item, dict):
            continue
        key = (item.get("port"), item.get("protocol") or "tcp")
        if key not in recorded:
            lines.append("  {}: advisory lookup and ranking did not finish.".format(_port_label(item)))
    return lines


def _service_line(service):
    """
    Describes the advisory lookup and the ranking for one open service.

    Args:
        service (dict): One service entry on a coverage row.

    Returns:
        str: One line.
    """
    label = _port_label(service)
    lookup = service.get("advisory_lookup") or CoverageConstants.LOOKUP_PENDING
    reason = service.get("advisory_reason") or ""
    if lookup == CoverageConstants.LOOKUP_SKIPPED:
        lookup_text = "advisory lookup skipped"
    elif lookup == CoverageConstants.LOOKUP_FAILED:
        lookup_text = "advisory lookup failed"
    elif lookup == CoverageConstants.LOOKUP_RAN:
        lookup_text = "advisory lookup ran"
    else:
        lookup_text = "advisory lookup did not finish"
    if reason:
        lookup_text = "{} ({})".format(lookup_text, reason)

    ranking = service.get("ranking") or ""
    if ranking == DecisionRankConstants.METHOD_BASETEN:
        ranking_text = "ranking used Baseten"
    elif ranking == DecisionRankConstants.METHOD_HEURISTIC:
        ranking_text = "ranking used the local heuristic"
    elif ranking == DecisionRankConstants.METHOD_NONE:
        ranking_text = "ranking did not run"
    else:
        ranking_text = "ranking did not finish"
    return "{}: {}; {}.".format(label, lookup_text, ranking_text)


def _port_label(item):
    """
    Names one open port.

    Args:
        item (dict): A port record with `port` and `protocol`.

    Returns:
        str: A label such as `80/tcp`.
    """
    if not isinstance(item, dict):
        return str(item)
    protocol = item.get("protocol") or "tcp"
    return "{}/{}".format(item.get("port"), protocol)


def _advisory_lines(advisories):
    """
    Lists the advisories stored for the run.

    Args:
        advisories (dict): Host to advisory records.

    Returns:
        list: Summary lines.
    """
    stored = advisories if isinstance(advisories, dict) else {}
    lines = []
    for host in sorted(stored, key=host_sort_key):
        records = stored.get(host)
        if not isinstance(records, list):
            continue
        for record in records:
            if not isinstance(record, dict) or not record.get("id"):
                continue
            ports = record.get("ports") if isinstance(record.get("ports"), list) else []
            port_text = ", ".join(str(port) for port in ports) if ports else "no port"
            lines.append("- {} on {} ports {}".format(record["id"], host, port_text))
    if not lines:
        return [CoverageConstants.NO_ADVISORIES]
    return [CoverageConstants.STORED_ADVISORIES] + lines
