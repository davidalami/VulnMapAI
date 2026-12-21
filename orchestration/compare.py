"""
Compare two finished scan runs without writing anything.

The earlier start is the baseline. Ports, versions, advisories, and version-confirmed
modules are matched by host, port, and protocol so TCP and UDP on the same port stay
separate. Coverage records an open port even when version detection never wrote a
service file. Older reports with no finding block are still read from the service file.
"""

import json
from pathlib import Path

from constants import PenetrationTesterConstants
from orchestration.run_store import (
    read_run_record,
    run_directory,
    service_filenames,
)

_FINISHED_STATUSES = (
    PenetrationTesterConstants.STATUS_COMPLETED,
    PenetrationTesterConstants.STATUS_FAILED,
)


def compare_runs(root, left_id, right_id):
    """
    Diffs two saved runs.

    Args:
        root (Path): The report directory.
        left_id (str): One run directory name.
        right_id (str): The other run directory name.

    Returns:
        dict: The earlier and later run summaries, plus the four change lists.

    Raises:
        FileNotFoundError: If either id is missing, unsafe, or not a run.
        ValueError: If both ids name the same run, or either run has not finished.
    """
    if left_id == right_id:
        raise ValueError(left_id)

    left = _load_run(root, left_id)
    right = _load_run(root, right_id)
    if left['status'] not in _FINISHED_STATUSES or right['status'] not in _FINISHED_STATUSES:
        raise ValueError(left_id if left['status'] not in _FINISHED_STATUSES else right_id)
    earlier, later = _chronological(left, right)

    earlier_ports = earlier['ports']
    later_ports = later['ports']
    opened = sorted(later_ports - earlier_ports, key=_port_sort)
    closed = sorted(earlier_ports - later_ports, key=_port_sort)

    return {
        'earlier': _public_run(earlier),
        'later': _public_run(later),
        'ports_opened': [_port_row(item) for item in opened],
        'ports_closed': [_port_row(item) for item in closed],
        'versions_changed': _version_changes(earlier, later),
        'advisories_appeared': _advisory_delta(later['advisories'], earlier['advisories']),
        'advisories_disappeared': _advisory_delta(earlier['advisories'], later['advisories']),
        'modules_confirmed': _module_delta(later['confirmed'], earlier['confirmed']),
        'modules_unconfirmed': _module_delta(earlier['confirmed'], later['confirmed']),
    }


def _load_run(root, run_id):
    """
    Reads one run's ports, versions, advisories, and confirmed modules.

    Args:
        root (Path): The report directory.
        run_id (str): The run directory name.

    Returns:
        dict: The loaded run.

    Raises:
        FileNotFoundError: If the id is not a run.
    """
    directory = run_directory(root, run_id)
    record = read_run_record(directory) or {}
    services = _load_services(directory)
    return {
        'id': directory.name,
        'targets': _string_list(record.get('targets')),
        'start': record.get('start') if isinstance(record.get('start'), str) else None,
        'finish': record.get('finish') if isinstance(record.get('finish'), str) else None,
        'status': record.get('status') if isinstance(record.get('status'), str) else None,
        'ports': _open_ports(record, services),
        'versions': _versions(services),
        'advisories': _advisories(record, services),
        'confirmed': _confirmed_modules(services),
    }


def _load_services(directory):
    """
    Reads every service file in one run, skipping a file that is not JSON.

    Args:
        directory (Path): A resolved run directory.

    Returns:
        list: Payload dicts.
    """
    payloads = []
    for name in service_filenames(directory):
        try:
            payload = json.loads((Path(directory) / name).read_text())
        except (OSError, ValueError):
            continue
        if isinstance(payload, dict):
            payloads.append(payload)
    return payloads


def _open_ports(record, services):
    """
    Collects open ports for one run.

    Coverage is preferred when the run stored it, because a port can be open even
    when no service file was written. Otherwise the service files are used.

    Args:
        record (dict): The run.json payload.
        services (list): Service payloads.

    Returns:
        set: Tuples of (host, port, protocol).
    """
    coverage = record.get('coverage')
    if isinstance(coverage, list):
        ports = set()
        for row in coverage:
            if not isinstance(row, dict) or not isinstance(row.get('host'), str):
                continue
            opened = row.get('ports_open')
            if not isinstance(opened, list):
                continue
            for item in opened:
                key = _coverage_port(row['host'], item)
                if key is not None:
                    ports.add(key)
        return ports

    ports = set()
    for payload in services:
        key = _service_key(payload)
        if key is not None:
            ports.add(key)
    return ports


def _coverage_port(host, item):
    """
    Reads one coverage open-port entry.

    Args:
        host (str): The host on the coverage row.
        item: A ports_open entry.

    Returns:
        tuple: (host, port, protocol), or None when the entry is unusable.
    """
    if not isinstance(item, dict):
        return None
    port = _port_number(item.get('port'))
    if port is None:
        return None
    return (host, port, _protocol(item.get('protocol')))


def _versions(services):
    """
    Reads product and version for services that stored a finding identity.

    A legacy file with no identity is omitted rather than guessed.

    Args:
        services (list): Service payloads.

    Returns:
        dict: Service key to (product, version).
    """
    versions = {}
    for payload in services:
        identity = _identity(payload)
        if identity is None:
            continue
        key = _service_key(payload)
        if key is None:
            continue
        versions[key] = (
            str(identity.get('product') or ''),
            str(identity.get('version') or ''),
        )
    return versions


def _advisories(record, services):
    """
    Collects advisories for one run.

    Stored run advisories win. A legacy evidence list is used only when that run
    stored no advisories.

    Args:
        record (dict): The run.json payload.
        services (list): Service payloads.

    Returns:
        set: Tuples of (host, source, id, port).
    """
    stored = record.get('advisories')
    found = set()
    if isinstance(stored, dict):
        for host, records in stored.items():
            if not isinstance(host, str) or not isinstance(records, list):
                continue
            for item in records:
                found.update(_advisory_keys(host, item, None))
        if found:
            return found

    for payload in services:
        key = _service_key(payload)
        if key is None:
            continue
        host, port, _protocol_name = key
        evidence = payload.get('evidence')
        if not isinstance(evidence, list):
            continue
        for item in evidence:
            found.update(_advisory_keys(host, item, port))
    return found


def _advisory_keys(host, item, fallback_port):
    """
    Builds advisory keys for one stored record.

    Args:
        host (str): The host the advisory belongs to.
        item: One advisory record.
        fallback_port: Port to use when the record lists none.

    Returns:
        set: Advisory keys.
    """
    if not isinstance(item, dict) or not item.get('id'):
        return set()
    source = str(item.get('source') or '')
    advisory_id = str(item.get('id'))
    ports = item.get('ports')
    numbers = []
    if isinstance(ports, list):
        for port in ports:
            number = _port_number(port)
            if number is not None:
                numbers.append(number)
    if not numbers and fallback_port is not None:
        numbers.append(fallback_port)
    if not numbers:
        return {(host, source, advisory_id, None)}
    return {(host, source, advisory_id, port) for port in numbers}


def _confirmed_modules(services):
    """
    Collects version-confirmed modules for one run.

    Args:
        services (list): Service payloads.

    Returns:
        set: Tuples of (host, port, protocol, path).
    """
    confirmed = set()
    for payload in services:
        key = _service_key(payload)
        if key is None:
            continue
        host, port, protocol = key
        finding = payload.get('finding') if isinstance(payload.get('finding'), dict) else {}
        candidates = finding.get('candidates')
        if isinstance(candidates, list):
            for candidate in candidates:
                if not isinstance(candidate, dict) or not candidate.get('version_confirmed'):
                    continue
                path = str(candidate.get('path') or '').strip()
                if path:
                    confirmed.add((host, port, protocol, path))
            continue
        for path in _legacy_confirmed(payload.get('exploits')):
            confirmed.add((host, port, protocol, path))
    return confirmed


def _legacy_confirmed(exploits):
    """
    Reads version-confirmed module paths from a legacy exploits field.

    Args:
        exploits: A list of strings, a '<br>'-joined string, or None.

    Returns:
        list: Module paths marked version-confirmed.
    """
    if not exploits:
        return []
    if isinstance(exploits, str):
        lines = exploits.split('<br>')
    elif isinstance(exploits, list):
        lines = exploits
    else:
        return []

    paths = []
    for line in lines:
        text = str(line).strip()
        if '[version-confirmed]' not in text:
            continue
        path = text.split(' [', 1)[0].strip()
        if path:
            paths.append(path)
    return paths


def _service_key(payload):
    """
    Builds the host, port, and protocol key for one service file.

    Args:
        payload (dict): One service payload.

    Returns:
        tuple: (host, port, protocol), or None when the file names no service.
    """
    identity = _identity(payload) or {}
    discovery = payload.get('full_discovery_result')
    if not isinstance(discovery, dict):
        discovery = {}
    host = identity.get('host') or discovery.get('host')
    port = _port_number(identity.get('port') if identity.get('port') is not None else discovery.get('port'))
    if not host or port is None:
        return None
    protocol = identity.get('protocol') or discovery.get('protocol') or 'tcp'
    return (str(host), port, _protocol(protocol))


def _identity(payload):
    """
    Returns the finding identity when the service file stored one.

    Args:
        payload (dict): One service payload.

    Returns:
        dict: The identity, or None for a legacy file.
    """
    finding = payload.get('finding')
    if not isinstance(finding, dict):
        return None
    identity = finding.get('identity')
    return identity if isinstance(identity, dict) else None


def _version_changes(earlier, later):
    """
    Lists services whose product or version changed between two runs.

    Args:
        earlier (dict): The baseline run.
        later (dict): The later run.

    Returns:
        list: Change rows, sorted.
    """
    rows = []
    for key, later_version in later['versions'].items():
        earlier_version = earlier['versions'].get(key)
        if earlier_version is None or earlier_version == later_version:
            continue
        host, port, protocol = key
        rows.append({
            'host': host,
            'port': port,
            'protocol': protocol,
            'earlier_product': earlier_version[0],
            'earlier_version': earlier_version[1],
            'later_product': later_version[0],
            'later_version': later_version[1],
        })
    rows.sort(key=_port_sort)
    return rows


def _advisory_delta(present, absent):
    """
    Lists advisories in the first set that are missing from the second.

    Args:
        present (set): Advisory keys to keep.
        absent (set): Advisory keys to subtract.

    Returns:
        list: Advisory rows, sorted.
    """
    rows = []
    for host, source, advisory_id, port in sorted(present - absent, key=_advisory_sort):
        rows.append({
            'host': host,
            'source': source,
            'id': advisory_id,
            'port': port,
        })
    return rows


def _module_delta(present, absent):
    """
    Lists confirmed modules in the first set that are missing from the second.

    Args:
        present (set): Confirmed module keys to keep.
        absent (set): Confirmed module keys to subtract.

    Returns:
        list: Module rows, sorted.
    """
    rows = []
    for host, port, protocol, path in sorted(present - absent, key=_module_sort):
        rows.append({
            'host': host,
            'port': port,
            'protocol': protocol,
            'path': path,
        })
    return rows


def _chronological(left, right):
    """
    Orders two loaded runs by start time, then by id.

    Args:
        left (dict): One loaded run.
        right (dict): The other loaded run.

    Returns:
        tuple: (earlier, later).
    """
    left_key = (left.get('start') or '', left['id'])
    right_key = (right.get('start') or '', right['id'])
    if left_key <= right_key:
        return left, right
    return right, left


def _public_run(run):
    """
    Returns the run fields the compare page shows.

    Args:
        run (dict): A loaded run.

    Returns:
        dict: id, targets, start, finish, and status.
    """
    return {
        'id': run['id'],
        'targets': list(run['targets']),
        'start': run['start'],
        'finish': run['finish'],
        'status': run['status'],
    }


def _port_row(key):
    """
    Turns a port key into a row.

    Args:
        key (tuple): (host, port, protocol).

    Returns:
        dict: The port row.
    """
    host, port, protocol = key
    return {'host': host, 'port': port, 'protocol': protocol}


def _port_sort(item):
    """
    Orders port, version, and module rows.

    Args:
        item: A tuple key or a row dict.

    Returns:
        tuple: Sort key.
    """
    if isinstance(item, dict):
        return (item['host'], item['protocol'], item['port'], item.get('path') or '')
    if len(item) == 4:
        return (item[0], item[2], item[1], item[3])
    return (item[0], item[2], item[1])


def _advisory_sort(item):
    """
    Orders advisory keys.

    Args:
        item (tuple): (host, source, id, port).

    Returns:
        tuple: Sort key.
    """
    host, source, advisory_id, port = item
    return (host, port is None, port or 0, source, advisory_id)


def _module_sort(item):
    """
    Orders confirmed-module keys.

    Args:
        item (tuple): (host, port, protocol, path).

    Returns:
        tuple: Sort key.
    """
    host, port, protocol, path = item
    return (host, protocol, port, path)


def _string_list(raw):
    """
    Keeps a list of strings and drops anything else.

    Args:
        raw: The stored targets value.

    Returns:
        list: Target strings.
    """
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str)]


def _port_number(port):
    """
    Accepts a port number and rejects anything else.

    Args:
        port: Value claimed to be a port.

    Returns:
        int: The port, or None when it is not a port from 1 through 65535.
    """
    if isinstance(port, bool):
        return None
    if isinstance(port, int):
        number = port
    elif isinstance(port, str) and port.isdigit():
        number = int(port)
    else:
        return None
    if not 0 < number <= 65535:
        return None
    return number


def _protocol(protocol):
    """
    Normalizes a protocol name.

    Args:
        protocol: The stored protocol, or None.

    Returns:
        str: `udp` when that was stored, otherwise `tcp`.
    """
    name = str(protocol or 'tcp').strip().lower()
    return 'udp' if name == 'udp' else 'tcp'
