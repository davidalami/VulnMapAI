import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from attack.scope import normalize_host
from constants import CoverageConstants, PenetrationTesterConstants

# The run record is not a service report. Viewers and listings skip this name.
RUN_FILE = PenetrationTesterConstants.RUN_FILE

_FINISHED_STATUSES = (
    PenetrationTesterConstants.STATUS_COMPLETED,
    PenetrationTesterConstants.STATUS_FAILED,
)


def write_json_atomic(path, payload):
    """
    Writes JSON to `path` by renaming a finished temporary file over it.

    The destination is not created or truncated until the payload has been serialized, so a crash
    or an error during the write cannot leave an empty or half-written file where a reader expects
    a finished report.

    Args:
        path (Path): Destination, replaced if it already exists.
        payload: Any JSON-serializable value.

    Raises:
        TypeError: If `payload` is not JSON-serializable.
        OSError: If the file cannot be written or renamed.
    """
    directory = Path(path).parent
    directory.mkdir(parents=True, exist_ok=True)
    descriptor, tmp_name = tempfile.mkstemp(prefix='.{}.'.format(Path(path).name), dir=str(directory))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(descriptor, 'w') as handle:
            json.dump(payload, handle)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(path))
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def service_filename(host, port, protocol='tcp'):
    """
    Builds the service-report filename for one host, port, and protocol.

    The host is reduced to a canonical IP first, so a hostname or a path cannot become the
    filename. IPv6 colons are replaced so the name stays a single path segment. TCP keeps the
    existing `<host>_<port>.json` name. UDP adds `_udp`, so the same port number on both
    protocols stays two reports.

    Args:
        host (str): Discovered host, as an IP address.
        port (int): Discovered port.
        protocol (str): `tcp` or `udp`.

    Returns:
        str: A filename such as '10.0.0.5_80.json', '10.0.0.5_53_udp.json', or 'fd00__1_443.json'.

    Raises:
        ScopeError: If `host` is not an IP address.
        ValueError: If `port` is not a port number, or `protocol` is not tcp or udp.
    """
    address = normalize_host(str(host))
    number = _port_number(port)
    name = _protocol_name(protocol)
    stem = '{}_{}'.format(address.replace(':', '_'), number)
    if name == 'udp':
        stem = '{}_udp'.format(stem)
    return '{}.json'.format(stem)


def _protocol_name(protocol):
    """
    Accepts tcp or udp and rejects anything else.

    Args:
        protocol: Value claimed to be a transport protocol.

    Returns:
        str: `tcp` or `udp`.

    Raises:
        ValueError: If the value is not tcp or udp.
    """
    name = str(protocol or 'tcp').strip().lower()
    if name not in ('tcp', 'udp'):
        raise ValueError('Protocol {!r} is not tcp or udp.'.format(protocol))
    return name


def _port_number(port):
    """
    Accepts an integer TCP port and rejects bools and other lookalikes.

    Args:
        port: Value claimed to be a port.

    Returns:
        int: The port number.

    Raises:
        ValueError: If the value is not a port from 1 through 65535.
    """
    # bool is a subclass of int; True would otherwise become port 1.
    if isinstance(port, bool):
        raise ValueError('Port {!r} is not a TCP port number.'.format(port))
    if isinstance(port, int):
        number = port
    elif isinstance(port, str) and port.isdigit():
        number = int(port)
    else:
        raise ValueError('Port {!r} is not a TCP port number.'.format(port))
    if not 0 < number <= 65535:
        raise ValueError('Port {!r} is not a TCP port number.'.format(port))
    return number


class ScanRun:
    """
    One batch scan on disk: a directory, a `run.json` record, and one file per service.

    Attributes:
        directory (Path): The run directory, already created.
    """

    def __init__(self, directory):
        self.directory = Path(directory)

    @property
    def id(self):
        """
        Returns:
            str: The run directory name.
        """
        return self.directory.name

    def write_service(self, host, port, payload, protocol='tcp'):
        """
        Writes one finished service report, named by host, port, and protocol.

        Args:
            host (str): Discovered host. Must be an IP address.
            port (int): Discovered port.
            payload (dict): The complete report body.
            protocol (str): `tcp` or `udp`. TCP keeps the existing filename.

        Returns:
            Path: The service file that was written.
        """
        destination = self.directory / service_filename(host, port, protocol)
        write_json_atomic(destination, payload)
        return destination

    def finish(self, status, advisories=None, coverage=None, summary=None, usage=None):
        """
        Records a terminal status, the time the scan stopped, the advisories, and the coverage.

        Advisories are stored once per host, with the ports where each matched, rather than repeated
        in every service file that cites the same record. Coverage is one row per host the scan
        checked, including a host with no open ports. The summary is written from those rows and
        from the stored advisories.

        Args:
            status (str): `completed` or `failed`.
            advisories (dict): Host to a list of advisory records. Omitted when nothing was retrieved.
            coverage (list): One coverage row per host. Omitted when none were recorded.
            summary (str): The scan summary written from the coverage rows and advisories.

        Raises:
            ValueError: If `status` is not a terminal status.
        """
        if status not in _FINISHED_STATUSES:
            raise ValueError('Unsupported run status {!r}.'.format(status))
        record_path = self.directory / RUN_FILE
        payload = json.loads(record_path.read_text())
        payload['status'] = status
        payload['finish'] = datetime.now(timezone.utc).isoformat()
        payload['advisories'] = dict(advisories or {})
        payload['coverage'] = list(coverage or [])
        payload['summary'] = summary if isinstance(summary, str) else ''
        if isinstance(usage, dict):
            payload['usage'] = usage
        write_json_atomic(record_path, payload)


def fail_unfinished_run(directory):
    """
    Marks a run `failed` when it is still recorded as `running`.

    A run that already reached a terminal status, or whose record cannot be read, is left as it is.

    Args:
        directory (Path): The run directory.

    Returns:
        bool: True when the run was marked failed.
    """
    record = read_run_record(directory)
    if record is None or record.get('status') != PenetrationTesterConstants.STATUS_RUNNING:
        return False
    ScanRun(directory).finish(
        PenetrationTesterConstants.STATUS_FAILED,
        advisories=record.get('advisories'), coverage=record.get('coverage'),
        summary=CoverageConstants.SCAN_FAILED)
    return True


def create_scan_run(root, targets):
    """
    Creates a new run directory and writes `run.json` with status `running`.

    Older directories under `root` are left in place. The directory name is the UTC start time,
    with a numeric suffix if that name is already taken.

    Args:
        root (Path): The report directory that holds every run.
        targets (list): Canonical CIDRs and addresses this scan is allowed to record.

    Returns:
        ScanRun: The new run, with `run.json` already on disk.
    """
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)
    directory = _allocate_directory(root, started)
    write_json_atomic(directory / RUN_FILE, {
        'targets': list(targets),
        'start': started.isoformat(),
        'finish': None,
        'status': PenetrationTesterConstants.STATUS_RUNNING,
        'advisories': {},
        'coverage': [],
        'summary': '',
        'usage': {},
    })
    return ScanRun(directory)


def _allocate_directory(root, started):
    """
    Creates an empty directory whose name sorts with the scan's start time.

    Args:
        root (Path): Parent directory.
        started (datetime): UTC start time used in the directory name.

    Returns:
        Path: The new directory.
    """
    stamp = started.strftime('%Y%m%dT%H%M%S%fZ')
    candidate = root / stamp
    suffix = 2
    while True:
        try:
            candidate.mkdir(parents=True)
            return candidate
        except FileExistsError:
            candidate = root / '{}-{}'.format(stamp, suffix)
            suffix += 1


def run_directory(root, run_id):
    """
    Resolves a run id to its directory, refusing names that escape the report folder.

    Args:
        root (Path): The report directory.
        run_id (str): A single path segment, as stored on disk or requested from a URL.

    Returns:
        Path: The resolved run directory, which contains `run.json`.

    Raises:
        FileNotFoundError: If the id is missing, not a run, or resolves outside `root`.
    """
    folder = Path(root).resolve()
    if not run_id or run_id in {'.', '..'} or Path(run_id).name != run_id:
        raise FileNotFoundError(run_id)
    candidate = (folder / run_id).resolve()
    if candidate.parent != folder or not candidate.is_dir():
        raise FileNotFoundError(run_id)
    if not (candidate / RUN_FILE).is_file():
        raise FileNotFoundError(run_id)
    return candidate


def service_path(root, run_id, filename):
    """
    Resolves a service filename inside one run.

    Args:
        root (Path): The report directory.
        run_id (str): The run directory name.
        filename (str): A service report filename. `run.json` is not a service report.

    Returns:
        Path: The resolved service file.

    Raises:
        FileNotFoundError: If the name is not a JSON file directly inside that run.
    """
    directory = run_directory(root, run_id)
    if not filename or filename == RUN_FILE or Path(filename).name != filename:
        raise FileNotFoundError(filename)
    candidate = (directory / filename).resolve()
    if candidate.parent != directory or candidate.suffix != '.json' or not candidate.is_file():
        raise FileNotFoundError(filename)
    return candidate


def service_filenames(directory):
    """
    Lists finished service reports in one run directory.

    Args:
        directory (Path): A resolved run directory.

    Returns:
        list: Filenames, sorted, excluding `run.json` and any name that resolves elsewhere.
    """
    resolved = Path(directory).resolve()
    names = []
    for path in resolved.iterdir():
        if not path.is_file() or path.suffix != '.json' or path.name == RUN_FILE:
            continue
        if path.resolve().parent != resolved:
            continue
        names.append(path.name)
    return sorted(names)


def list_runs(root):
    """
    Reads every finished-or-in-progress run under the report directory.

    Directories without a readable `run.json`, and directory names that resolve outside `root`,
    are skipped. The newest start time is first.

    Args:
        root (Path): The report directory.

    Returns:
        list: Dicts with `id`, `targets`, `start`, `finish`, `status`, `coverage`, and `summary`.
    """
    folder = Path(root)
    if not folder.is_dir():
        return []

    runs = []
    for child in folder.iterdir():
        if not child.is_dir():
            continue
        try:
            directory = run_directory(folder, child.name)
        except FileNotFoundError:
            continue
        summary = _read_summary(directory)
        if summary is not None:
            runs.append(summary)

    runs.sort(key=lambda item: (item.get('start') or '', item['id']), reverse=True)
    return runs


def _read_summary(directory):
    """
    Reads the fields the viewer needs from `run.json`.

    Args:
        directory (Path): A run directory that contains `run.json`.

    Returns:
        dict: The summary, or None when the file is unreadable or not an object.
    """
    payload = read_run_record(directory)
    if payload is None:
        return None

    targets = payload.get('targets')
    if not isinstance(targets, list) or not all(isinstance(item, str) for item in targets):
        targets = []

    return {
        'id': directory.name,
        'targets': targets,
        'start': payload.get('start') if isinstance(payload.get('start'), str) else None,
        'finish': payload.get('finish') if isinstance(payload.get('finish'), str) else None,
        'status': payload.get('status') if isinstance(payload.get('status'), str) else None,
        'advisories': _read_advisories(payload.get('advisories')),
        'coverage': _read_coverage(payload.get('coverage')),
        'summary': payload.get('summary') if isinstance(payload.get('summary'), str) else '',
    }


def read_run_record(directory):
    """
    Reads `run.json` for one run directory.

    Args:
        directory (Path): The run directory.

    Returns:
        dict: The decoded record, or None when it is missing, unreadable, or not an object.
    """
    try:
        payload = json.loads((Path(directory) / RUN_FILE).read_text())
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def advisories_for(root, run_id, host, port):
    """
    Returns the advisories a run stored for one service.

    Advisories are kept once per host, with the ports that matched, so a record shared by two
    services on the same host is stored once and read for each of them here.

    Args:
        root (Path): The report directory.
        run_id (str): The run directory name.
        host (str): The finding's host.
        port (int): The finding's port.

    Returns:
        list: Advisory records whose `ports` include this port. Empty when there are none.
    """
    try:
        directory = run_directory(root, run_id)
    except FileNotFoundError:
        return []
    record = read_run_record(directory)
    if record is None:
        return []
    stored = _read_advisories(record.get('advisories')).get(str(host), [])
    return [item for item in stored if port in item.get('ports', [])]


def _read_coverage(raw):
    """
    Reads the per-host coverage rows from a run record.

    Args:
        raw: The stored `coverage` value.

    Returns:
        list: Rows that name a host. Anything else is dropped.
    """
    if not isinstance(raw, list):
        return []
    return [row for row in raw if isinstance(row, dict) and isinstance(row.get('host'), str)]


def _read_advisories(raw):
    """
    Reads the per-host advisory map the run record keeps.

    Args:
        raw: The stored `advisories` value.

    Returns:
        dict: Host to a list of records, with anything unreadable dropped.
    """
    if not isinstance(raw, dict):
        return {}
    cleaned = {}
    for host, records in raw.items():
        if not isinstance(host, str) or not isinstance(records, list):
            continue
        cleaned[host] = [record for record in records if isinstance(record, dict)]
    return cleaned
