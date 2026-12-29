"""The "New scan" operation: scan one or more targets straight into an engagement.

Approved discovery in `engage/discovery.py` scans a single target node that is already on the graph.
This is the front-door version a new user reaches for: paste a list of addresses, start one scan, and
watch services, advisories and ranked modules appear. It shares the one scan engine
(`orchestration/scan_service.py`), so a scan started here is enriched exactly like any other.

Targets are IPs and CIDRs only. A hostname is refused because it could resolve somewhere the
engagement never authorized, and every bad line is reported with its line number before anything runs.
"""

from __future__ import annotations

import ipaddress
import threading

from constants import ScanServiceConstants
from engage.core import get_doc, invalid, new_id, not_found, only_fields, require_permission
from engage.jobs import fail_run
from orchestration.run_store import create_scan_run
from orchestration.scan_service import ScanCancelled, run_scan

MIN_PORTS = 1
MAX_PORTS = 8367
MAX_TARGETS = 256

_CANCELS = {}


def _classify(text):
    """
    Classifies one target line as an IP/CIDR or a rejection.

    Args:
        text (str): The trimmed line.

    Returns:
        tuple: `(canonical, reason)`. `canonical` is a network string on success; `reason` explains
        a rejection and is empty on success.
    """
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None, 'Not an IP address or CIDR. Hostnames are not allowed, because a name could ' \
                     'resolve to an address the engagement did not authorize.'
    return str(network), ''


def parse_targets(body):
    """
    Splits and validates the target list, reporting each bad line.

    Accepts `targetsText` (a pasted block, `#` comments allowed) or `targets` (a list). Duplicates and
    overlapping networks are left for the scan engine to collapse; this only parses and reports.

    Args:
        body (dict): The request body.

    Returns:
        tuple: `(accepted, rejected)`. `rejected` entries carry `line`, `input` and `reason`.
    """
    raw = body.get('targetsText')
    if isinstance(raw, str):
        lines = raw.splitlines()
    elif isinstance(body.get('targets'), list):
        lines = body['targets']
    else:
        lines = []
    accepted, rejected, seen = [], [], set()
    for index, line in enumerate(lines, 1):
        text = str(line or '').split('#', 1)[0].strip()
        if not text:
            continue
        canonical, reason = _classify(text)
        if reason:
            rejected.append({'line': index, 'input': text, 'reason': reason})
        elif canonical not in seen:
            seen.add(canonical)
            accepted.append(canonical)
    return accepted, rejected


def _validate(body):
    """Validates the whole request and returns the accepted settings, or raises 422."""
    only_fields(body, ['name', 'targets', 'targetsText', 'topPorts', 'udp', 'ipv6'])
    accepted, rejected = parse_targets(body)
    if rejected:
        raise invalid('Some targets are not usable; fix them and try again.',
                      {'field': 'targets', 'rejected': rejected})
    if not accepted:
        raise invalid('Enter at least one IP address or CIDR to scan.', {'field': 'targets'})
    if len(accepted) > MAX_TARGETS:
        raise invalid('Scan at most {} targets at once.'.format(MAX_TARGETS), {'field': 'targets'})
    top_ports = body.get('topPorts', 500)
    if isinstance(top_ports, bool) or not isinstance(top_ports, int) or not MIN_PORTS <= top_ports <= MAX_PORTS:
        raise invalid('Ports to scan must be a whole number between {} and {}.'.format(MIN_PORTS, MAX_PORTS),
                      {'field': 'topPorts'})
    udp = body.get('udp', False)
    ipv6 = body.get('ipv6', False)
    if not isinstance(udp, bool) or not isinstance(ipv6, bool):
        raise invalid('udp and ipv6 must be true or false.')
    if not ipv6 and any(ipaddress.ip_network(t).version == 6 for t in accepted):
        raise invalid('A target is IPv6; enable IPv6 to scan it.', {'field': 'ipv6'})
    return {'targets': accepted, 'topPorts': top_ports, 'udp': udp, 'ipv6': ipv6}


def create_and_scan(ctx, user, body, scanner=None, runner=None):
    """
    Creates an engagement for the given targets and starts scanning them in one step.

    This is the single call behind the "New scan" button: a new user pastes addresses and gets a
    running scan, without first creating an engagement by hand.

    Args:
        ctx (Context): The store.
        user (dict): Acting user, who becomes the owner.
        body (dict): `name` (optional), `targets`/`targetsText`, `topPorts`, `udp`, `ipv6`.
        scanner: A prebuilt scanner, injected by tests.
        runner (callable): Replaces the scan, injected by tests.

    Returns:
        dict: `engagementId`, the `engagement`, and the `scan` job.

    Raises:
        ApiError: 403 without the needed permissions, 422 for a bad request.
    """
    from datetime import datetime, timedelta, timezone
    from engage.graph import create_engagement

    accepted, rejected = parse_targets(body)
    if rejected:
        raise invalid('Some targets are not usable; fix them and try again.',
                      {'field': 'targets', 'rejected': rejected})
    if not accepted:
        raise invalid('Enter at least one IP address or CIDR to scan.', {'field': 'targets'})
    now = datetime.now(timezone.utc)
    name = (body.get('name') or '').strip()
    if len(name) < 3:
        name = 'Scan {}'.format(now.strftime('%Y-%m-%d %H:%M UTC'))
    engagement = create_engagement(ctx, user, {
        'name': name[:120],
        'purpose': (body.get('purpose') or '').strip() or 'Authorized scan started from the workspace.',
        'ownerId': user['id'],
        'scope': accepted,
        'windowStart': now.isoformat(),
        'windowEnd': (now + timedelta(days=14)).isoformat(),
    })
    scan = start_scan(ctx, user, engagement['id'], {
        'targets': accepted, 'topPorts': body.get('topPorts', 500),
        'udp': body.get('udp', False), 'ipv6': body.get('ipv6', False),
    }, scanner=scanner, runner=runner)
    return {'engagementId': engagement['id'], 'engagement': engagement, 'scan': scan}


def start_scan(ctx, user, engagement_id, body, scanner=None, runner=None):
    """
    Starts one scan over the given targets and imports the result into the engagement.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement to grow.
        body (dict): The request.
        scanner: A prebuilt scanner, injected by tests.
        runner (callable): Replaces the whole scan, injected by tests. Receives `(run, request)`.

    Returns:
        dict: The scan job.

    Raises:
        ApiError: 403 without `import.run`, 422 for a bad request.
    """
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'import.run', 'start scans')
    request = _validate(body)
    job = {
        'id': new_id('scan'),
        'engagementId': engagement_id,
        'targets': request['targets'],
        'identifier': ', '.join(request['targets']),
        'settings': {'topPorts': request['topPorts'], 'udp': request['udp'], 'ipv6': request['ipv6']},
        'status': 'running',
        'stage': 'Starting',
        'startedBy': user['id'],
        'startedByName': user['name'],
        'runId': None,
        'importId': None,
        'error': None,
    }
    doc.setdefault('scans', {})[job['id']] = job
    _CANCELS[job['id']] = threading.Event()
    ctx.save()
    ctx.emit(engagement_id, 'import.status', {'scan': job})

    def work():
        try:
            _execute(ctx, user, engagement_id, job['id'], request, scanner, runner)
        except ScanCancelled:
            _update(ctx, engagement_id, job['id'], status='canceled', stage='Canceled',
                    error={'code': 'canceled', 'message': ScanServiceConstants.CANCELLED})
        except Exception as error:  # a failed scan must leave the engagement usable
            print('[engage] scan failed: {}'.format(error))
            _update(ctx, engagement_id, job['id'], status='failed', stage='Failed',
                    error={'code': 'scan_failed', 'message': str(error)[:500]})
        finally:
            _CANCELS.pop(job['id'], None)

    threading.Thread(target=work, daemon=True).start()
    return job


def _execute(ctx, user, engagement_id, job_id, request, scanner, runner):
    """Runs the scan over every target, then imports what it wrote."""
    from config import REPORT_DIR
    from engage.discovery import _import_run

    run = create_scan_run(REPORT_DIR, request['targets'])
    _update(ctx, engagement_id, job_id, runId=run.id, stage=ScanServiceConstants.STAGE_SCANNING)
    event = _CANCELS.get(job_id)
    cancelled = event.is_set if event is not None else (lambda: False)

    def on_progress(info):
        _update(ctx, engagement_id, job_id, stage='{} ({} services found)'.format(
            info['stage'], info['servicesFound']))

    try:
        if runner is not None:
            runner(run, request)
        else:
            run_scan(request['targets'], top_ports=request['topPorts'], report_root=REPORT_DIR,
                     udp=request['udp'], ipv6=request['ipv6'], run=run, scanner=scanner,
                     on_progress=on_progress, cancelled=cancelled)
    finally:
        fail_run(REPORT_DIR, run.id)

    _update(ctx, engagement_id, job_id, stage=ScanServiceConstants.STAGE_IMPORTING)
    import_id = _import_run(ctx, user, engagement_id, run.id)
    _update(ctx, engagement_id, job_id, status='complete', stage='Done', importId=import_id)


def _update(ctx, engagement_id, job_id, **patch):
    """Updates a scan job and publishes the change."""
    doc = ctx.db['engagements'].get(engagement_id)
    if doc is None:
        return None
    job = doc.get('scans', {}).get(job_id)
    if job is None:
        return None
    job.update(patch)
    ctx.save()
    ctx.emit(engagement_id, 'import.status', {'scan': job})
    return job


def cancel_scan(ctx, user, engagement_id, job_id):
    """Asks a running scan to stop at its next checkpoint."""
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'import.run', 'cancel scans')
    job = doc.get('scans', {}).get(job_id)
    if job is None:
        raise not_found()
    if job['status'] != 'running':
        raise invalid('This scan is {} and can no longer be canceled.'.format(job['status']))
    event = _CANCELS.get(job_id)
    if event is not None:
        event.set()
    return _update(ctx, engagement_id, job_id, stage='Canceling') or job


def list_scans(ctx, user, engagement_id):
    """Lists the scans of one engagement, newest first."""
    doc = get_doc(ctx, user, engagement_id)
    return list(reversed(list(doc.get('scans', {}).values())))


def read_scan(ctx, user, engagement_id, job_id):
    """Reads one scan job."""
    doc = get_doc(ctx, user, engagement_id)
    job = doc.get('scans', {}).get(job_id)
    if job is None:
        raise not_found()
    return job
