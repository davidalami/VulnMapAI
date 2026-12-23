"""Approved discovery: a reviewed, non-intrusive nmap run started from the workspace.

This is the one operation in the workspace that touches the network, so it is built the same way
as the rest of VulnMapAI's active features: the operator's choice is parsed into a closed
vocabulary, re-checked against policy at the point of effect, and executed by the same two-pass
scanner the command line uses. Nothing here accepts a command string, a raw nmap flag, or a
target outside the engagement's permitted assets.

What it does *not* do is exploit anything. The run finds open ports, then detects versions and
runs the discovery script category — the same passes `main.py --scope` runs. It writes a normal
run directory under `report/`, which the workspace then imports through the ordinary pipeline,
so a discovery result is indistinguishable from a scan the operator started by hand.
"""

from __future__ import annotations

import threading

from engage.core import get_doc, invalid, new_id, not_found, only_fields, require_permission
from engage.identifiers import match_scope, parse_identifier
from orchestration.run_store import create_scan_run

# Bounds the operator cannot exceed, whatever they ask for.
MIN_PORTS = 1
MAX_PORTS = 8367
MIN_PORT_TIMEOUT = 30
MAX_PORT_TIMEOUT = 600

# nmap's own top-N list only goes this high; the scanner reads the same file.
TOP_PORT_LIMIT = 8367

_UDP_SUPPORTED = True


class DiscoveryError(Exception):
    """A discovery request that cannot be honoured."""


def discovery_capabilities():
    """
    Describes the discovery operation the workspace exposes.

    Returns:
        dict: `discovery` entries and the reason the list could be empty.
    """
    return {
        'discovery': [{
            'id': 'nmap-service-discovery',
            'name': 'Nmap service discovery',
            'description': 'Find open TCP ports, then detect service versions and run the discovery '
                           'script category. No exploitation and no follow-up actions.',
            'configurable': {
                'topPorts': {'min': MIN_PORTS, 'max': MAX_PORTS, 'default': 300,
                             'label': 'Number of most common ports to probe'},
                'udp': {'default': False, 'label': 'Also scan UDP'},
                'ipv6': {'default': False, 'label': 'Allow an IPv6 target'},
            },
            'requires': ['import.run'],
        }],
        'discoveryUnavailableReason': '',
    }


def _validate_request(doc, user, body):
    """
    Validates a discovery request against the engagement's scope and the closed vocabulary.

    Args:
        doc (dict): Engagement document.
        user (dict): Acting user.
        body (dict): `operationId`, `nodeId` and optional settings.

    Returns:
        dict: The accepted request.

    Raises:
        ApiError: 422 for an unsupported operation or a value out of range.
    """
    only_fields(body, ['operationId', 'nodeId', 'topPorts', 'udp', 'ipv6'])
    if body.get('operationId') != 'nmap-service-discovery':
        raise invalid('That discovery operation is not registered in this environment.',
                      {'field': 'operationId'})
    node = doc['nodes'].get(body.get('nodeId'))
    if node is None:
        raise not_found()
    entity = doc['entities'][node['entityId']]
    if entity['kind'] != 'asset':
        raise invalid('Discovery runs against a target, not a {}.'.format(entity['kind']),
                      {'field': 'nodeId'})
    # The target must still be inside the permitted assets, checked here rather than trusted.
    if match_scope(entity['identifier'], doc['meta']['scope']) is None:
        raise invalid('This target is outside the engagement\'s permitted assets.',
                      {'field': 'nodeId'})
    parsed = parse_identifier(entity['identifier'])
    if not parsed['ok']:
        raise invalid('This target is not a usable address.', {'field': 'nodeId'})
    if parsed['type'] == 'hostname':
        raise invalid('Discovery needs an address, not a hostname: a name could resolve somewhere '
                      'the engagement did not permit.', {'field': 'nodeId'})

    raw_ports = body.get('topPorts', 300)
    # A float or a bool would otherwise be silently truncated by int(), so reject them first.
    if isinstance(raw_ports, bool) or not isinstance(raw_ports, (int, str)):
        raise invalid('topPorts must be a whole number.', {'field': 'topPorts'})
    try:
        top_ports = int(raw_ports)
    except (TypeError, ValueError):
        raise invalid('topPorts must be a whole number.', {'field': 'topPorts'})
    if isinstance(raw_ports, str) and not raw_ports.strip().isdigit():
        raise invalid('topPorts must be a whole number.', {'field': 'topPorts'})
    if not MIN_PORTS <= top_ports <= MAX_PORTS:
        raise invalid('topPorts must be between {} and {}.'.format(MIN_PORTS, MAX_PORTS),
                      {'field': 'topPorts'})
    udp = body.get('udp', False)
    ipv6 = body.get('ipv6', False)
    if not isinstance(udp, bool) or not isinstance(ipv6, bool):
        raise invalid('udp and ipv6 must be true or false.')
    if parsed['type'] == 'ipv6' and not ipv6:
        raise invalid('This target is IPv6; enable IPv6 to scan it.', {'field': 'ipv6'})
    return {'assetId': entity['id'], 'identifier': entity['identifier'], 'nodeId': node['id'],
            'topPorts': top_ports, 'udp': udp, 'ipv6': ipv6}


def start_discovery(ctx, user, engagement_id, body, scanner_factory=None, runner=None):
    """
    Starts a discovery run for one target and returns the job.

    The run happens in a background thread. Its result is imported into the engagement through
    the ordinary import pipeline, so the graph grows exactly as it does for a hand-started scan.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        body (dict): The request.
        scanner_factory (callable): Builds a scanner; injected by tests.
        runner (callable): Runs the scan; injected by tests.

    Returns:
        dict: The discovery job.
    """
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'import.run', 'start discovery operations')
    request = _validate_request(doc, user, body)
    job = {
        'id': new_id('dsc'),
        'engagementId': engagement_id,
        'nodeId': request['nodeId'],
        'identifier': request['identifier'],
        'operationId': 'nmap-service-discovery',
        'settings': {'topPorts': request['topPorts'], 'udp': request['udp'], 'ipv6': request['ipv6']},
        'status': 'running',
        'stage': 'Starting',
        'startedBy': user['id'],
        'startedByName': user['name'],
        'runId': None,
        'importId': None,
        'error': None,
    }
    # Recorded on the engagement so the activity bar can show it and a reload can find it.
    doc.setdefault('discoveries', {})[job['id']] = job
    ctx.save()
    ctx.emit(engagement_id, 'import.status', {'discovery': job})

    _run_in_background(ctx, user, engagement_id, job['id'], request, scanner_factory, runner)
    return job


def _run_in_background(ctx, user, engagement_id, job_id, request, scanner_factory, runner):
    """Runs discovery off the request thread, then imports what it produced."""
    def work():
        try:
            _execute(ctx, user, engagement_id, job_id, request, scanner_factory, runner)
        except Exception as error:  # a failed scan must leave the engagement usable
            print('[engage] discovery failed: {}'.format(error))
            _update(ctx, engagement_id, job_id, status='failed', stage='Failed',
                    error={'code': 'scan_failed', 'message': str(error)[:500]})

    thread = threading.Thread(target=work, daemon=True)
    thread.start()


def _update(ctx, engagement_id, job_id, **patch):
    """Updates a discovery job and publishes the change."""
    doc = ctx.db['engagements'].get(engagement_id)
    if doc is None:
        return None
    job = doc.get('discoveries', {}).get(job_id)
    if job is None:
        return None
    job.update(patch)
    ctx.save()
    ctx.emit(engagement_id, 'import.status', {'discovery': job})
    return job


def _execute(ctx, user, engagement_id, job_id, request, scanner_factory, runner):
    """
    Runs the scanner and imports its output.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        job_id (str): Discovery job identifier.
        request (dict): The validated request.
        scanner_factory (callable): Builds a scanner; None uses `NetworkScanner`.
        runner (callable): Runs the scan; None uses the real scanner.

    Raises:
        DiscoveryError: When the scan produced nothing usable.
    """
    from config import REPORT_DIR

    _update(ctx, engagement_id, job_id, stage='Finding open ports')
    run = create_scan_run(REPORT_DIR, [request['identifier']])
    _update(ctx, engagement_id, job_id, runId=run.id, stage='Scanning')

    if runner is not None:
        runner(run, request)
    else:
        from recon.async_scanner import NetworkScanner
        factory = scanner_factory or (lambda: NetworkScanner(
            [request['identifier']], top_ports=request['topPorts'],
            udp=request['udp'], ipv6=request['ipv6'], output_dir=run.directory))
        scanner = factory()
        found = []
        for result in scanner.execute_scan():
            found.append(result)
        _write_results(run, request, found, scanner)

    _update(ctx, engagement_id, job_id, stage='Importing results')
    import_id = _import_run(ctx, user, engagement_id, run.id)
    _update(ctx, engagement_id, job_id, status='complete', stage='Done', importId=import_id)


def _write_results(run, request, found, scanner):
    """
    Writes the run's coverage and a service report per discovered port.

    This mirrors what the batch scan records, so the adapter and the workspace read the run the
    same way they read a hand-started one.

    Args:
        run: The scan run.
        request (dict): The validated request.
        found (list): Records yielded by the scanner.
        scanner: The scanner, for the observed hosts and open ports.
    """
    observed = list(getattr(scanner, 'observed_hosts', []) or [])
    for item in found:
        host = item.get('host')
        port = item.get('port')
        if host is None or port is None:
            continue
        payload = {
            'title': item.get('service') or 'unknown',
            'finding': {
                'identity': {
                    'host': str(host), 'port': port, 'protocol': item.get('protocol') or 'tcp',
                    'product': item.get('product') or '', 'version': item.get('version') or '',
                    'service': item.get('service') or '',
                    'script': item.get('script') or {},
                    'cpe': item.get('cpe') or '',
                },
                'candidates': [], 'advisory_ids': [], 'advisory_reason': '', 'advisory_match': '',
                'status': 'ranked', 'proof_of_concept': None,
            },
            'discoveries': '',
            'advise': '',
            'full_discovery_result': {'host': str(host), 'port': port,
                                      'protocol': item.get('protocol') or 'tcp'},
        }
        run.write_service(str(host), port, payload, item.get('protocol') or 'tcp')
    open_ports = list(getattr(scanner, 'open_ports', []) or [])
    hosts = []
    for item in open_ports:
        if item['host'] not in hosts:
            hosts.append(item['host'])
    for host in observed:
        if host not in hosts:
            hosts.append(host)
    coverage = [{
        'host': host,
        'ports_requested': request['topPorts'],
        'protocols': ['tcp', 'udp'] if request['udp'] else ['tcp'],
        'ports_open': [{'port': item['port'], 'protocol': item['protocol']}
                       for item in open_ports if item['host'] == host],
        'services': [{'port': item['port'], 'protocol': item['protocol'],
                      'advisory_lookup': 'skipped',
                      'advisory_reason': 'Discovery ran from the workspace; advisory lookup and '
                                         'ranking run in a batch scan.',
                      'ranking': 'none'}
                     for item in open_ports if item['host'] == host],
    } for host in hosts]
    summary = 'Discovered {} host{} with {} open port{}.'.format(
        len(hosts), '' if len(hosts) == 1 else 's', len(open_ports),
        '' if len(open_ports) == 1 else 's')
    run.finish('completed', advisories={}, coverage=coverage, summary=summary)


def _import_run(ctx, user, engagement_id, run_id):
    """
    Imports a finished discovery run into the engagement.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        run_id (str): Run directory name.

    Returns:
        str: The import job identifier.
    """
    from config import REPORT_DIR
    from engage.ingest import create_import
    from engage.run_adapter import fixture_document, records_for_run

    records, warnings = records_for_run(REPORT_DIR, run_id)
    if warnings:
        print('[engage] discovery run {}: {}'.format(run_id, '; '.join(warnings)))
    if not records:
        raise DiscoveryError('The scan finished without recording anything.')
    body = {'importerId': 'vulnmapai-fixture', 'filename': '{}.json'.format(run_id),
            'content': fixture_document(records, run_id)}
    job = create_import(ctx, user, engagement_id, body, [])
    # A discovery result is what the operator asked for, so it is committed rather than left
    # waiting for a second confirmation. The change set is still reconciled the same way.
    if job['status'] == 'awaiting-review':
        from engage.ingest import commit_import
        commit_import(ctx, user, engagement_id, job['id'], {})
    return job['id']


def list_discoveries(ctx, user, engagement_id):
    """
    Lists the discovery jobs of one engagement, newest first.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.

    Returns:
        list: Discovery jobs.
    """
    doc = get_doc(ctx, user, engagement_id)
    return list(reversed(list(doc.get('discoveries', {}).values())))


def read_discovery(ctx, user, engagement_id, job_id):
    """
    Reads one discovery job.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        job_id (str): Discovery job identifier.

    Returns:
        dict: The job.
    """
    doc = get_doc(ctx, user, engagement_id)
    job = doc.get('discoveries', {}).get(job_id)
    if job is None:
        raise not_found()
    return job
