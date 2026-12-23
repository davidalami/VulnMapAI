"""Authorized module execution: one named Metasploit module run from the workspace.

This is the workspace's second network operation and its only active one. It is built the way
`discovery.py` is built, because the operator's authorization is the whole safety argument:

* the request is a closed vocabulary — a node and one module path, nothing else — so no raw
  module option, datastore key or command string can reach Metasploit;
* the module path must be one the index already holds, so the workspace cannot launch a module
  nobody ranked and a typo does not become a launch attempt;
* the target is re-checked against the engagement's permitted assets at the point of effect,
  and a hostname is refused because it could resolve somewhere the engagement did not permit;
* the run is recorded as evidence on the subject, and a session becomes a finding.

The authorization is the operator's click. There is no command-line equivalent for this path,
and a high rank never authorizes anything: the operator names the module.
"""

from __future__ import annotations

import threading

from engage.core import get_doc, invalid, new_id, not_found, only_fields, require_permission
from engage.identifiers import match_scope, parse_identifier

# A module that opens a session is the only proof of concept the workspace accepts.
SESSION_OPENED = 'session-opened'
NO_SESSION = 'no-session'


class ExecutionError(Exception):
    """A module run that cannot be honoured."""


def execution_capabilities():
    """
    Describes the execution operation the workspace exposes.

    Returns:
        dict: The `execution` entry, and the reason the list could be empty.
    """
    return {
        'execution': [{
            'id': 'metasploit-module',
            'name': 'Run an authorized Metasploit module',
            'description': 'Run one module against this service, named by the operator. A session '
                           'that opens is recorded as a proof of concept; a module that opens none '
                           'is recorded as an attempt. Nothing runs without this authorization.',
            'requires': ['module.run'],
        }],
        'executionUnavailableReason': '',
    }


def _service_of_technology(doc, node_id):
    """
    Finds the service a technology was observed on.

    Args:
        doc (dict): Engagement document.
        node_id (str): Technology node identifier.

    Returns:
        dict: The service entity, or None.
    """
    for edge in doc['edges'].values():
        if edge['targetNodeId'] != node_id or edge['relationship'] != 'associated-with':
            continue
        source = doc['nodes'].get(edge['sourceNodeId'])
        if source is None:
            continue
        entity = doc['entities'].get(source['entityId'])
        if entity is not None and entity['kind'] == 'service':
            return entity
    return None


def _subject(doc, node_id):
    """
    Resolves a node to the service a module would run against.

    A module runs against a host and port, so the subject is a service node. A technology is
    accepted too and resolved to the service it was observed on, because that is where an
    operator decides to follow up.

    Args:
        doc (dict): Engagement document.
        node_id (str): Node identifier.

    Returns:
        tuple: `(subject, service, asset)` entities.

    Raises:
        ApiError: 404 for an unknown node, 422 when the node is not a runnable subject.
    """
    node = doc['nodes'].get(node_id)
    if node is None:
        raise not_found()
    entity = doc['entities'][node['entityId']]
    kind = entity['kind']
    if kind == 'service':
        service = entity
    elif kind == 'technology':
        service = _service_of_technology(doc, node_id)
    else:
        raise invalid('A module runs against a service or the technology observed on it, not a '
                      '{}.'.format(kind), {'field': 'nodeId'})
    if service is None:
        raise invalid('No service was recorded for this technology, so there is no host and port '
                      'to run against.', {'field': 'nodeId'})
    asset = doc['entities'].get(service['assetId'])
    if asset is None or asset['kind'] != 'asset':
        raise invalid('This service has no target to run against.', {'field': 'nodeId'})
    return entity, service, asset


def _validate_request(doc, user, body):
    """
    Validates a module run against the closed vocabulary, the index, and the engagement's scope.

    Args:
        doc (dict): Engagement document.
        user (dict): Acting user.
        body (dict): `nodeId` and `modulePath`.

    Returns:
        dict: The accepted request.

    Raises:
        ApiError: 422 for an unknown field, a module outside the index, or a target outside the
            engagement's permitted assets.
    """
    only_fields(body, ['nodeId', 'modulePath'])
    module_path = body.get('modulePath')
    if not isinstance(module_path, str) or not module_path.strip():
        raise invalid('modulePath is required.', {'field': 'modulePath'})
    module_path = module_path.strip()
    # The path must already be a module the index holds: the workspace may not name a path of
    # its own, and a typo must not become a launch attempt.
    from engage.modules import _index
    known = {row.get('path') for row in _index() if isinstance(row, dict)}
    if module_path not in known:
        raise invalid('That module is not in the local Metasploit index.',
                      {'field': 'modulePath'})

    entity, service, asset = _subject(doc, body.get('nodeId'))
    # The target must still be inside the permitted assets, checked here rather than trusted.
    if match_scope(asset['identifier'], doc['meta']['scope']) is None:
        raise invalid('This target is outside the engagement\'s permitted assets.',
                      {'field': 'nodeId'})
    parsed = parse_identifier(asset['identifier'])
    if not parsed['ok']:
        raise invalid('This target is not a usable address.', {'field': 'nodeId'})
    if parsed['type'] == 'hostname':
        raise invalid('A module run needs an address, not a hostname: a name could resolve '
                      'somewhere the engagement did not permit.', {'field': 'nodeId'})
    return {'modulePath': module_path, 'subject': entity, 'service': service, 'asset': asset,
            'host': asset['identifier'], 'port': service['port'],
            'transport': service['transport']}


def start_module_run(ctx, user, engagement_id, body, runner=None, exploit_manager=None):
    """
    Starts one authorized module run and returns the job.

    The run happens in a background thread because a Metasploit launch takes minutes. Its result
    is recorded on the engagement when it finishes.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        body (dict): The request.
        runner (callable): Runs one module; injected by tests. Receives `(target, module_path)`
            and returns run outcomes with `path`, `session`, and `detail`.
        exploit_manager (object): Manager used when `runner` is None.

    Returns:
        dict: The module run job.

    Raises:
        ApiError: 403 without `module.run`, 422 for a refused request.
    """
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'module.run', 'run Metasploit modules')
    request = _validate_request(doc, user, body)
    job = {
        'id': new_id('mrun'),
        'engagementId': engagement_id,
        'nodeId': body.get('nodeId'),
        'modulePath': request['modulePath'],
        'identifier': request['host'],
        'port': request['port'],
        'transport': request['transport'],
        'status': 'running',
        'stage': 'Starting',
        'outcome': None,
        'detail': '',
        'commands': [],
        'log': '',
        'findingId': None,
        'evidenceId': None,
        'startedBy': user['id'],
        'startedByName': user['name'],
        'error': None,
    }
    doc.setdefault('moduleRuns', {})[job['id']] = job
    ctx.save()
    ctx.emit(engagement_id, 'import.status', {'moduleRun': job})

    _run_in_background(ctx, user, engagement_id, job['id'], request, runner, exploit_manager)
    return job


def _run_in_background(ctx, user, engagement_id, job_id, request, runner, exploit_manager):
    """Runs the module off the request thread, then records what it produced."""
    def work():
        try:
            _execute(ctx, user, engagement_id, job_id, request, runner, exploit_manager)
        except Exception as error:  # a failed launch must leave the engagement usable
            print('[engage] module run failed: {}'.format(error))
            _update(ctx, engagement_id, job_id, status='failed', stage='Failed',
                    error={'code': 'module_run_failed', 'message': str(error)[:500]})

    thread = threading.Thread(target=work, daemon=True)
    thread.start()


def _update(ctx, engagement_id, job_id, **patch):
    """Updates a module run job and publishes the change."""
    doc = ctx.db['engagements'].get(engagement_id)
    if doc is None:
        return None
    job = doc.get('moduleRuns', {}).get(job_id)
    if job is None:
        return None
    job.update(patch)
    ctx.save()
    ctx.emit(engagement_id, 'import.status', {'moduleRun': job})
    return job


def _execute(ctx, user, engagement_id, job_id, request, runner, exploit_manager):
    """
    Runs the module and records the result.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        job_id (str): Module run identifier.
        request (dict): The validated request.
        runner (callable): Module runner, or None to use Metasploit.
        exploit_manager (object): Manager for the real run.

    Raises:
        ExecutionError: When the manager produced no outcome at all.
    """
    target = {'host': request['host'], 'port': request['port']}
    _update(ctx, engagement_id, job_id, stage='Running {}'.format(request['modulePath']))
    if runner is not None:
        outcomes = runner(target, request['modulePath'])
    else:
        manager = exploit_manager
        if manager is None:
            from exploit.metasploit import ExploitManager
            manager = ExploitManager()
        outcomes = manager.apply_exploits([request['modulePath']], target)
    if not outcomes:
        raise ExecutionError('The module produced no outcome.')
    outcome = outcomes[0]
    opened = bool(getattr(outcome, 'session', False))
    detail = getattr(outcome, 'detail', '') or ''
    transcript = ''
    transcript_of = getattr(outcome, 'transcript', None)
    if callable(transcript_of):
        transcript = transcript_of() or ''
    _update(ctx, engagement_id, job_id, stage='Recording result')
    finding_id, evidence_id = _record(ctx, user, engagement_id, request, opened, detail,
                                      transcript=transcript)
    commands = list(getattr(outcome, 'commands', []) or [])
    log = getattr(outcome, 'log', '') or ''
    _update(ctx, engagement_id, job_id, status='complete', stage='Done',
            outcome=SESSION_OPENED if opened else NO_SESSION, detail=detail,
            commands=commands, log=log,
            findingId=finding_id, evidenceId=evidence_id)


def _record(ctx, user, engagement_id, request, opened, detail, transcript=''):
    """
    Records the run as evidence, and a session as a finding.

    The evidence is always recorded, because "the module ran and opened nothing" is a result an
    operator needs to see. A finding is recorded only when a session actually opened: a module
    that ran without one is an attempt, not a weakness.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        request (dict): The validated request.
        opened (bool): Whether a session opened.
        detail (str): What the manager reported.
        transcript (str): The executed commands and Metasploit's output, when captured.

    Returns:
        tuple: `(finding_id, evidence_id)`, either of which may be None.
    """
    from engage import evidence as evidence_service
    from engage.core import can
    from engage.findings import record_finding

    subject = request['subject']
    module_path = request['modulePath']
    target = '{}:{}/{}'.format(request['host'], request['port'], request['transport'])
    doc = ctx.db['engagements'][engagement_id]
    subject_node = doc['nodeByEntity'].get(subject['id'])
    finding_id = None

    if opened and can(user, 'finding.write'):
        result = record_finding(ctx, user, engagement_id, {
            'subjectNodeId': subject_node,
            'title': '{} returned a session on {}'.format(module_path, target),
            'severity': 'critical',
            'description': 'The authorized module `{}` was run against {} and opened a Metasploit '
                           'session.'.format(module_path, target),
            'severityRationale': 'A session is remote code execution on the target, which is the '
                                 'highest impact a network service can present.',
            'impact': 'A session was obtained through the module, which allows the target to be '
                      'operated as the session user.',
            'recommendation': 'Patch or remove the affected service. Confirm the fix by re-running '
                              'this module after remediation.',
            'limitations': 'Recorded from a module the operator authorized. The session was not '
                           'used to assess lateral exposure.',
        })
        finding_id = result['finding']['id']

    if can(user, 'evidence.add'):
        evidence = evidence_service.add_evidence(ctx, user, engagement_id, {
            'title': 'Module run: {} on {}'.format(module_path, target),
            'source': 'Metasploit, run from the workspace with operator authorization',
            'contentText': _run_artifact(module_path, target, opened, detail, transcript),
            'limitations': 'A module that opened no session may still have exercised the service. '
                           'The run itself is not proof of a weakness.',
            'links': [{'nodeId': subject_node, 'relationship': 'describes'}],
        })
        evidence_id = evidence['evidence']['id']
    else:
        evidence_id = None
    return finding_id, evidence_id


def _run_artifact(module_path, target, opened, detail, transcript):
    """
    Builds the evidence artifact for one module run.

    The artifact is the run's record: what was executed, what Metasploit printed, and what the
    outcome was. A sentence saying "no session" is not enough to reproduce a run or to dispute
    it, so the commands and the tool's own output are kept verbatim.

    Args:
        module_path (str): The module that ran.
        target (str): `host:port/protocol`.
        opened (bool): Whether a session opened.
        detail (str): The outcome sentence.
        transcript (str): Commands and console output, or '' when none was captured.

    Returns:
        str: The artifact text.
    """
    lines = [
        'Module run record',
        '=================',
        '',
        'Module   : {}'.format(module_path),
        'Target   : {}'.format(target),
        'Outcome  : {}'.format('a session opened' if opened else 'no session opened'),
        'Detail   : {}'.format(detail or 'not reported'),
        '',
    ]
    if transcript:
        lines.append(transcript)
        lines.append('')
    else:
        lines.extend([
            'Execution transcript',
            '--------------------',
            'Not captured: the Metasploit console was unavailable for this run. The outcome',
            'above is what the module reported.',
            '',
        ])
    return '\n'.join(lines)


def list_module_runs(ctx, user, engagement_id):
    """
    Lists the module runs of one engagement, newest first.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.

    Returns:
        list: Module run jobs.
    """
    doc = get_doc(ctx, user, engagement_id)
    return list(reversed(list(doc.get('moduleRuns', {}).values())))


def read_module_run(ctx, user, engagement_id, job_id):
    """
    Reads one module run.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        job_id (str): Module run identifier.

    Returns:
        dict: The job.
    """
    doc = get_doc(ctx, user, engagement_id)
    job = doc.get('moduleRuns', {}).get(job_id)
    if job is None:
        raise not_found()
    return job
