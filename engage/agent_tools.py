"""Closed-vocabulary tools the chat agent may call.

Each handler validates arguments, re-checks scope at execution time, and returns a JSON-serializable
dict. Nothing here accepts a shell command or raw nmap flags from the model.
"""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from constants import EngageChatConstants, ScannerConstants
from engage.agent_policy import SUPPORTED_TOOLS, may_run_tool
from engage.chat import build_node_context, _evidence_excerpt, _owning_asset
from engage.core import ApiError, get_doc, not_found
from engage.graph import engagement_summary
from engage.http_probe import HttpProbeRefused, http_request
from engage.identifiers import match_scope, parse_identifier


@dataclass
class AgentInjectables:
    """Test hooks and optional runners for network tools."""

    http_runner: Optional[Callable] = None
    nmap_followup: Optional[Callable] = None
    discovery_starter: Optional[Callable] = None
    module_starter: Optional[Callable] = None


@dataclass
class AgentRunContext:
    """Everything a tool handler needs for one chat turn."""

    store: object
    user: dict
    engagement_id: str
    focus_node_id: str
    injectables: AgentInjectables = field(default_factory=AgentInjectables)


_FOLLOWUP_NAMES = ', '.join(sorted(ScannerConstants.FOLLOWUP_CHECKS.keys()))
TOOL_CATALOG = '''
You have tools available as function calls; call them instead of guessing. Use a read tool when the
record above does not answer the question, and only name a host, port, node id or module path that
appears in the record or in a tool result.

Read tools touch nothing: find_nodes, read_node, read_evidence, list_findings, read_history,
engagement_summary, list_modules, lookup_advisories.

Network tools act on the target and are permission-checked and scope-checked when they run:
http_request (curl), nmap_script, nmap_discover, msf_run_module.

nmap_script check must be one of: {}.
A brute-force check (ftp-brute, ssh-brute, mysql-brute) is only for an explicit operator request.
When you are done, answer in plain text without calling a tool.
'''.format(_FOLLOWUP_NAMES)


def _doc(agent: AgentRunContext):
    return get_doc(agent.store, agent.user, agent.engagement_id)


def _object(properties, required=None):
    """Builds one JSON-schema object for a tool's arguments."""
    return {'type': 'object', 'properties': properties, 'required': list(required or []),
            'additionalProperties': False}


def _string(description, enum=None):
    """Builds one string schema."""
    schema = {'type': 'string', 'description': description}
    if enum:
        schema['enum'] = list(enum)
    return schema


def _integer(description, minimum=None, maximum=None):
    """Builds one integer schema."""
    schema = {'type': 'integer', 'description': description}
    if minimum is not None:
        schema['minimum'] = minimum
    if maximum is not None:
        schema['maximum'] = maximum
    return schema


def tool_schemas():
    """
    Returns the OpenAI function definitions for the closed tool catalog.

    The schema is the security boundary: a field that is not described here cannot be supplied,
    so no free-form flag, command string or module option reaches an executor.

    Returns:
        list: One function definition per tool, in catalog order.
    """
    from constants import ScannerConstants

    limit = EngageChatConstants.MAX_AGENT_LIST
    return [
        {'type': 'function', 'function': {
            'name': 'find_nodes',
            'description': 'Search the engagement graph for nodes. Use this before naming a host '
                           'or node id you did not already see.',
            'parameters': _object({
                'kind': _string('Entity kind to filter on.'),
                'label': _string('Substring of the node label.'),
                'product': _string('Substring of the product or technology name.'),
                'port': _integer('Exact port number.'),
                'severity': _string('Finding severity.'),
                'validation': _string('Finding validation state.'),
                'limit': _integer('Maximum results.', 1, limit),
            })}},
        {'type': 'function', 'function': {
            'name': 'read_node',
            'description': 'Read one node: its record, neighbours, readable evidence, notes and '
                           'recent activity.',
            'parameters': _object({'nodeId': _string('Node identifier.')}, ['nodeId'])}},
        {'type': 'function', 'function': {
            'name': 'read_evidence',
            'description': 'Read the text of one evidence artifact, subject to this role\'s access.',
            'parameters': _object({'nodeId': _string('Evidence node identifier.')}, ['nodeId'])}},
        {'type': 'function', 'function': {
            'name': 'list_findings',
            'description': 'List recorded findings with severity, validation and host.',
            'parameters': _object({
                'severity': _string('Severity to filter on.'),
                'validation': _string('Validation state to filter on.'),
                'asset': _string('Only findings whose owning asset has this identifier.'),
                'limit': _integer('Maximum results.', 1, limit),
            })}},
        {'type': 'function', 'function': {
            'name': 'read_history',
            'description': 'Read recent audit entries, so you do not propose a step already taken.',
            'parameters': _object({
                'nodeId': _string('Restrict to one node.'),
                'limit': _integer('Maximum entries.', 1, limit),
            })}},
        {'type': 'function', 'function': {
            'name': 'engagement_summary',
            'description': 'Read engagement metadata, record counts and permitted assets.',
            'parameters': _object({})}},
        {'type': 'function', 'function': {
            'name': 'list_modules',
            'description': 'List Metasploit modules that mention the product observed on a service '
                           'or technology node. A listing is a reference, not a test.',
            'parameters': _object({'nodeId': _string('Service or technology node identifier.')},
                                  ['nodeId'])}},
        {'type': 'function', 'function': {
            'name': 'lookup_advisories',
            'description': 'Retrieve attributed advisories for a service or technology, as '
                           'references with source URLs.',
            'parameters': _object({'nodeId': _string('Service or technology node identifier.')},
                                  ['nodeId'])}},
        {'type': 'function', 'function': {
            'name': 'http_request',
            'description': 'Send one bounded HTTP request with curl to an in-scope address. Use it '
                           'to confirm what a web service returns. Only IPs inside the engagement '
                           'are accepted.',
            'parameters': _object({
                'host': _string('Target IP address, inside the engagement scope.'),
                'port': _integer('Target TCP port.', 1, 65535),
                'tls': {'type': 'boolean', 'description': 'Use HTTPS.'},
                'method': _string('HTTP method.', ['GET', 'HEAD', 'POST', 'OPTIONS']),
                'path': _string('Request path, beginning with /.'),
                'headers': {'type': 'array', 'description': 'Extra request headers.',
                            'maxItems': EngageChatConstants.MAX_HTTP_HEADERS,
                            'items': _object({
                                'name': _string('Header name.'),
                                'value': _string('Header value.'),
                            }, ['name', 'value'])},
                'body': _string('Request body for POST or OPTIONS.'),
            }, ['host', 'port'])}},
        {'type': 'function', 'function': {
            'name': 'nmap_script',
            'description': 'Run one allowlisted nmap script against a service already observed on '
                           'an in-scope address. The script is chosen by name; no nmap flags are '
                           'accepted.',
            'parameters': _object({
                'host': _string('Target IP address, inside the engagement scope.'),
                'port': _integer('Target TCP port.', 1, 65535),
                'check': _string('Allowlisted script name.',
                                 sorted(ScannerConstants.FOLLOWUP_CHECKS)),
                'service': _string('The service nmap already named on that port.'),
                'protocol': _string('Transport.', ['tcp', 'udp']),
            }, ['host', 'port', 'check', 'service'])}},
        {'type': 'function', 'function': {
            'name': 'nmap_discover',
            'description': 'Start approved nmap service discovery for one asset node. Runs in the '
                           'background and imports its results into the engagement.',
            'parameters': _object({
                'nodeId': _string('Asset node identifier.'),
                'topPorts': _integer('How many common ports to probe.', 1, 8367),
                'udp': {'type': 'boolean', 'description': 'Also scan UDP.'},
                'ipv6': {'type': 'boolean', 'description': 'Allow an IPv6 target.'},
            }, ['nodeId'])}},
        {'type': 'function', 'function': {
            'name': 'msf_run_module',
            'description': 'Run one Metasploit module from the local index against a service or '
                           'technology node. Requires module.run permission. A session that opens '
                           'is recorded as a finding; a run without one is recorded as an attempt.',
            'parameters': _object({
                'nodeId': _string('Service or technology node identifier.'),
                'modulePath': _string('Module path, which must already be in the local index.'),
            }, ['nodeId', 'modulePath'])}},
    ]


def _cap(text: str) -> str:
    text = str(text)
    limit = EngageChatConstants.MAX_TOOL_OUTPUT_CHARS
    return text if len(text) <= limit else text[:limit] + '\n… [truncated]'


def _require_scope(agent: AgentRunContext, host: str):
    doc = _doc(agent)
    if match_scope(host, doc['meta']['scope']) is None:
        raise ValueError('{} is outside permitted assets.'.format(host))
    parsed = parse_identifier(host)
    if not parsed['ok'] or parsed['type'] == 'hostname':
        raise ValueError('Target must be an IP address in scope.')


def _service_at(agent: AgentRunContext, host: str, port: int, protocol: str = 'tcp'):
    doc = _doc(agent)
    for entity in doc['entities'].values():
        if entity['kind'] != 'service':
            continue
        asset = _owning_asset(doc, entity)
        if asset is None or asset['identifier'] != host:
            continue
        if int(entity['port']) == int(port) and entity['transport'] == protocol:
            return entity, asset
    return None, None


def tool_find_nodes(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    doc = _doc(agent)
    kind = args.get('kind')
    label = (args.get('label') or '').lower()
    product = (args.get('product') or '').lower()
    port = args.get('port')
    severity = args.get('severity')
    validation = args.get('validation')
    limit = min(int(args.get('limit') or 20), 20)
    matches = []
    for node in doc['nodes'].values():
        entity = doc['entities'][node['entityId']]
        if kind and node['entityKind'] != kind and entity['kind'] != kind:
            continue
        if label and label not in node['label'].lower():
            continue
        if product:
            pname = (entity.get('product') or entity.get('name') or '').lower()
            if product not in pname:
                continue
        if port is not None and entity.get('port') != int(port):
            continue
        if severity and entity.get('severity') != severity:
            continue
        if validation and entity.get('validation') != validation:
            continue
        asset = _owning_asset(doc, entity)
        matches.append({
            'nodeId': node['id'],
            'label': node['label'],
            'kind': entity['kind'],
            'host': asset['identifier'] if asset else None,
            'port': entity.get('port'),
        })
        if len(matches) >= limit:
            break
    return {'nodes': matches, 'count': len(matches)}


def tool_read_node(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    node_id = args.get('nodeId')
    if not isinstance(node_id, str):
        raise ValueError('nodeId is required.')
    doc = _doc(agent)
    context, labels = build_node_context(doc, agent.user, node_id)
    return {'nodeId': node_id, 'sections': labels, 'context': _cap(context)}


def tool_read_evidence(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    node_id = args.get('nodeId')
    if not isinstance(node_id, str):
        raise ValueError('nodeId is required.')
    doc = _doc(agent)
    node = doc['nodes'].get(node_id)
    if node is None:
        raise not_found()
    entity = doc['entities'][node['entityId']]
    if entity['kind'] != 'evidence':
        raise ValueError('nodeId must be an evidence node.')
    excerpt = _evidence_excerpt(doc, agent.user, entity)
    return {
        'title': entity.get('title'),
        'excerpt': excerpt or '[not readable by this role, or no text representation]',
    }


def tool_list_findings(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    doc = _doc(agent)
    severity = args.get('severity')
    validation = args.get('validation')
    asset_filter = args.get('asset')
    limit = min(int(args.get('limit') or 25), 25)
    rows = []
    for finding in doc['entities'].values():
        if finding['kind'] != 'finding':
            continue
        if severity and finding['severity'] != severity:
            continue
        if validation and finding['validation'] != validation:
            continue
        asset = _owning_asset(doc, finding)
        if asset_filter and (asset is None or asset['identifier'] != asset_filter):
            continue
        rows.append({
            'title': finding['title'],
            'severity': finding['severity'],
            'validation': finding['validation'],
            'host': asset['identifier'] if asset else None,
        })
        if len(rows) >= limit:
            break
    return {'findings': rows, 'count': len(rows)}


def tool_read_history(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    doc = _doc(agent)
    node_id = args.get('nodeId')
    limit = min(int(args.get('limit') or 15), 15)
    items = list(doc.get('history') or [])
    if node_id:
        node = doc['nodes'].get(node_id)
        if node is None:
            raise not_found()
        entity_id = node['entityId']
        items = [item for item in items
                 if item.get('nodeId') == node_id or item.get('entityId') == entity_id]
    items.sort(key=lambda item: item.get('at') or '', reverse=True)
    return {'history': items[:limit]}


def tool_engagement_summary(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    doc = _doc(agent)
    summary = engagement_summary(doc, agent.user)
    summary['scope'] = doc['meta']['scope']
    return summary


def tool_list_modules(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    from engage import modules as modules_service
    node_id = args.get('nodeId')
    if not isinstance(node_id, str):
        raise ValueError('nodeId is required.')
    return modules_service.list_candidates(agent.store, agent.user, agent.engagement_id, node_id)


def tool_lookup_advisories(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    from advising.retrieval import format_evidence, lookup_advisories
    from engage import modules as modules_service

    node_id = args.get('nodeId')
    if not isinstance(node_id, str):
        raise ValueError('nodeId is required.')
    listing = modules_service.list_candidates(agent.store, agent.user, agent.engagement_id, node_id)
    doc = _doc(agent)
    node = doc['nodes'][node_id]
    entity = doc['entities'][node['entityId']]
    asset = _owning_asset(doc, entity)
    service = entity
    if entity['kind'] == 'technology':
        from engage.execution import _service_of_technology
        service = _service_of_technology(doc, node_id) or entity
    payload = {
        'host': asset['identifier'] if asset else '',
        'port': service.get('port') or entity.get('port'),
        'protocol': service.get('transport') or 'tcp',
        'service': service.get('name') or service.get('product') or listing.get('product'),
        'product': listing.get('product') or service.get('product') or '',
        'version': listing.get('version') or service.get('version') or '',
        'cpe': service.get('cpe') or '',
    }
    lookup = lookup_advisories(json.dumps(payload))
    return {
        'reason': lookup.reason,
        'match': lookup.match,
        'records': format_evidence(lookup.records),
    }


def tool_http_request(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    host = args.get('host')
    port = args.get('port')
    if not isinstance(host, str) or port is None:
        raise ValueError('host and port are required.')
    doc = _doc(agent)
    try:
        result = http_request(
            doc['meta']['scope'], host, int(port),
            tls=bool(args.get('tls', False)),
            method=args.get('method') or 'GET',
            path=args.get('path') or '/',
            headers=args.get('headers'),
            body=args.get('body'),
            runner=agent.injectables.http_runner,
        )
    except HttpProbeRefused as error:
        return {'refused': str(error)}
    return result


def tool_nmap_script(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    host = args.get('host')
    port = args.get('port')
    check = args.get('check')
    service = args.get('service')
    protocol = args.get('protocol') or 'tcp'
    if not all(isinstance(item, str) for item in (host, check, service)) or port is None:
        raise ValueError('host, port, check, and service are required.')
    _require_scope(agent, host)
    if check not in ScannerConstants.FOLLOWUP_CHECKS:
        return {'refused': ScannerConstants.UNKNOWN_CHECK.format(check=check)}

    if agent.injectables.nmap_followup is not None:
        merged = agent.injectables.nmap_followup(check, host, int(port), service, protocol)
        return {'check': check, 'result': _cap(json.dumps(merged, default=str))}

    from recon.async_scanner import FollowupRefused, NetworkScanner
    with tempfile.TemporaryDirectory() as tmp:
        scanner = NetworkScanner([host], output_dir=tmp)
        try:
            merged = scanner.run_followup(check, host, int(port), service, protocol)
        except FollowupRefused as error:
            return {'refused': str(error)}
    return {'check': check, 'result': _cap(json.dumps(merged, default=str))}


def tool_nmap_discover(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    from engage import discovery as discovery_service
    body = {
        'operationId': 'nmap-service-discovery',
        'nodeId': args.get('nodeId'),
        'topPorts': args.get('topPorts', 300),
        'udp': bool(args.get('udp', False)),
        'ipv6': bool(args.get('ipv6', False)),
    }
    if agent.injectables.discovery_starter is not None:
        job = agent.injectables.discovery_starter(body)
    else:
        job = discovery_service.start_discovery(
            agent.store, agent.user, agent.engagement_id, body)
    return {
        'jobId': job['id'],
        'status': job['status'],
        'identifier': job.get('identifier'),
        'message': 'Discovery started; poll read_history or the discoveries API for completion.',
    }


def tool_msf_run_module(agent: AgentRunContext, args: Dict[str, Any]) -> Dict[str, Any]:
    from engage import execution as execution_service
    body = {'nodeId': args.get('nodeId'), 'modulePath': args.get('modulePath')}
    if agent.injectables.module_starter is not None:
        job = agent.injectables.module_starter(body)
    else:
        job = execution_service.start_module_run(
            agent.store, agent.user, agent.engagement_id, body)
    return {
        'jobId': job['id'],
        'status': job['status'],
        'modulePath': job.get('modulePath'),
        'message': 'Module run started; results are recorded when the job completes.',
    }


_HANDLERS = {
    'find_nodes': tool_find_nodes,
    'read_node': tool_read_node,
    'read_evidence': tool_read_evidence,
    'list_findings': tool_list_findings,
    'read_history': tool_read_history,
    'engagement_summary': tool_engagement_summary,
    'list_modules': tool_list_modules,
    'lookup_advisories': tool_lookup_advisories,
    'http_request': tool_http_request,
    'nmap_script': tool_nmap_script,
    'nmap_discover': tool_nmap_discover,
    'msf_run_module': tool_msf_run_module,
}


def execute_tool(agent: AgentRunContext, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """
    Runs one tool after a permission check.

    Args:
        agent (AgentRunContext): Run context.
        tool_name (str): Tool name from the model.
        arguments (dict): Tool arguments.

    Returns:
        dict: Tool result or {error: ...}.
    """
    allowed, reason = may_run_tool(agent.user, tool_name)
    if not allowed:
        return {'error': reason}
    if tool_name not in _HANDLERS:
        return {'error': 'Unknown tool.'}
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return {'error': 'arguments must be an object.'}
    try:
        return _HANDLERS[tool_name](agent, arguments)
    except ApiError as error:
        return {'error': error.message}
    except Exception as error:  # validation surfaces as text to the model
        return {'error': str(error)[:500]}


def summarize_tool_result(result: Dict[str, Any]) -> str:
    """One-line summary for the chat trace."""
    if result.get('error'):
        return 'error: {}'.format(result['error'][:120])
    if result.get('refused'):
        return 'refused: {}'.format(result['refused'][:120])
    if 'jobId' in result:
        return 'job {} ({})'.format(result['jobId'], result.get('status'))
    if 'statusCode' in result or 'exitCode' in result:
        return 'http exit {} status {}'.format(result.get('exitCode'), result.get('statusCode'))
    if 'nodes' in result:
        return '{} nodes'.format(result.get('count'))
    if 'context' in result:
        return 'node context ({} sections)'.format(len(result.get('sections') or []))
    return 'ok'