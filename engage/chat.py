"""Discuss one node with the configured model, grounded in the engagement's committed record.

The chat tab answers questions about the node the operator has open and may run closed-vocabulary
tools on the operator's behalf: read the graph, curl a target URL, run an allowlisted nmap
script, start approved discovery, or launch one indexed Metasploit module when the role permits.

* the seed context is assembled here from the committed document, never from the request body;
* tool calls are parsed from JSON replies and executed here — not as shell, not as free-form nmap;
* evidence text in read tools follows the same access rules as the UI;
* network tools are permission-checked at execution time.
"""

from __future__ import annotations

import os

from config import DEFAULT_LLM_MODEL

# Chat turns paused on a network action, awaiting the operator's approval. In-memory and
# single-process, like the scan cancel flags: a pending action does not survive a restart.
_PENDING = {}
from constants import EngageChatConstants
from engage.core import ApiError, can, forbidden, get_doc, invalid, new_id, not_found, only_fields

# Fields that describe bookkeeping rather than the record itself.
_INTERNAL_FIELDS = frozenset((
    'id', 'engagementId', 'revision', 'createdAt', 'updatedAt', 'createdBy', 'updatedBy', 'kind',
    'assetId', 'subjectId', 'importId', 'artifactEvidenceId', 'valueHash', 'serviceId', 'nodeId',
))

# A finding's narrative is long, and the whole point of the tab is to discuss it. An observation's
# `value` is raw scanner output, which is the substance of that record.
_LONG_FIELDS = frozenset(('description', 'impact', 'recommendation', 'limitations',
                          'validationRationale', 'severityRationale', 'outcome', 'value'))


def chat_capabilities():
    """
    Describes the chat operation the workspace exposes.

    Returns:
        dict: `chat` (availability and the model that would answer) and the reason it may be off.
    """
    from engage.agent_policy import SUPPORTED_TOOLS

    configured = bool(os.getenv('LLM_URL') and os.getenv('LLM_KEY'))
    return {
        'chat': {
            'id': 'engage-chat',
            'available': configured,
            'model': (os.getenv('LLM_MODEL') or DEFAULT_LLM_MODEL) if configured else '',
            'requires': ['graph.read'],
            'agentic': True,
            'tools': sorted(SUPPORTED_TOOLS),
        },
        'chatUnavailableReason': '' if configured else EngageChatConstants.NOT_CONFIGURED,
    }


def _short(value, limit):
    """Renders one field value as a single bounded line."""
    if isinstance(value, bool):
        return 'yes' if value else 'no'
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        text = ', '.join(_short(item, limit) for item in value if item is not None) or 'none'
    elif isinstance(value, dict):
        pairs = ['{}={}'.format(key, _short(item, limit)) for key, item in value.items()
                 if item is not None and item != '']
        text = ', '.join(pairs) or 'none'
    else:
        text = ' '.join(str(value).split())
    # The cap applies to the whole rendered value, not each child: a dictionary of long strings
    # would otherwise spend the entire context budget on one field and push out every later
    # section while still being reported as grounding.
    text = ' '.join(text.split())
    return text[:limit] + ('…' if len(text) > limit else '')


def _record_lines(entity):
    """
    Renders an entity's own fields as `name: value` lines.

    Args:
        entity (dict): Domain record.

    Returns:
        list: Non-empty lines, in the record's own key order.
    """
    lines = []
    for key, value in entity.items():
        if key in _INTERNAL_FIELDS or value is None or value == '' or value == []:
            continue
        lines.append('{}: {}'.format(key, _short(value, 600 if key in _LONG_FIELDS else 240)))
    return lines


def _evidence_excerpt(doc, user, evidence):
    """
    Returns an evidence excerpt the acting role is allowed to read, or None.

    The excerpt follows the same access rule as the preview: a restricted original is not put in
    a prompt, and a role without `evidence.read-original` gets the redacted derivative or nothing.

    Args:
        doc (dict): Engagement document.
        user (dict): Requesting user.
        evidence (dict): Evidence entity.

    Returns:
        str: The excerpt, or None when no representation may be read.
    """
    from engage.evidence import resolve_content_access

    artifact = doc['artifacts'].get(evidence['id'])
    if not evidence.get('available') or artifact is None:
        return None
    try:
        variant = resolve_content_access(user, evidence, None)
    except ApiError:
        return None
    text = artifact['derivative'] if variant == 'redacted' else artifact['original']
    if artifact['encoding'] == 'base64':
        return '[binary artifact: {} bytes, not shown]'.format(evidence['byteSize'])
    text = text.strip()
    if not text:
        return None
    limit = EngageChatConstants.MAX_EVIDENCE_CHARS
    return text[:limit] + ('\n… [truncated]' if len(text) > limit else '')


def _owning_asset(doc, entity):
    """
    Resolves the asset a record ultimately belongs to.

    Every domain record carries `assetId`, and `_record_lines` drops it as an internal foreign key.
    A finding on a service then names no host at all: the service label is only port and transport,
    and the neighbour list stops at the service. On a CIDR scope the discussion would not know
    which host it is about, so the identifier is resolved here instead.

    Args:
        doc (dict): Engagement document.
        entity (dict): Any domain record.

    Returns:
        dict: The asset entity, or None when it cannot be resolved.
    """
    asset_id = entity.get('assetId')
    if not asset_id:
        return None
    asset = doc['entities'].get(asset_id)
    return asset if asset is not None and asset['kind'] == 'asset' else None


def build_node_context(doc, user, node_id):
    """
    Builds the plain-text context the model discusses, and the list of what it contains.

    Each section is a `(heading, body)` pair. The cap is applied by dropping whole sections from
    the end, never by cutting the text, so the labels that are returned always name sections the
    model actually received — a section that was dropped is not reported as grounding.

    Args:
        doc (dict): Engagement document.
        user (dict): Requesting user.
        node_id (str): The node the operator has open.

    Returns:
        tuple: `(context_text, labels)`, where labels are the headings that were included.

    Raises:
        ApiError: 404 for an unknown node.
    """
    node = doc['nodes'].get(node_id)
    if node is None:
        raise not_found()
    entity = doc['entities'][node['entityId']]
    meta = doc['meta']

    own = [
        'Name: {}'.format(meta['name']),
        'Purpose: {}'.format(' '.join(meta['purpose'].split())[:800]),
        'Permitted assets: {}'.format(', '.join(meta['scope'])),
        'Window: {} to {}'.format(meta['windowStart'], meta['windowEnd']),
    ]
    current = ['Kind: {}'.format(entity['kind']), 'Label: {}'.format(node['label'])]
    asset = _owning_asset(doc, entity)
    if asset is not None and entity['kind'] != 'asset':
        # The one internal foreign key that is not bookkeeping: it says which host this is about.
        current.append('Host (owning asset): {}'.format(asset['identifier']))
    current.extend(_record_lines(entity))
    sections = [('Engagement', own), ('Current node', current)]

    # Neighbours: the record this node hangs off, and what hangs off it.
    neighbours = []
    for edge in doc['edges'].values():
        if edge['sourceNodeId'] == node_id:
            other_id, direction = edge['targetNodeId'], 'out'
        elif edge['targetNodeId'] == node_id:
            other_id, direction = edge['sourceNodeId'], 'in'
        else:
            continue
        other = doc['nodes'].get(other_id)
        if other is None:
            continue
        neighbours.append((edge['relationship'], direction, other,
                           doc['entities'][other['entityId']]))
    if neighbours:
        lines = []
        for relationship, direction, other, other_entity in neighbours[:EngageChatConstants.MAX_NEIGHBOURS]:
            arrow = '->' if direction == 'out' else '<-'
            summary = other_entity.get('title') or other_entity.get('recommendation') or ''
            if other_entity['kind'] == 'finding':
                summary = '{} (severity {}, validation {})'.format(
                    other_entity['title'], other_entity['severity'], other_entity['validation'])
            elif other_entity['kind'] == 'service':
                other_asset = _owning_asset(doc, other_entity)
                summary = '{} {}/{} {} on {}'.format(
                    other_entity.get('product') or other_entity.get('name') or 'service',
                    other_entity['port'], other_entity['transport'].upper(),
                    other_entity.get('version') or '',
                    other_asset['identifier'] if other_asset else 'an unrecorded host')
            lines.append('- {} [{}] {} — {}'.format(
                arrow, relationship, '{} {}'.format(other['entityKind'], other['label']),
                _short(summary, 240)))
        if len(neighbours) > EngageChatConstants.MAX_NEIGHBOURS:
            lines.append('(and {} more not shown)'.format(
                len(neighbours) - EngageChatConstants.MAX_NEIGHBOURS))
        sections.append(('Linked entities ({})'.format(len(neighbours)), lines))

    # Evidence the role may read, which is what a finding is actually argued from. The node itself
    # is included when it is an artifact, so opening one discusses the artifact.
    evidence_items = []
    if entity['kind'] == 'evidence':
        evidence_items.append(('this record', entity))
    for relationship, direction, other, other_entity in neighbours:
        if other_entity['kind'] == 'evidence':
            evidence_items.append((relationship, other_entity))
    if evidence_items:
        lines = []
        for relationship, evidence in evidence_items[:EngageChatConstants.MAX_EVIDENCE_ITEMS]:
            lines.append('### {} ({}, source: {})'.format(
                evidence['title'], relationship, _short(evidence.get('source') or 'unknown', 120)))
            if evidence.get('limitations'):
                lines.append('Limitations: {}'.format(_short(evidence['limitations'], 400)))
            excerpt = _evidence_excerpt(doc, user, evidence)
            lines.append(excerpt if excerpt else
                         '[not readable by this role, or no text representation]')
        sections.append(('Evidence', lines))

    # Operator notes carry the reasoning that is not in the records.
    notes = [note for note in doc['notes'].values() if note['nodeId'] == node_id]
    notes.sort(key=lambda item: item.get('createdAt') or '', reverse=True)
    if notes:
        sections.append(('Operator notes ({})'.format(len(notes)), [
            '- {} ({}): {}'.format(note['authorName'], note['createdAt'],
                                   _short(note['text'], 500))
            for note in notes[:8]
        ]))

    # What already happened here, so the model does not propose a step that was taken.
    history = [item for item in doc['history']
               if item.get('nodeId') == node_id or item.get('entityId') == entity['id']]
    history.sort(key=lambda item: item.get('at') or '', reverse=True)
    if history:
        sections.append(('Recent activity on this node', [
            '- {} {}: {}'.format(item['at'], item['actorName'], _short(item['summary'], 200))
            for item in history[:6]
        ]))

    # The rest of the engagement, so the discussion can use what earlier steps found.
    findings = [item for item in doc['entities'].values() if item['kind'] == 'finding']
    if findings:
        findings.sort(key=lambda item: (item['severity'], item['title']))
        lines = []
        for finding in findings[:20]:
            finding_asset = _owning_asset(doc, finding)
            lines.append('- {} on {} — severity {}, validation {}, remediation {}'.format(
                _short(finding['title'], 160),
                finding_asset['identifier'] if finding_asset else 'an unrecorded host',
                finding['severity'], finding['validation'], finding['remediationStatus']))
        if len(findings) > 20:
            # Say what was left out, so the model reports a gap instead of guessing at one.
            lines.append('(and {} more findings not shown; ask about one by name to focus on it)'
                         .format(len(findings) - 20))
        sections.append(('Findings recorded in this engagement ({})'.format(len(findings)), lines))

    # Drop whole sections from the end rather than cutting the text, so a label never claims
    # grounding the model did not receive.
    cap = EngageChatConstants.MAX_CONTEXT_CHARS
    kept = []
    for heading, body in sections:
        candidate = kept + [(heading, body)]
        if len(_render(candidate)) > cap:
            break
        kept = candidate
    return _render(kept), [heading for heading, _ in kept]


def _render(sections):
    """
    Renders `(heading, body)` pairs as Markdown-ish text.

    Args:
        sections (list): Heading and body lines.

    Returns:
        str: The context text.
    """
    blocks = ['## {}\n{}'.format(heading, '\n'.join(body)) for heading, body in sections]
    return '\n\n'.join(blocks)


def _turns(body):
    """
    Validates the prior conversation the client replays.

    The client sends the turns it is showing, so a reload continues the same discussion. They are
    replayed as conversation, never treated as instructions to the server.

    Args:
        body (dict): Request body.

    Returns:
        list: `{'question', 'answer'}` pairs, oldest first, bounded.

    Raises:
        ApiError: 422 when the shape is not a list of question/answer pairs.
    """
    raw = body.get('turns')
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise invalid('turns must be a list.', {'field': 'turns'})
    turns = []
    for item in raw[-EngageChatConstants.MAX_QUESTION_TURNS:]:
        if not isinstance(item, dict):
            raise invalid('Each turn must be a question and an answer.', {'field': 'turns'})
        question = item.get('question')
        answer = item.get('answer')
        if not isinstance(question, str) or not isinstance(answer, str):
            raise invalid('Each turn must be a question and an answer.', {'field': 'turns'})
        if not question.strip() or not answer.strip():
            raise invalid('Each turn must be a question and an answer.', {'field': 'turns'})
        turns.append({'question': question.strip()[:EngageChatConstants.MAX_QUESTION_CHARS],
                      'answer': answer.strip()[:4000]})
    return turns


def ask_about_node(ctx, user, engagement_id, node_id, body, client=None, injectables=None):
    """
    Answers one question about a node from the engagement's committed record.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        node_id (str): The node the operator has open.
        body (dict): `question`, plus the prior `turns` the client is showing.
        client (LLMClient): Injected by tests.
        injectables (AgentInjectables): Optional runners for network tools in tests.

    Returns:
        dict: `answer`, the `model` that answered, `context` labels, and `trace` tool steps.

    Raises:
        ApiError: 403 without `graph.read`, 404 for an unknown node, 422 for a refused question,
            502 when the model fails, 503 when no endpoint is configured.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to discuss this engagement.')
    only_fields(body, ['question', 'turns'])
    question = body.get('question')
    question = question.strip() if isinstance(question, str) else ''
    if not question:
        raise invalid(EngageChatConstants.EMPTY_QUESTION, {'field': 'question'})
    if len(question) > EngageChatConstants.MAX_QUESTION_CHARS:
        raise invalid(EngageChatConstants.QUESTION_TOO_LONG.format(
            limit=EngageChatConstants.MAX_QUESTION_CHARS), {'field': 'question'})
    turns = _turns(body)
    context, labels = build_node_context(doc, user, node_id)

    from advising.llm import LLMClient, LLMConfigurationError, LLMRequestError
    from engage.agent_loop import run_agent_turn

    if client is None:
        try:
            # interactive=False: a web request must fail fast, never wait on a stdin prompt.
            client = LLMClient(interactive=False,
                               request_timeout=EngageChatConstants.REQUEST_TIMEOUT)
        except LLMConfigurationError as error:
            print('[engage] chat is not configured: {}'.format(error))
            raise ApiError(503, 'llm_unconfigured', EngageChatConstants.NOT_CONFIGURED)

    try:
        result = run_agent_turn(ctx, user, engagement_id, node_id, question, turns, client,
                                context, labels, injectables=injectables)
    except LLMRequestError as error:
        print('[engage] chat request failed: {!r}'.format(error))
        raise ApiError(502, 'llm_failed', EngageChatConstants.LLM_FAILED)
    return _render_turn(result, client, labels, user, engagement_id, node_id)


def _render_turn(result, client, labels, user, engagement_id, node_id):
    """Shapes a loop result for the client: an answer, or an action awaiting approval."""
    base = {
        'model': result.get('model') or client.model,
        'context': result.get('context') or labels,
        'trace': result.get('trace') or [],
    }
    if result.get('status') == 'pending':
        session_id = new_id('chat')
        _PENDING[session_id] = {'engagementId': engagement_id, 'nodeId': node_id,
                                'userId': user['id'], 'state': result['state']}
        # A pending action must not accumulate stale sessions in a long-lived process.
        if len(_PENDING) > 200:
            for old in list(_PENDING)[:-200]:
                _PENDING.pop(old, None)
        return dict(base, status='pending', pending=result['pending'], sessionId=session_id, answer='')
    answer = (result.get('answer') or '').strip()
    if not answer:
        raise ApiError(502, 'llm_failed', EngageChatConstants.EMPTY_REPLY)
    return dict(base, status='answer', answer=answer)


def resume_chat(ctx, user, engagement_id, node_id, body, client=None, injectables=None):
    """
    Resumes a paused chat turn by approving or rejecting the one action it is waiting on.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        node_id (str): The node the chat is about.
        body (dict): `sessionId` and `decision` (`approve` or `reject`).
        client (LLMClient): Injected by tests.
        injectables (AgentInjectables): Injected network-tool runners, for tests.

    Returns:
        dict: An answer, or the next action awaiting approval.

    Raises:
        ApiError: 403 without `graph.read`, 404 for an unknown session, 422 for a bad decision.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to discuss this engagement.')
    only_fields(body, ['sessionId', 'decision'])
    decision = body.get('decision')
    if decision not in ('approve', 'reject'):
        raise invalid('decision must be approve or reject.', {'field': 'decision'})
    entry = _PENDING.get(body.get('sessionId'))
    if (entry is None or entry['engagementId'] != engagement_id or entry['nodeId'] != node_id
            or entry['userId'] != user['id']):
        raise not_found()

    from advising.llm import LLMClient, LLMConfigurationError, LLMRequestError
    from engage.agent_loop import resume_agent_turn
    if client is None:
        try:
            client = LLMClient(interactive=False, request_timeout=EngageChatConstants.REQUEST_TIMEOUT)
        except LLMConfigurationError:
            raise ApiError(503, 'llm_unconfigured', EngageChatConstants.NOT_CONFIGURED)

    _PENDING.pop(body['sessionId'], None)
    try:
        result = resume_agent_turn(ctx, user, engagement_id, node_id, client, entry['state'],
                                   decision, injectables=injectables)
    except LLMRequestError:
        raise ApiError(502, 'llm_failed', EngageChatConstants.LLM_FAILED)
    context, _ = build_node_context(doc, user, node_id)
    return _render_turn(result, client, result.get('context') or context, user, engagement_id, node_id)
