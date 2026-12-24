"""Tests for the workspace Chat tab: what reaches the model, what must not, and the closed surface.

The chat answers about one node from the engagement's committed record. These cover the context
that is built, the access rules that decide what evidence may enter a prompt, the failure modes a
web request must report instead of crashing, and the guarantee that a model reply is only text.
"""

import pytest

from engage import chat as chat_service
from engage.core import ApiError, Context, get_user
from engage.evidence import update_evidence
from engage.graph import add_assets, create_engagement
from engage.ingest import run_import_sync
from constants import EngageChatConstants

FIXTURE = {
    'format': 'vulnmapai-fixture', 'version': 1, 'tool': 'synthetic-fixture',
    'records': [
        {'type': 'service', 'asset': '192.0.2.10', 'port': 80, 'transport': 'tcp',
         'name': 'http', 'product': 'nginx', 'version': '1.24.0', 'confidence': 'high',
         'observedAt': '2026-12-08T09:12:00Z'},
        {'type': 'technology', 'asset': '192.0.2.10', 'port': 80, 'transport': 'tcp',
         'name': 'nginx', 'version': '1.24.0', 'confidence': 'high',
         'observedAt': '2026-12-08T09:12:00Z'},
        {'type': 'finding', 'asset': '192.0.2.10', 'port': 80,
         'key': 'web-server-version-advisory', 'observedAt': '2026-12-08T09:14:00Z',
         'title': 'Web server version associated with a published advisory',
         'severity': 'high', 'description': 'The Server header reports nginx 1.24.0.',
         'impact': 'Availability could be degraded.', 'recommendation': 'Confirm the build.',
         'limitations': 'Version correlation only.', 'cve': ['CVE-2099-10001'],
         'cwe': ['CWE-400']},
        {'type': 'finding', 'asset': '192.0.2.10', 'port': 22,
         'key': 'ssh-service-exposed', 'observedAt': '2026-12-08T09:14:00Z',
         'title': 'SSH service exposes password authentication',
         'severity': 'medium', 'description': 'The banner advertises password auth.',
         'impact': 'Credential attacks are possible.', 'recommendation': 'Disable password auth.',
         'limitations': 'Not tested.'},
        {'type': 'evidence', 'asset': '192.0.2.10', 'port': 80,
         'title': 'HTTP response headers', 'findingKey': 'web-server-version-advisory',
         'relationship': 'supports', 'observedAt': '2026-12-08T09:15:00Z',
         'text': 'HTTP/1.1 200 OK\nServer: nginx/1.24.0\n'},
        {'type': 'observation', 'asset': '192.0.2.10', 'port': 80, 'transport': 'tcp',
         'obsKind': 'nse:http-headers', 'title': 'HTTP headers observed by nmap',
         'observedAt': '2026-12-08T09:12:00Z',
         'value': {'server': 'nginx/1.24.0', 'x-powered-by': 'PHP/8.1.2'}},
    ],
}


class TextClient:
    """
    Base for a stand-in model that answers in plain text.

    The loop calls `complete_message` because a tool-calling turn has no text content. A test double
    only needs to say something, so it is wrapped here rather than in the loop.
    """

    model = 'test-model'

    def complete_message(self, messages, tools=None):
        return {'role': 'assistant', 'content': self.complete(messages)}


class RecordingClient(TextClient):
    """A stand-in for `LLMClient` that records the messages and answers with fixed text."""

    def __init__(self, answer='The record shows nginx 1.24.0 on port 80.'):
        self.answer = answer
        self.messages = []

    def complete(self, messages):
        self.messages = messages
        return self.answer


@pytest.fixture()
def store():
    """A store with one engagement seeded from a synthetic import."""
    ctx = Context()
    operator = get_user(ctx, 'usr_operator')
    engagement = create_engagement(ctx, operator, {
        'name': 'Chat test engagement',
        'purpose': 'Exercising the chat tab against synthetic observations.',
        'ownerId': operator['id'],
        'scope': ['192.0.2.0/24'],
        'windowStart': '2026-11-01T00:00:00+00:00',
        'windowEnd': '2027-01-31T00:00:00+00:00',
    })
    engagement_id = engagement['id']
    add_assets(ctx, operator, engagement_id, {'identifiers': ['192.0.2.10']})
    run_import_sync(ctx, operator, engagement_id, None, 'chat.fixture.json',
                    __import__('json').dumps(FIXTURE))
    return ctx, engagement_id


def _user(ctx, identifier):
    """Returns a seeded identity."""
    return get_user(ctx, identifier)


def _node(ctx, engagement_id, kind, label_part=''):
    """Returns the id of the first node of a kind, optionally whose label contains some text."""
    doc = ctx.db['engagements'][engagement_id]
    for node in doc['nodes'].values():
        if node['entityKind'] != kind:
            continue
        if label_part and label_part.lower() not in node['label'].lower():
            continue
        return node['id']
    raise AssertionError('no {} node matching {!r}'.format(kind, label_part))


def _finding_id(ctx, engagement_id, prefix):
    """Returns the id of a finding whose title starts with a prefix."""
    return next(item['id'] for item in ctx.db['engagements'][engagement_id]['entities'].values()
                if item['kind'] == 'finding' and item['title'].startswith(prefix))


def _ask(ctx, engagement_id, node_id, question, **extra):
    """Asks one question as the operator, with an injected client."""
    client = extra.pop('client', None) or RecordingClient()
    body = {'question': question}
    body.update(extra)
    return chat_service.ask_about_node(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id,
                                       body, client=client), client


def _raises(fn, status, code=None):
    """Asserts that a call raises an ApiError with a status and optional code."""
    with pytest.raises(ApiError) as caught:
        fn()
    error = caught.value
    assert error.status == status, 'expected {}, got {} ({})'.format(status, error.status, error.code)
    if code:
        assert error.code == code
    return error


# ---------------------------------------------------------------- what the model is given


def test_the_prompt_carries_the_node_its_neighbours_and_the_engagement(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding', 'Web server version')
    reply, client = _ask(ctx, engagement_id, node_id, 'What does this establish?')

    assert reply['answer'] == 'The record shows nginx 1.24.0 on port 80.'
    assert reply['model'] == 'test-model'
    system = client.messages[0]['content']
    # The record itself, its subject, and the scope that bounds the discussion.
    assert 'nginx' in system and '1.24.0' in system
    assert '192.0.2.0/24' in system, 'the permitted assets are part of the context'
    assert 'CVE-2099-10001' in system
    assert '## Linked entities' in system
    # The second finding is included so a follow-up can compare across the engagement.
    assert 'SSH service exposes password authentication' in system
    # The question is the last user message, separate from the record.
    assert client.messages[-1]['role'] == 'user'
    assert 'What does this establish?' in client.messages[-1]['content']
    assert 'Current node' in reply['context']
    assert any(label.startswith('Evidence') for label in reply['context'])


def test_evidence_text_is_included_when_the_role_may_read_it(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'evidence', 'HTTP response headers')
    _, client = _ask(ctx, engagement_id, node_id, 'What was captured?')
    assert 'Server: nginx/1.24.0' in client.messages[0]['content']


def test_a_role_that_may_not_read_the_original_gets_no_excerpt(store):
    """Evidence text must not enter a prompt the acting role could not read in the UI."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'evidence', 'HTTP response headers')

    # A remediation owner can read the graph but holds no evidence permission at all.
    client = RecordingClient()
    chat_service.ask_about_node(ctx, _user(ctx, 'usr_remediation'), engagement_id, node_id,
                               {'question': 'What was captured?'}, client=client)
    system = client.messages[0]['content']
    assert 'Server: nginx/1.24.0' not in system
    assert 'not readable by this role' in system


def test_a_restricted_artifact_is_withheld_from_a_role_that_may_not_review_it(store):
    """Restricting an artifact removes it from prompts for a role that may not review evidence."""
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    evidence = next(item for item in doc['entities'].values()
                    if item['kind'] == 'evidence' and item['title'] == 'HTTP response headers')
    # A reviewer may restrict; an operator may read originals but not review them.
    update_evidence(ctx, _user(ctx, 'usr_reviewer'), engagement_id, evidence['id'],
                    {'expectedRevision': evidence['revision'], 'reviewState': 'restricted'})
    node_id = _node(ctx, engagement_id, 'evidence', 'HTTP response headers')

    client = RecordingClient()
    chat_service.ask_about_node(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id,
                               {'question': 'What was captured?'}, client=client)
    system = client.messages[0]['content']
    assert 'Server: nginx/1.24.0' not in system
    assert 'not readable by this role' in system


def test_a_redacted_derivative_is_what_reaches_the_prompt(store):
    """When a derivative exists, the prompt carries the masked text, never the original."""
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    evidence = next(item for item in doc['entities'].values()
                    if item['kind'] == 'evidence' and item['title'] == 'HTTP response headers')
    update_evidence(ctx, _user(ctx, 'usr_operator'), engagement_id, evidence['id'],
                    {'expectedRevision': evidence['revision'], 'redactionState': 'redacted',
                     'redactionNote': 'Mask the server version', 'maskTerms': ['1.24.0']})
    node_id = _node(ctx, engagement_id, 'evidence', 'HTTP response headers')

    client = RecordingClient()
    chat_service.ask_about_node(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id,
                               {'question': 'What was captured?'}, client=client)
    system = client.messages[0]['content']
    assert 'Server: nginx/' in system, 'the derivative is readable by this role'
    assert 'nginx/1.24.0' not in system, 'the masked text must not reappear'


def test_the_context_is_capped_by_dropping_sections(store, monkeypatch):
    """The cap must drop whole sections, so a returned label always names what was sent."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding', 'Web server version')
    doc = ctx.db['engagements'][engagement_id]
    full, full_labels = chat_service.build_node_context(
        doc, _user(ctx, 'usr_operator'), node_id)
    assert len(full_labels) > 2, 'the fixture needs several sections for this to mean anything'

    # Split the rendered context back into its blocks to size a cap that fits exactly two.
    blocks = full.split('\n\n## ')
    assert len(blocks) == len(full_labels)
    two_sections = len('\n\n## '.join(blocks[:2]))
    monkeypatch.setattr(EngageChatConstants, 'MAX_CONTEXT_CHARS', two_sections + 10)

    capped, labels = chat_service.build_node_context(doc, _user(ctx, 'usr_operator'), node_id)

    assert len(capped) <= two_sections + 10
    assert labels == full_labels[:len(labels)], 'sections are kept in order and dropped from the end'
    assert len(labels) < len(full_labels), 'the cap dropped at least one section'
    for heading in labels:
        assert '## ' + heading in capped, '{} was claimed but not sent'.format(heading)


def test_an_observation_contributes_its_raw_values(store):
    """An observation's `value` is the substance of that record, not a field to drop."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'observation', 'HTTP headers')
    doc = ctx.db['engagements'][engagement_id]
    context, _ = chat_service.build_node_context(doc, _user(ctx, 'usr_operator'), node_id)
    assert 'value:' in context
    assert 'PHP/8.1.2' in context


def test_a_long_observation_value_keeps_more_than_a_summary_line(store):
    """Raw script output is what an observation is for, so it gets the longer field budget."""
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    node_id = _node(ctx, engagement_id, 'observation', 'HTTP headers')
    observation = doc['entities'][doc['nodes'][node_id]['entityId']]
    marker = 'TRUNCATION-MARKER'
    observation['value'] = {'nse-output': 'x' * 400 + marker}
    context, _ = chat_service.build_node_context(doc, _user(ctx, 'usr_operator'), node_id)
    assert marker in context, 'a 400-character script line must survive the field budget'


def test_omitted_findings_are_disclosed_rather_than_silently_dropped(store):
    """A capped list must say so, or the model reports a gap it cannot tell from an absence."""
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    # 21 findings: one more than the cap, so exactly one is left out.
    from engage.graph import create_entity
    from engage.core import commit
    operator = _user(ctx, 'usr_operator')
    asset_node = _node(ctx, engagement_id, 'asset')

    def mutator(tx):
        for index in range(21):
            create_entity(tx, 'finding', {
                'assetId': tx.doc['entities'][tx.doc['nodes'][asset_node]['entityId']]['id'],
                'subjectId': tx.doc['entities'][tx.doc['nodes'][asset_node]['entityId']]['id'],
                'title': 'Synthetic finding {}'.format(index), 'description': '', 'impact': '',
                'recommendation': '', 'limitations': '', 'severity': 'low',
                'severityRationale': '', 'severitySource': '', 'cvss': None, 'cve': [], 'cwe': [],
                'cveStatus': 'unknown', 'epss': None, 'kev': None, 'exposure': 'unknown',
                'assetImportance': 'unknown', 'validation': 'unreviewed',
                'validationRationale': '', 'disposition': 'active', 'dispositionDetail': None,
                'remediationStatus': 'open', 'owner': None, 'dueDate': None, 'fixedDate': None,
                'verification': 'unverified', 'firstSeen': tx.now, 'lastSeen': tx.now,
                'origin': 'manual',
            })
        tx.touch()

    commit(ctx, engagement_id, operator, mutator)
    context, _ = chat_service.build_node_context(
        ctx.db['engagements'][engagement_id], operator, asset_node)
    assert 'more findings not shown' in context


# ---------------------------------------------------------------- prior turns


def test_prior_turns_are_replayed_as_conversation(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding', 'Web server version')
    _, client = _ask(ctx, engagement_id, node_id, 'And what would confirm it?',
                     turns=[{'question': 'What was observed?', 'answer': 'nginx 1.24.0.'}])
    roles = [message['role'] for message in client.messages]
    assert roles == ['system', 'user', 'assistant', 'user']
    assert client.messages[1]['content'] == 'What was observed?'
    assert client.messages[2]['content'] == 'nginx 1.24.0.'


@pytest.mark.parametrize('turns', [
    'not a list', [{'question': 'q'}], [{'question': 'q', 'answer': 5}],
    [{'question': '  ', 'answer': 'a'}],
])
def test_malformed_turns_are_refused_without_calling_the_model(store, turns):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding', 'Web server version')

    class Explode(TextClient):
        def complete(self, messages):
            raise AssertionError('the model must not be called for a malformed thread')

    _raises(lambda: chat_service.ask_about_node(
        ctx, _user(ctx, 'usr_operator'), engagement_id, node_id,
        {'question': 'hi', 'turns': turns}, client=Explode()), 422)


# ---------------------------------------------------------------- refusals and failures


def test_an_empty_question_is_refused_without_calling_the_model(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')

    class Explode(TextClient):
        def complete(self, messages):
            raise AssertionError('the model must not be called for an empty question')

    _raises(lambda: chat_service.ask_about_node(
        ctx, _user(ctx, 'usr_operator'), engagement_id, node_id, {'question': '   '},
        client=Explode()), 422, 'invalid_request')


def test_an_oversized_question_is_refused(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    question = 'x' * (EngageChatConstants.MAX_QUESTION_CHARS + 1)
    _raises(lambda: _ask(ctx, engagement_id, node_id, question), 422)


def test_unknown_request_fields_are_refused(store):
    """A closed vocabulary: no field can carry a command, a target or a module path."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    for extra in ({'command': 'id'}, {'nodeId': node_id}, {'modulePath': 'exploit/x'}):
        _raises(lambda: _ask(ctx, engagement_id, node_id, 'hi', **extra), 422)


def test_a_reader_cannot_discuss_the_graph(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    _raises(lambda: chat_service.ask_about_node(
        ctx, _user(ctx, 'usr_reader'), engagement_id, node_id, {'question': 'hi'},
        client=RecordingClient()), 403)


def test_an_unknown_node_is_not_found(store):
    ctx, engagement_id = store
    _raises(lambda: _ask(ctx, engagement_id, 'nod_missing', 'hi'), 404)


def test_an_unconfigured_model_reports_unavailable(store, monkeypatch):
    monkeypatch.delenv('LLM_URL', raising=False)
    monkeypatch.delenv('LLM_KEY', raising=False)
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    error = _raises(lambda: chat_service.ask_about_node(
        ctx, _user(ctx, 'usr_operator'), engagement_id, node_id, {'question': 'hi'}), 503,
        'llm_unconfigured')
    assert 'not configured' in str(error)


def test_a_model_failure_is_reported_as_a_bad_gateway(store):
    from advising.llm import LLMRequestError

    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')

    class Failing(TextClient):
        def complete(self, messages):
            raise LLMRequestError('connection refused')

    _raises(lambda: chat_service.ask_about_node(
        ctx, _user(ctx, 'usr_operator'), engagement_id, node_id, {'question': 'hi'},
        client=Failing()), 502, 'llm_failed')


def test_an_empty_reply_is_reported_rather_than_shown(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    _raises(lambda: _ask(ctx, engagement_id, node_id, 'hi', client=RecordingClient(answer='  ')),
            502, 'llm_failed')


# ---------------------------------------------------------------- the closed surface


def test_discussing_a_node_changes_nothing(store):
    """A plain-text reply without tools does not change the graph."""
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    before = {
        'entities': len(doc['entities']), 'nodes': len(doc['nodes']), 'edges': len(doc['edges']),
        'findings': sum(1 for item in doc['entities'].values() if item['kind'] == 'finding'),
        'revision': doc['meta']['revision'],
    }
    node_id = _node(ctx, engagement_id, 'finding', 'Web server version')
    _ask(ctx, engagement_id, node_id, 'What should I do next?')
    after = ctx.db['engagements'][engagement_id]
    assert {
        'entities': len(after['entities']), 'nodes': len(after['nodes']),
        'edges': len(after['edges']),
        'findings': sum(1 for item in after['entities'].values() if item['kind'] == 'finding'),
        'revision': after['meta']['revision'],
    } == before


def test_the_capabilities_describe_chat_without_an_argument_list(monkeypatch):
    """Chat is a named operation with no configurable arguments, like the other two."""
    monkeypatch.setenv('LLM_URL', 'http://llm.invalid/v1/chat/completions')
    monkeypatch.setenv('LLM_KEY', 'test-key')
    capabilities = chat_service.chat_capabilities()
    assert capabilities['chat']['id'] == 'engage-chat'
    assert capabilities['chat']['available'] is True
    assert capabilities['chat']['requires'] == ['graph.read']
    assert capabilities['chat'].get('agentic') is True
    assert 'find_nodes' in capabilities['chat'].get('tools', [])
    assert 'http_request' in capabilities['chat'].get('tools', [])
    assert 'configurable' not in capabilities['chat']
    assert capabilities['chatUnavailableReason'] == ''


def test_the_capabilities_say_chat_is_unavailable_without_a_model(monkeypatch):
    monkeypatch.delenv('LLM_URL', raising=False)
    monkeypatch.delenv('LLM_KEY', raising=False)
    capabilities = chat_service.chat_capabilities()
    assert capabilities['chat']['available'] is False
    assert capabilities['chat']['model'] == ''
    assert 'not configured' in capabilities['chatUnavailableReason']


# ---------------------------------------------------------------- review findings


def test_the_prompt_names_the_host_a_service_scoped_finding_is_about(store):
    """A finding on a service names no host on its own, so the owning asset must be resolved."""
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    node_id = _node(ctx, engagement_id, 'finding', 'Web server version')
    context, _ = chat_service.build_node_context(doc, _user(ctx, 'usr_operator'), node_id)
    assert 'Host (owning asset): 192.0.2.10' in context, \
        'the finding would otherwise not say which host it affects'
    # A second target in scope must not make the discussion guess.
    add_assets(ctx, _user(ctx, 'usr_operator'), engagement_id, {'identifiers': ['192.0.2.20']})
    context, _ = chat_service.build_node_context(
        ctx.db['engagements'][engagement_id], _user(ctx, 'usr_operator'), node_id)
    assert 'Host (owning asset): 192.0.2.10' in context


def test_an_asset_node_does_not_repeat_itself(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'asset')
    context, _ = chat_service.build_node_context(
        ctx.db['engagements'][engagement_id], _user(ctx, 'usr_operator'), node_id)
    assert 'Host (owning asset)' not in context


def test_a_structured_value_is_bounded_as_a_whole(store):
    """One field must not consume the budget through its children and hide later sections."""
    ctx, engagement_id = store
    doc = ctx.db['engagements'][engagement_id]
    node_id = _node(ctx, engagement_id, 'observation', 'HTTP headers')
    observation = doc['entities'][doc['nodes'][node_id]['entityId']]
    observation['value'] = {'key{:02d}'.format(i): 'y' * 600 for i in range(30)}
    context, labels = chat_service.build_node_context(doc, _user(ctx, 'usr_operator'), node_id)
    value_line = next(line for line in context.splitlines() if line.startswith('value:'))
    assert len(value_line) <= 600 + len('value: ') + 1, 'the whole value, not each child, is capped'
    # Every section the labels claim is actually present.
    for label in labels:
        assert '## ' + label in context, '{} was claimed but truncated away'.format(label)
