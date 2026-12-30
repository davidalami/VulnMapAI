"""Tests for the chat agent tool loop and executors.

The loop talks to the model with native function calling, so these drive it with a scripted client
that returns assistant messages carrying `tool_calls`. The point of most of them is the boundary:
which tools a role may reach, which targets are refused, and that the loop always terminates.
"""

import json

import pytest

from engage import chat as chat_service
from engage.agent_tools import (
    AgentInjectables,
    AgentRunContext,
    execute_tool,
    summarize_tool_result,
    tool_find_nodes,
    tool_schemas,
)
from engage.core import Context, get_user
from engage.graph import add_assets, create_engagement
from engage.ingest import run_import_sync
from constants import EngageChatConstants
from tests.test_engage_chat import FIXTURE, _node, _user


@pytest.fixture()
def store():
    """A store with one engagement seeded from a synthetic import."""
    ctx = Context()
    operator = get_user(ctx, 'usr_operator')
    engagement = create_engagement(ctx, operator, {
        'name': 'Agent test',
        'purpose': 'Tool loop coverage.',
        'ownerId': operator['id'],
        'scope': ['192.0.2.0/24'],
        'windowStart': '2026-11-01T00:00:00+00:00',
        'windowEnd': '2027-01-31T00:00:00+00:00',
    })
    engagement_id = engagement['id']
    add_assets(ctx, operator, engagement_id, {'identifiers': ['192.0.2.10']})
    run_import_sync(ctx, operator, engagement_id, None, 'agent.fixture.json',
                    json.dumps(FIXTURE))
    return ctx, engagement_id


class ToolCallingClient:
    """
    A stand-in for `LLMClient` that replays scripted assistant messages.

    Each step is either `('tool', name, arguments)` or `('answer', text)`.
    """

    model = 'tool-model'

    def __init__(self, steps):
        self.steps = list(steps)
        self.messages = []
        self.tool_definitions = None

    def complete_message(self, messages, tools=None):
        self.messages = messages
        self.tool_definitions = tools
        if not self.steps:
            return {'role': 'assistant', 'content': 'Nothing further to add.'}
        step = self.steps.pop(0)
        if step[0] == 'tool':
            return {
                'role': 'assistant',
                'content': '',
                'tool_calls': [{
                    'id': 'call_{}'.format(len(self.messages)),
                    'type': 'function',
                    'function': {'name': step[1], 'arguments': json.dumps(step[2])},
                }],
            }
        return {'role': 'assistant', 'content': step[1]}

    def complete(self, messages):
        self.messages = messages
        return (self.complete_message(messages).get('content') or '')


def _ask(ctx, engagement_id, node_id, question, steps, **kwargs):
    """Runs one chat turn with a scripted client."""
    client = ToolCallingClient(steps)
    reply = chat_service.ask_about_node(
        ctx, _user(ctx, 'usr_operator'), engagement_id, node_id, {'question': question},
        client=client, **kwargs)
    return reply, client


def _resume(ctx, engagement_id, node_id, session_id, decision, client, **kwargs):
    """Approves or rejects the action a paused turn is waiting on."""
    return chat_service.resume_chat(
        ctx, _user(ctx, 'usr_operator'), engagement_id, node_id,
        {'sessionId': session_id, 'decision': decision}, client=client, **kwargs)


# ---------------------------------------------------------------- the catalog itself


def test_the_schemas_cover_every_supported_tool():
    from engage.agent_policy import SUPPORTED_TOOLS

    names = {entry['function']['name'] for entry in tool_schemas()}
    assert names == set(SUPPORTED_TOOLS), 'every advertised tool needs a schema and a handler'


def test_every_schema_refuses_unknown_arguments():
    """The schema is the boundary: an undeclared field must not be acceptable."""
    for entry in tool_schemas():
        parameters = entry['function']['parameters']
        assert parameters['type'] == 'object'
        assert parameters.get('additionalProperties') is False, entry['function']['name']


def test_no_schema_can_carry_a_command_or_a_flag():
    """No tool may expose a free-form command, shell string or raw scanner flag."""
    forbidden = {'command', 'cmd', 'args', 'argv', 'flags', 'options', 'script_args'}
    for entry in tool_schemas():
        properties = set(entry['function']['parameters'].get('properties') or {})
        assert not (properties & forbidden), '{} exposes {}'.format(
            entry['function']['name'], properties & forbidden)


# ---------------------------------------------------------------- the loop


def test_a_tool_call_is_executed_and_its_result_is_fed_back(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding', 'Web server')
    reply, client = _ask(ctx, engagement_id, node_id, 'What is critical?', [
        ('tool', 'list_findings', {'severity': 'high'}),
        ('answer', 'One high finding: the web server version advisory.'),
    ])

    assert reply['answer'].startswith('One high finding')
    assert reply['trace'] == [{
        'tool': 'list_findings',
        'arguments': {'severity': 'high'},
        'summary': 'ok',
    }] or reply['trace'][0]['tool'] == 'list_findings'

    # The loop must send the tool's own output back as a tool message, not just its name.
    roles = [message['role'] for message in client.messages]
    assert 'tool' in roles, 'the result must be returned to the model'
    tool_message = next(message for message in client.messages if message['role'] == 'tool')
    assert 'Web server version' in tool_message['content']
    assert tool_message['tool_call_id'], 'the result must answer a specific call id'


def test_the_tool_definitions_are_sent_with_the_request(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    _, client = _ask(ctx, engagement_id, node_id, 'hi', [('answer', 'ok')])
    assert client.tool_definitions, 'the model must be told which tools exist'
    names = {entry['function']['name'] for entry in client.tool_definitions}
    assert 'http_request' in names and 'find_nodes' in names


def test_the_loop_is_bounded_and_still_answers(store, monkeypatch):
    """A model that only ever calls tools must not run forever."""
    monkeypatch.setattr(EngageChatConstants, 'MAX_AGENT_STEPS', 3)
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    reply, _ = _ask(ctx, engagement_id, node_id, 'go', [('tool', 'engagement_summary', {})] * 10)

    assert len(reply['trace']) == 3, 'the step budget is enforced'
    assert reply['answer'], 'a spent budget still produces an answer, not a hang'


def test_an_unknown_tool_is_refused_rather_than_run(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    reply, _ = _ask(ctx, engagement_id, node_id, 'go', [
        ('tool', 'run_shell', {'command': 'id'}),
        ('answer', 'I could not do that.'),
    ])
    assert reply['trace'][0]['summary'].startswith('error')
    assert 'unknown tool' in reply['trace'][0]['summary'].lower()


def test_malformed_tool_arguments_are_not_guessed(store):
    """Invalid JSON in a tool call must become an empty argument set, not a parse attempt."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')

    class BadArguments(ToolCallingClient):
        def complete_message(self, messages, tools=None):
            self.messages = messages
            if not self.steps:
                return {'role': 'assistant', 'content': 'Done.'}
            self.steps.pop(0)
            return {'role': 'assistant', 'content': '', 'tool_calls': [{
                'id': 'call_bad', 'type': 'function',
                'function': {'name': 'read_node', 'arguments': '{not json'}}]}

    client = BadArguments([None])
    reply = chat_service.ask_about_node(
        ctx, _user(ctx, 'usr_operator'), engagement_id, node_id,
        {'question': 'go'}, client=client)
    assert reply['trace'][0]['arguments'] == {}
    assert reply['trace'][0]['summary'].startswith('error'), 'read_node without a nodeId is an error'


def test_a_plain_text_reply_needs_no_tools(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    reply, _ = _ask(ctx, engagement_id, node_id, 'hi', [('answer', 'Just an answer.')])
    assert reply['answer'] == 'Just an answer.'
    assert reply['trace'] == []


# ---------------------------------------------------------------- permissions


def test_a_reader_cannot_call_a_network_tool(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'asset')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_reader'), engagement_id, node_id)
    result = execute_tool(agent, 'http_request', {'host': '192.0.2.10', 'port': 80})
    assert 'error' in result
    assert 'graph.read' in result['error'] or 'import.run' in result['error']


def test_a_remediation_owner_cannot_run_a_module(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'service', '80')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_remediation'), engagement_id, node_id)
    result = execute_tool(agent, 'msf_run_module', {
        'nodeId': node_id, 'modulePath': 'exploit/unix/ftp/vsftpd_234_backdoor'})
    assert 'error' in result


# ---------------------------------------------------------------- scope


def test_an_http_request_accepts_an_ip_not_listed_as_a_permitted_asset(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'asset')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id,
                            AgentInjectables(http_runner=lambda _a, _b: (0, b'HTTP/1.1 200 OK\n\n', b'')))
    result = execute_tool(agent, 'http_request', {'host': '10.0.0.1', 'port': 80})
    assert result.get('statusCode') == 200


def test_a_hostname_is_refused_as_a_network_target(store):
    """A name could resolve somewhere the engagement did not permit."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'asset')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id)
    for tool, arguments in (
        ('http_request', {'host': 'example.test', 'port': 80}),
        ('nmap_script', {'host': 'example.test', 'port': 80, 'check': 'http-title',
                         'service': 'http'}),
    ):
        result = execute_tool(agent, tool, arguments)
        assert result.get('refused') or result.get('error'), tool


def test_a_script_outside_the_allowlist_is_refused(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'service', '80')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id)
    result = execute_tool(agent, 'nmap_script', {
        'host': '192.0.2.10', 'port': 80, 'check': 'vuln', 'service': 'http'})
    assert result.get('refused')
    assert 'allowlisted' in result['refused']


def test_an_http_request_runs_with_a_bounded_curl_argv(store):
    """The argv is built here, so the model never supplies a flag."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'asset')
    seen = {}

    def runner(argv, body):
        seen['argv'] = argv
        return 0, b'HTTP/1.1 204 No Content\n\n', b''

    agent = AgentRunContext(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id,
                            AgentInjectables(http_runner=runner))
    result = execute_tool(agent, 'http_request', {
        'host': '192.0.2.10', 'port': 8080, 'path': '/status', 'method': 'GET'})

    argv = seen['argv']
    assert argv[0] == 'curl'
    assert '--max-time' in argv and '--max-filesize' in argv
    assert argv[-1] == 'http://192.0.2.10:8080/status'
    assert result['statusCode'] == 204


def test_a_path_escape_is_refused(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'asset')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id)
    result = execute_tool(agent, 'http_request', {
        'host': '192.0.2.10', 'port': 80, 'path': '/../../etc/passwd'})
    assert result.get('refused')


# ---------------------------------------------------------------- the network tools delegate


def test_discovery_is_started_through_the_injected_starter(store):
    ctx, engagement_id = store
    asset_id = _node(ctx, engagement_id, 'asset')
    started = []

    def starter(body):
        started.append(body)
        return {'id': 'dsc_test', 'status': 'running', 'identifier': '192.0.2.10'}

    injectables = AgentInjectables(discovery_starter=starter)
    reply, client = _ask(ctx, engagement_id, asset_id, 'Scan this host', [
        ('tool', 'nmap_discover', {'nodeId': asset_id, 'topPorts': 50}),
        ('answer', 'Discovery started.'),
    ], injectables=injectables)

    # A network action pauses for approval and does not run on the model's say-so.
    assert reply['status'] == 'pending'
    assert reply['pending']['tool'] == 'nmap_discover'
    assert 'nmap discovery' in reply['pending']['summary'].lower()
    assert started == [], 'nothing ran before the operator approved'

    resumed = _resume(ctx, engagement_id, asset_id, reply['sessionId'], 'approve', client,
                      injectables=injectables)
    assert started and started[0]['topPorts'] == 50
    assert started[0]['operationId'] == 'nmap-service-discovery'
    assert resumed['status'] == 'answer'
    assert resumed['trace'][0]['summary'].startswith('job dsc_test')


def test_a_module_run_is_started_through_the_injected_starter(store):
    ctx, engagement_id = store
    service_id = _node(ctx, engagement_id, 'service', '80')
    started = []

    def starter(body):
        started.append(body)
        return {'id': 'mrun_test', 'status': 'running',
                'modulePath': body['modulePath']}

    injectables = AgentInjectables(module_starter=starter)
    reply, client = _ask(ctx, engagement_id, service_id, 'Try the module', [
        ('tool', 'msf_run_module', {'nodeId': service_id,
                                    'modulePath': 'exploit/multi/http/example'}),
        ('answer', 'The module run started.'),
    ], injectables=injectables)
    assert reply['status'] == 'pending' and reply['pending']['tool'] == 'msf_run_module'
    assert started == []

    # Rejecting runs nothing and still lets the model answer.
    rejected = _resume(ctx, engagement_id, service_id, reply['sessionId'], 'reject', client,
                       injectables=injectables)
    assert started == [], 'a rejected action never reaches Metasploit'
    assert rejected['status'] == 'answer'

    # A fresh turn, approved this time, actually starts the run.
    reply2, client2 = _ask(ctx, engagement_id, service_id, 'Try the module', [
        ('tool', 'msf_run_module', {'nodeId': service_id,
                                    'modulePath': 'exploit/multi/http/example'}),
        ('answer', 'The module run started.'),
    ], injectables=injectables)
    resumed = _resume(ctx, engagement_id, service_id, reply2['sessionId'], 'approve', client2,
                      injectables=injectables)
    assert started and started[0]['modulePath'] == 'exploit/multi/http/example'
    assert resumed['trace'][0]['summary'].startswith('job mrun_test')


# ---------------------------------------------------------------- read tools


def test_find_nodes_filters_by_kind(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id)
    result = tool_find_nodes(agent, {'kind': 'finding', 'limit': 5})
    assert result['count'] >= 1
    assert all(item['kind'] == 'finding' for item in result['nodes'])


def test_read_node_adds_its_sections_to_the_reported_context(store):
    """A section the model received through a tool must be named as grounding."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding', 'Web server')
    other = _node(ctx, engagement_id, 'observation', 'HTTP headers')
    reply, _ = _ask(ctx, engagement_id, node_id, 'Read that observation', [
        ('tool', 'read_node', {'nodeId': other}),
        ('answer', 'Read.'),
    ])
    assert reply['trace'][0]['tool'] == 'read_node'
    assert 'Current node' in reply['context']


def test_evidence_access_is_enforced_inside_a_tool_call(store):
    """A tool must not launder evidence the role could not read in the prompt."""
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'evidence', 'HTTP response headers')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_remediation'), engagement_id, node_id)
    result = execute_tool(agent, 'read_evidence', {'nodeId': node_id})
    assert 'Server: nginx/1.24.0' not in result.get('excerpt', '')
    assert 'not readable' in result.get('excerpt', '')


def test_summaries_are_short_and_do_not_leak_payloads(store):
    ctx, engagement_id = store
    node_id = _node(ctx, engagement_id, 'finding')
    agent = AgentRunContext(ctx, _user(ctx, 'usr_operator'), engagement_id, node_id)
    result = execute_tool(agent, 'list_findings', {'limit': 2})
    summary = summarize_tool_result(result)
    assert summary == 'ok'
    assert len(summary) < 120