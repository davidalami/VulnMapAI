"""Multi-step tool loop for the Engage chat tab, with operator approval of every network action.

The model is given native function definitions and asks for one by name; the loop runs it and feeds
the result back as a `tool` message. Nothing here parses prose for a command, and no tool can be
named that is not in the closed catalog, so a hallucinated or injected "call" can at most produce
a refusal.

Read tools run freely. A **network** tool — an HTTP request, an nmap script, discovery, or a module
run — never runs on the model's say-so: the loop pauses and returns the proposed action for the
operator to approve or reject. The server resumes with exactly that one action and no other, so an
approval never carries to a different call.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from advising.llm import load_prompts
from constants import EngageChatConstants
from engage.agent_policy import NETWORK_TOOLS
from engage.agent_tools import (
    AgentInjectables,
    AgentRunContext,
    TOOL_CATALOG,
    execute_tool,
    summarize_tool_result,
    tool_schemas,
)

_EMPTY_ANSWER = (
    'I could not produce an answer from the record. Ask a narrower question, or name the node '
    'you want discussed.')

_DECLINED = {'refused': 'The operator declined this action, so it was not run.'}


def _cap(text: str) -> str:
    """Bounds one tool result so a large payload cannot consume the whole context."""
    limit = EngageChatConstants.MAX_TOOL_OUTPUT_CHARS
    return text if len(text) <= limit else text[:limit] + '\n… [truncated]'


def _tool_message(tool_call_id: str, result: Dict[str, Any]) -> Dict[str, Any]:
    """Renders one tool result as the `tool` message the endpoint expects."""
    return {
        'role': 'tool',
        'tool_call_id': tool_call_id,
        'content': _cap(json.dumps(result, default=str)),
    }


def _system_prompt(seed_context: str) -> str:
    """Builds the system prompt: the discussion rules, the tool catalog and the record."""
    prompts = load_prompts('discuss_node_prompt')
    return '\n\n'.join([
        prompts['system'].rstrip(),
        TOOL_CATALOG.strip(),
        prompts['context'].strip().format(node_context=seed_context),
    ])


def _parse_call(call: Dict[str, Any]):
    """Returns `(name, arguments)` for one tool call, with malformed arguments dropped to {}."""
    function = call.get('function') or {}
    name = function.get('name') or ''
    raw = function.get('arguments') or '{}'
    try:
        arguments = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        arguments = {}
    if not isinstance(arguments, dict):
        arguments = {}
    return name, arguments


def describe_network_call(name: str, arguments: Dict[str, Any]) -> str:
    """
    Renders a proposed network action as a short line for the approval card.

    Args:
        name (str): The tool name.
        arguments (dict): The model's arguments.

    Returns:
        str: A human-readable description.
    """
    if name == 'http_request':
        return 'HTTP {} to {}:{}{}'.format(
            str(arguments.get('method') or 'GET').upper(), arguments.get('host'),
            arguments.get('port'), arguments.get('path') or '/')
    if name == 'nmap_script':
        return 'Run nmap {} against {}:{}'.format(
            arguments.get('check'), arguments.get('host'), arguments.get('port'))
    if name == 'nmap_discover':
        return 'Run nmap discovery against node {}'.format(arguments.get('nodeId'))
    if name == 'msf_run_module':
        return 'Run Metasploit module {} against node {}'.format(
            arguments.get('modulePath'), arguments.get('nodeId'))
    return '{} {}'.format(name, json.dumps(arguments, default=str))


def _pending(call: Dict[str, Any], state: Dict[str, Any], model: str) -> Dict[str, Any]:
    """Builds the result returned when the loop is waiting on operator approval."""
    name, arguments = _parse_call(call)
    return {
        'status': 'pending',
        'pending': {
            'id': call.get('id') or name,
            'tool': name,
            'arguments': arguments,
            'summary': describe_network_call(name, arguments),
        },
        'model': model,
        'context': state['labels'],
        'trace': state['trace'],
        'state': state,
    }


def _answer(answer: str, state: Dict[str, Any], model: str) -> Dict[str, Any]:
    """Builds the result returned when the model has produced a final answer."""
    return {
        'status': 'answer',
        'answer': answer,
        'model': model,
        'context': state['labels'],
        'trace': state['trace'],
    }


def _advance(agent: AgentRunContext, client, state: Dict[str, Any]) -> Dict[str, Any]:
    """
    Drives the loop until the model answers, the budget runs out, or a network action needs approval.

    `state` holds the running `messages`, `labels`, `trace`, and `pending` (the unanswered tool calls
    of the current assistant turn, first one first). It is mutated in place so a resume can continue
    exactly where the pause left off.
    """
    messages = state['messages']

    while state['steps'] < EngageChatConstants.MAX_AGENT_STEPS:
        # Finish any calls carried over (from a resume, or the previous completion's batch).
        if state.get('pending'):
            paused = _drain(agent, client, state)
            if paused is not None:
                return paused
            state['pending'] = None

        message = client.complete_message(messages, tools=tool_schemas())
        state['steps'] += 1
        content = (message.get('content') or '').strip()
        calls = message.get('tool_calls') or []
        if not calls:
            return _answer(content, state, client.model)
        messages.append({'role': 'assistant', 'content': message.get('content') or '',
                         'tool_calls': calls})
        state['pending'] = list(calls)

    # Budget spent. Drain the final batch (it may pause for approval) before giving up.
    if state.get('pending'):
        paused = _drain(agent, client, state)
        if paused is not None:
            return paused
        state['pending'] = None
    return _answer(_EMPTY_ANSWER, state, client.model)


def _drain(agent, client, state):
    """
    Runs the pending calls of the current assistant turn, in order.

    Returns a pending result and leaves the call in place when a network action needs approval;
    returns None once every call has been answered.
    """
    while state['pending']:
        call = state['pending'][0]
        name, arguments = _parse_call(call)
        if name in NETWORK_TOOLS:
            return _pending(call, state, client.model)
        result = execute_tool(agent, name, arguments)
        _record(state['trace'], state['labels'], name, arguments, result)
        state['messages'].append(_tool_message(call.get('id') or name, result))
        state['pending'].pop(0)
    return None


def _record(trace, labels, name, arguments, result):
    """Appends one executed step to the trace, and widens the context when a node was read."""
    trace.append({'tool': name, 'arguments': arguments, 'summary': summarize_tool_result(result)})
    if name == 'read_node' and result.get('sections'):
        for label in result['sections']:
            if label not in labels:
                labels.append(label)


def run_agent_turn(ctx, user, engagement_id, node_id, question, turns, client,
                   seed_context: str, seed_labels: List[str],
                   injectables: Optional[AgentInjectables] = None) -> Dict[str, Any]:
    """
    Starts a chat turn and runs it until an answer or the first action awaiting approval.

    Returns:
        dict: `status` is `answer` (with `answer`) or `pending` (with `pending` and the opaque
        `state` the caller stores for a resume). `model`, `context` and `trace` are always present.
    """
    prompts = load_prompts('discuss_node_prompt')
    messages: List[Dict[str, Any]] = [{'role': 'system', 'content': _system_prompt(seed_context)}]
    for turn in turns:
        messages.append({'role': 'user', 'content': turn['question']})
        messages.append({'role': 'assistant', 'content': turn['answer']})
    messages.append({'role': 'user', 'content': prompts['user'].strip().format(question=question)})

    agent = _agent(ctx, user, engagement_id, node_id, injectables)
    state = {'messages': messages, 'labels': list(seed_labels), 'trace': [], 'pending': None,
             'steps': 0}
    return _advance(agent, client, state)


def resume_agent_turn(ctx, user, engagement_id, node_id, client, state, decision,
                      injectables: Optional[AgentInjectables] = None) -> Dict[str, Any]:
    """
    Resumes a paused turn by running (or declining) exactly the one action awaiting approval.

    Args:
        state (dict): The opaque state a prior `pending` result returned.
        decision (str): `approve` runs the pending action; anything else declines it.

    Returns:
        dict: The same shape as `run_agent_turn`.
    """
    agent = _agent(ctx, user, engagement_id, node_id, injectables)
    pending_calls = state.get('pending') or []
    if not pending_calls:
        return _answer(_EMPTY_ANSWER, state, client.model)
    call = pending_calls[0]
    name, arguments = _parse_call(call)
    if decision == 'approve':
        result = execute_tool(agent, name, arguments)
    else:
        result = dict(_DECLINED)
    _record(state['trace'], state['labels'], name, arguments, result)
    state['messages'].append(_tool_message(call.get('id') or name, result))
    pending_calls.pop(0)
    return _advance(agent, client, state)


def _agent(ctx, user, engagement_id, node_id, injectables):
    """Builds the run context the tools act through."""
    return AgentRunContext(
        store=ctx, user=user, engagement_id=engagement_id, focus_node_id=node_id,
        injectables=injectables or AgentInjectables())
