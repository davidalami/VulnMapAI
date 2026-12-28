"""Multi-step tool loop for the Engage chat tab.

The model is given native function definitions and asks for one by name; the loop runs it and feeds
the result back as a `tool` message. Nothing here parses prose for a command, and no tool can be
named that is not in the closed catalog, so a hallucinated or injected "call" can at most produce
a refusal.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from advising.llm import load_prompts
from constants import EngageChatConstants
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


def _cap(text: str) -> str:
    """Bounds one tool result so a large payload cannot consume the whole context."""
    limit = EngageChatConstants.MAX_TOOL_OUTPUT_CHARS
    return text if len(text) <= limit else text[:limit] + '\n… [truncated]'


def _tool_message(tool_call_id: str, result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Renders one tool result as the `tool` message the endpoint expects.

    Args:
        tool_call_id (str): The id the model assigned to this call.
        result (dict): The handler's return value.

    Returns:
        dict: A `tool` role message.
    """
    return {
        'role': 'tool',
        'tool_call_id': tool_call_id,
        'content': _cap(json.dumps(result, default=str)),
    }


def _system_prompt(seed_context: str) -> str:
    """
    Builds the system prompt: the discussion rules, the tool catalog and the record.

    Args:
        seed_context (str): The rendered engagement record.

    Returns:
        str: The system message content.
    """
    prompts = load_prompts('discuss_node_prompt')
    return '\n\n'.join([
        prompts['system'].rstrip(),
        TOOL_CATALOG.strip(),
        prompts['context'].strip().format(node_context=seed_context),
    ])


def run_agent_turn(ctx, user, engagement_id, node_id, question, turns, client,
                   seed_context: str, seed_labels: List[str],
                   injectables: Optional[AgentInjectables] = None) -> Dict[str, Any]:
    """
    Runs the tool loop until the model answers or the step budget is exhausted.

    Args:
        ctx: Engage store.
        user: Acting user.
        engagement_id: Engagement id.
        node_id: Focus node for this chat.
        question: Current question.
        turns: Prior question/answer pairs, replayed as conversation.
        client: An `LLMClient`-shaped object exposing `complete_message`.
        seed_context: Initial grounded record text.
        seed_labels: Section labels included in `seed_context`.
        injectables: Optional test runners for the network tools.

    Returns:
        dict: `answer`, `model`, the `context` labels used, and the `trace` of tool steps.
    """
    prompts = load_prompts('discuss_node_prompt')
    messages: List[Dict[str, Any]] = [{'role': 'system', 'content': _system_prompt(seed_context)}]
    for turn in turns:
        messages.append({'role': 'user', 'content': turn['question']})
        messages.append({'role': 'assistant', 'content': turn['answer']})
    messages.append({'role': 'user', 'content': prompts['user'].strip().format(question=question)})

    agent = AgentRunContext(
        store=ctx,
        user=user,
        engagement_id=engagement_id,
        focus_node_id=node_id,
        injectables=injectables or AgentInjectables(),
    )
    trace: List[Dict[str, Any]] = []
    labels = list(seed_labels)
    answer = ''
    spent = False

    for _ in range(EngageChatConstants.MAX_AGENT_STEPS):
        message = client.complete_message(messages, tools=tool_schemas())
        content = (message.get('content') or '').strip()
        calls = message.get('tool_calls') or []
        if not calls:
            answer = content
            break

        # Keep the assistant turn verbatim, including its tool_calls: the endpoint requires each
        # call to be answered by a matching `tool` message before the next completion.
        messages.append({
            'role': 'assistant',
            'content': message.get('content') or '',
            'tool_calls': calls,
        })
        for call in calls:
            function = call.get('function') or {}
            name = function.get('name') or ''
            raw_arguments = function.get('arguments') or '{}'
            try:
                arguments = json.loads(raw_arguments) if isinstance(raw_arguments, str) else raw_arguments
            except ValueError:
                arguments = {}
            if not isinstance(arguments, dict):
                arguments = {}
            result = execute_tool(agent, name, arguments)
            trace.append({
                'tool': name,
                'arguments': arguments,
                'summary': summarize_tool_result(result),
            })
            if name == 'read_node' and result.get('sections'):
                for label in result['sections']:
                    if label not in labels:
                        labels.append(label)
            messages.append(_tool_message(call.get('id') or name, result))
    else:
        spent = True

    if not answer and spent:
        # The budget ran out, which is a real outcome the operator should see rather than a 502.
        answer = _EMPTY_ANSWER
    return {
        'answer': answer,
        'model': client.model,
        'context': labels,
        'trace': trace,
    }