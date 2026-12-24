"""Permission and effect classification for chat agent tools."""

from __future__ import annotations

from engage.core import can

# network tools touch a target; record tools would mutate the graph (none in v1 beyond jobs).
READ_TOOLS = frozenset({
    'find_nodes', 'read_node', 'read_evidence', 'list_findings', 'read_history',
    'engagement_summary', 'list_modules', 'lookup_advisories',
})
NETWORK_TOOLS = frozenset({
    'http_request', 'nmap_script', 'nmap_discover', 'msf_run_module',
})

TOOL_PERMISSION = {
    'find_nodes': 'graph.read',
    'read_node': 'graph.read',
    'read_evidence': 'graph.read',
    'list_findings': 'graph.read',
    'read_history': 'graph.read',
    'engagement_summary': 'graph.read',
    'list_modules': 'graph.read',
    'lookup_advisories': 'graph.read',
    'http_request': 'import.run',
    'nmap_script': 'import.run',
    'nmap_discover': 'import.run',
    'msf_run_module': 'module.run',
}

SUPPORTED_TOOLS = frozenset(TOOL_PERMISSION.keys())


def may_run_tool(user, tool_name: str):
    """
    Decides whether the acting role may invoke one tool.

    Args:
        user (dict): Acting user.
        tool_name (str): Tool identifier.

    Returns:
        tuple: (allowed, reason). reason is empty when allowed.
    """
    if tool_name not in SUPPORTED_TOOLS:
        return False, 'Unknown tool {}.'.format(tool_name)
    permission = TOOL_PERMISSION[tool_name]
    if not can(user, permission):
        return False, 'Role {} lacks {} for {}.'.format(
            user.get('role'), permission, tool_name)
    return True, ''