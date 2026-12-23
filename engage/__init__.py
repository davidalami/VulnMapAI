"""Engage workspace: the graph-based assessment UI and its API.

The browser client under `ui/` talks to this package. It stores one authoritative document
per engagement, commits changes atomically, and reads scan results from the run directories
`orchestration/pentest.py` writes.

This package holds no command or execution route. Scans are started from the command line,
never from the workspace.
"""
