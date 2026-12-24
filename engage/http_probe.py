"""Bounded HTTP requests against in-scope targets, executed with curl.

The chat agent names a closed vocabulary of methods and paths; this module builds the curl argv,
never a shell string the model supplied. Outputs are truncated before they are returned to the model
or stored as evidence.
"""

from __future__ import annotations

import re
import subprocess
from typing import Dict, List, Optional

from engage.identifiers import match_scope, parse_identifier
from constants import EngageChatConstants

_ALLOWED_METHODS = frozenset({'GET', 'HEAD', 'POST', 'OPTIONS'})
_PATH_RE = re.compile(r'^/[a-zA-Z0-9._~/%\-+=:;@&]*$')
_HEADER_NAME_RE = re.compile(r'^[A-Za-z0-9\-]+$')


class HttpProbeRefused(ValueError):
    """A request the policy or validation layer will not run."""


def _validate_headers(headers: Optional[List[Dict[str, str]]]) -> List[str]:
    """
    Turns a header list into curl -H arguments.

    Args:
        headers (list): Optional list of {name, value} pairs.

    Returns:
        list: `-H name: value` tokens.

    Raises:
        HttpProbeRefused: When the shape or size is out of bounds.
    """
    if not headers:
        return []
    if not isinstance(headers, list) or len(headers) > EngageChatConstants.MAX_HTTP_HEADERS:
        raise HttpProbeRefused('At most {} headers are allowed.'.format(
            EngageChatConstants.MAX_HTTP_HEADERS))
    args = []
    for item in headers:
        if not isinstance(item, dict):
            raise HttpProbeRefused('Each header must be a name and value.')
        name = item.get('name')
        value = item.get('value')
        if not isinstance(name, str) or not isinstance(value, str):
            raise HttpProbeRefused('Each header must be a name and value.')
        name = name.strip()
        if not name or not _HEADER_NAME_RE.match(name):
            raise HttpProbeRefused('Header names must be alphanumeric or hyphen.')
        if '\n' in value or '\r' in value:
            raise HttpProbeRefused('Header values must be a single line.')
        if len(value) > EngageChatConstants.MAX_HTTP_HEADER_VALUE:
            raise HttpProbeRefused('A header value is too long.')
        args.append('-H')
        args.append('{}: {}'.format(name, value))
    return args


def _build_url(host: str, port: int, tls: bool, path: str) -> str:
    """
    Builds an http(s) URL for one in-scope target.

    Args:
        host (str): IP address.
        port (int): TCP port.
        tls (bool): Whether to use HTTPS.
        path (str): Path starting with /.

    Returns:
        str: The request URL.
    """
    scheme = 'https' if tls else 'http'
    if (tls and port == 443) or (not tls and port == 80):
        return '{}://{}{}'.format(scheme, host, path)
    return '{}://{}:{}{}'.format(scheme, host, port, path)


def http_request(scope, host: str, port: int, tls: bool = False, method: str = 'GET',
                 path: str = '/', headers=None, body: Optional[str] = None,
                 runner=None) -> Dict[str, object]:
    """
    Runs one bounded HTTP request against an in-scope IP.

    Args:
        scope (list): Permitted CIDRs and IPs for the engagement.
        host (str): Target IP.
        port (int): TCP port.
        tls (bool): Use HTTPS when true.
        method (str): One of GET, HEAD, POST, OPTIONS.
        path (str): Path beginning with /, no parent segments.
        headers (list): Optional header objects.
        body (str): Optional request body for POST.
        runner (callable): Injected for tests; receives argv list, returns
            (exit_code, stdout bytes, stderr bytes).

    Returns:
        dict: statusCode, headers summary, body excerpt, command line (for evidence).

    Raises:
        HttpProbeRefused: When the target or request is not allowed.
    """
    if match_scope(host, scope) is None:
        raise HttpProbeRefused('{} is outside the engagement permitted assets.'.format(host))
    parsed = parse_identifier(host)
    if not parsed['ok'] or parsed['type'] == 'hostname':
        raise HttpProbeRefused('The target must be an IP address in scope.')
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise HttpProbeRefused('port must be between 1 and 65535.')
    method = (method or 'GET').upper()
    if method not in _ALLOWED_METHODS:
        raise HttpProbeRefused('method must be one of {}.'.format(', '.join(sorted(_ALLOWED_METHODS))))
    if not isinstance(path, str) or not path.startswith('/') or '..' in path or not _PATH_RE.match(path):
        raise HttpProbeRefused('path must start with / and must not contain ..')
    if body is not None:
        if not isinstance(body, str):
            raise HttpProbeRefused('body must be a string.')
        if len(body) > EngageChatConstants.MAX_HTTP_BODY:
            raise HttpProbeRefused('body is too long.')
        if method not in ('POST', 'OPTIONS'):
            raise HttpProbeRefused('body is only allowed for POST or OPTIONS.')

    url = _build_url(host, port, bool(tls), path)
    header_args = _validate_headers(headers)
    argv = [
        'curl', '-sS', '-i', '--max-time', str(EngageChatConstants.HTTP_TIMEOUT_SEC),
        '--max-filesize', str(EngageChatConstants.MAX_HTTP_DOWNLOAD),
        '-X', method,
    ] + header_args
    if body:
        argv.extend(['--data-binary', '@-'])
    argv.append(url)

    if runner is not None:
        exit_code, out, err = runner(argv, body or '')
    else:
        try:
            completed = subprocess.run(
                argv,
                input=body.encode('utf-8') if body else None,
                capture_output=True,
                timeout=EngageChatConstants.HTTP_TIMEOUT_SEC + 5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise HttpProbeRefused('curl failed: {}'.format(error)) from error
        exit_code = completed.returncode
        out = completed.stdout
        err = completed.stderr

    text = (out or b'').decode('utf-8', 'replace')
    if len(text) > EngageChatConstants.MAX_TOOL_OUTPUT_CHARS:
        text = text[:EngageChatConstants.MAX_TOOL_OUTPUT_CHARS] + '\n… [truncated]'
    stderr = (err or b'').decode('utf-8', 'replace').strip()
    status = _status_from_response(text) if exit_code == 0 else None
    command = ' '.join(argv[:8]) + (' …' if len(argv) > 8 else '')
    if body:
        command += ' (body via stdin)'
    return {
        'exitCode': exit_code,
        'statusCode': status,
        'response': text,
        'stderr': stderr[:500] if stderr else '',
        'url': url,
        'command': command,
    }


def _status_from_response(text: str) -> Optional[int]:
    """Reads the status code from curl's -i combined output."""
    first = (text or '').split('\n', 1)[0]
    if first.upper().startswith('HTTP/'):
        parts = first.split()
        if len(parts) >= 2 and parts[1].isdigit():
            return int(parts[1])
    return None