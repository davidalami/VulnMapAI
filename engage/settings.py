"""Runtime configuration the operator can set from the browser, and a health check.

VulnMapAI reads its endpoints and keys from environment variables (`LLM_URL`, `LLM_KEY`,
`NVD_API_KEY`, `GITHUB_TOKEN`, `BASETEN_API_KEY`, and the two model ids). That is fine for a shell,
but the goal is a browser-only tool, so this module lets those values be set and tested from the UI
and persisted next to the workspace database.

Two rules keep it safe:

* A value already supplied by the real environment wins and is shown as read-only. The settings
  file never shadows a deployment's own configuration.
* A saved secret is never returned to the client. The API reports only whether each secret is
  configured, so a key cannot be read back out of the page.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

from config import DEFAULT_LLM_MODEL, MSF_INDEX_FILE
from engage.core import invalid

# One row per setting the UI exposes. `secret` values are write-only.
FIELDS = (
    {'key': 'LLM_URL', 'label': 'AI endpoint (Chat Completions URL)', 'secret': False,
     'feature': 'AI summaries and chat', 'placeholder': 'http://localhost:8000/v1/chat/completions'},
    {'key': 'LLM_KEY', 'label': 'AI API key', 'secret': True, 'feature': 'AI summaries and chat'},
    {'key': 'LLM_MODEL', 'label': 'AI model id', 'secret': False, 'feature': 'AI summaries and chat',
     'placeholder': DEFAULT_LLM_MODEL},
    {'key': 'NVD_API_KEY', 'label': 'NVD API key (optional)', 'secret': True,
     'feature': 'Faster advisory lookups'},
    {'key': 'GITHUB_TOKEN', 'label': 'GitHub token (optional)', 'secret': True,
     'feature': 'More GitHub advisories'},
    {'key': 'BASETEN_API_KEY', 'label': 'Baseten API key (optional)', 'secret': True,
     'feature': 'Sharper exploit ranking'},
    {'key': 'BASETEN_MODEL', 'label': 'Baseten model id', 'secret': False,
     'feature': 'Sharper exploit ranking'},
)
_KEYS = {field['key'] for field in FIELDS}
_SECRET = {field['key'] for field in FIELDS if field['secret']}

# Keys the real environment already provided when this module was imported. config.load_dotenv has
# run by then, so a project's own .env counts as the environment and is never overwritten by a
# saved value or editable from the UI.
_ENV_PROVIDED = frozenset(key for key in _KEYS if (os.environ.get(key) or '').strip())

# How old the committed Metasploit module index may be before the UI suggests rebuilding it.
INDEX_STALE_DAYS = 120


def _read_file(path):
    """Reads the saved settings file, returning an empty mapping when it is absent or unreadable."""
    if path is None:
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if k in _KEYS and isinstance(v, str)} if isinstance(data, dict) else {}


def load_settings(path):
    """
    Applies saved settings to the environment, without overriding what the environment already set.

    Call once at startup, before the first scan, so a key saved in the UI is visible to the scan
    engine, the advisory lookup and the chat, all of which read `os.environ`.

    Args:
        path (Path): The settings file, or None to do nothing.
    """
    for key, value in _read_file(path).items():
        if key not in _ENV_PROVIDED and value:
            os.environ[key] = value


def public_settings(path):
    """
    Describes every setting for the UI, without disclosing any secret value.

    Args:
        path (Path): The settings file.

    Returns:
        dict: `fields`, each with its label, whether it is a secret, where its value came from, and
        for a non-secret the value itself.
    """
    saved = _read_file(path)
    fields = []
    for field in FIELDS:
        key = field['key']
        current = os.environ.get(key) or ''
        if key in _ENV_PROVIDED:
            source = 'environment'
        elif saved.get(key):
            source = 'saved'
        else:
            source = 'unset'
        row = {k: field[k] for k in ('key', 'label', 'secret', 'feature')}
        row['placeholder'] = field.get('placeholder', '')
        row['source'] = source
        row['configured'] = bool(current)
        row['editable'] = key not in _ENV_PROVIDED
        if not field['secret']:
            row['value'] = current
        fields.append(row)
    return {'fields': fields}


def update_settings(path, body):
    """
    Saves changed settings and applies them to the environment.

    Only the keys present in `body` change. A non-empty string sets a value; an explicit null or an
    empty string clears a saved one. A value the real environment supplied cannot be changed here.

    Args:
        path (Path): The settings file to write.
        body (dict): Key to new value.

    Returns:
        dict: The same shape as `public_settings`.

    Raises:
        ApiError: 422 for an unknown key, a non-string value, or an attempt to change an
            environment-provided value.
    """
    if not isinstance(body, dict):
        raise invalid('Settings must be a JSON object.')
    saved = _read_file(path)
    for key, value in body.items():
        if key not in _KEYS:
            raise invalid('Unknown setting {!r}.'.format(key), {'field': key})
        if value is not None and not isinstance(value, str):
            raise invalid('Setting {} must be text.'.format(key), {'field': key})
        if key in _ENV_PROVIDED:
            raise invalid('{} is set by the environment and cannot be changed here.'.format(key),
                          {'field': key})
        value = (value or '').strip()
        if value:
            saved[key] = value
            os.environ[key] = value
        else:
            saved.pop(key, None)
            os.environ.pop(key, None)
    _write_file(path, saved)
    return public_settings(path)


def _write_file(path, data):
    """Writes the settings file with owner-only permissions, since it can hold API keys."""
    if path is None:
        return
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, indent=2), encoding='utf-8')
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def llm_configured():
    """Returns True when an AI endpoint and key are available for prose and chat."""
    return bool((os.environ.get('LLM_URL') or '').strip() and (os.environ.get('LLM_KEY') or '').strip())


def test_llm(timeout=20):
    """
    Sends one tiny request to the configured AI endpoint and reports whether it answered.

    Args:
        timeout (int): Seconds to wait before giving up.

    Returns:
        dict: `{'ok': bool, 'detail': str}`.
    """
    if not llm_configured():
        return {'ok': False, 'detail': 'No AI endpoint and key are configured yet.'}
    from advising.llm import LLMClient, LLMRequestError
    client = LLMClient(interactive=False, optional=True, request_timeout=timeout)
    try:
        reply = client.complete([
            {'role': 'system', 'content': 'Reply with the single word: ok.'},
            {'role': 'user', 'content': 'ping'},
        ])
    except LLMRequestError as error:
        return {'ok': False, 'detail': 'The endpoint did not answer: {}'.format(str(error)[:300])}
    return {'ok': True, 'detail': 'The endpoint answered ({} chars).'.format(len(reply or ''))}


def _index_age_days():
    """Returns the Metasploit index's age in whole days, or None when it is missing."""
    try:
        meta = MSF_INDEX_FILE.parent / 'msf_index_meta.json'
        built = None
        if meta.is_file():
            built = json.loads(meta.read_text()).get('builtAt')
        mtime = MSF_INDEX_FILE.stat().st_mtime if built is None else _parse_iso(built)
    except (OSError, ValueError):
        return None
    if mtime is None:
        return None
    return max(0, int((time.time() - mtime) / 86400))


def _parse_iso(text):
    """Best-effort ISO-8601 to epoch seconds, or None."""
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(text).replace('Z', '+00:00')).timestamp()
    except ValueError:
        return None


def health(data_dir=None):
    """
    Reports what the installation can and cannot do right now.

    `required` checks gate scanning; the rest name the feature they affect so the UI can explain a
    warning instead of failing.

    Args:
        data_dir (Path): Where runs and the database are written.

    Returns:
        dict: `checks` (ordered), `ok` (no required check failed), and `blocking` (failed required
        check ids).
    """
    checks = []

    def add(check_id, label, status, detail, required=False, feature=''):
        checks.append({'id': check_id, 'label': label, 'status': status, 'detail': detail,
                       'required': required, 'feature': feature})

    if shutil.which('nmap'):
        add('nmap', 'Nmap', 'ok', 'Found on PATH.', required=True)
    else:
        add('nmap', 'Nmap', 'error', 'Not found on PATH. Scanning needs nmap.', required=True)

    writable = _dir_writable(data_dir)
    add('storage', 'Data directory', 'ok' if writable else 'error',
        'Writable.' if writable else 'Not writable; runs and the workspace cannot be saved.',
        required=True)

    if shutil.which('msfconsole'):
        add('metasploit', 'Metasploit', 'ok', 'Found on PATH.', feature='Running modules')
    else:
        add('metasploit', 'Metasploit', 'warn',
            'Not found. Scanning and ranking still work; running a module does not.',
            feature='Running modules')

    if llm_configured():
        add('llm', 'AI endpoint', 'ok', 'Configured. Use Test connection to confirm it answers.',
            feature='AI summaries and chat')
    else:
        add('llm', 'AI endpoint', 'warn',
            'Not configured. Scans still produce advisories and ranked modules; summaries and chat '
            'are unavailable.', feature='AI summaries and chat')

    age = _index_age_days()
    if age is None:
        add('index', 'Exploit module index', 'warn', 'The module index is missing.',
            feature='Exploit ranking')
    elif age > INDEX_STALE_DAYS:
        add('index', 'Exploit module index', 'warn',
            'The module index is {} days old; rebuild it for current modules.'.format(age),
            feature='Exploit ranking')
    else:
        add('index', 'Exploit module index', 'ok', '{} days old.'.format(age),
            feature='Exploit ranking')

    blocking = [c['id'] for c in checks if c['required'] and c['status'] == 'error']
    return {'checks': checks, 'ok': not blocking, 'blocking': blocking}


def _dir_writable(data_dir):
    """Returns True when runs and the database can be written under `data_dir`."""
    if data_dir is None:
        return True
    path = Path(data_dir)
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / '.write-probe'
        probe.write_text('ok', encoding='utf-8')
        probe.unlink()
        return True
    except OSError:
        return False
