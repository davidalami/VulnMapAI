"""LLM-assisted service fingerprint refinement.

Nmap's ``-sV`` matches a service against a fixed signature database. It is good at the server
technology but often misses the application running on it: a Gitea instance on port 3000 is reported
as a "Golang net/http server", because that is the stack Gitea is built on. The same probe and NSE
output nmap already collected usually names the real product plainly (an ``http-title`` of
"Gitea", a ``Set-Cookie: i_like_gitea`` header), so when a model is configured this reads that
evidence and lets the model name the product and version.

Two rules keep it safe:

* The model is told to use only the supplied evidence and to echo nmap's values when the evidence
  does not justify a change. It never invents a version the banner does not show.
* Any failure — no model, a request error, an unparseable reply — returns None, so the scan keeps
  nmap's identity and finishes exactly as it would have.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, Optional

from advising.llm import load_prompts

# Banners and script output can be large (nmap stores whole HTTP bodies); send the model enough to
# identify the product without paying for pages of markup.
MAX_EVIDENCE = 8000
# No single script may use more than this, so one verbose check (a sitemap, a full body) cannot push
# the identifying markers past the overall clip.
MAX_PER_SCRIPT = 1500
# Scripts whose output names the product most directly, pulled to the front so they survive the clip
# even when a verbose, low-signal script ran first.
_PRIORITY = (
    'http-title', 'http-server-header', 'http-headers', 'http-html-title', 'fingerprint-strings',
    'http-generator', 'http-favicon', 'http-robots.txt', 'http-git', 'http-auth', 'banner',
)


def gather_evidence(result: Dict[str, Any]) -> str:
    """
    Collects the probe fingerprint and NSE/script output for one discovery into one block.

    High-signal scripts (page title, headers, server banner, service fingerprint) are placed first
    and each script is clipped, so the markers that name a product survive the overall length cap
    even when a verbose, low-signal script ran first.

    Args:
        result (dict): One nmap service result.

    Returns:
        str: The concatenated evidence, clipped to `MAX_EVIDENCE`.
    """
    parts = []
    fingerprint = result.get('servicefp')
    if fingerprint:
        parts.append(str(fingerprint)[:MAX_PER_SCRIPT])
    script = result.get('script')
    if isinstance(script, dict):
        def rank(key):
            name = str(key).lower()
            return _PRIORITY.index(name) if name in _PRIORITY else len(_PRIORITY)
        for key in sorted(script, key=lambda k: (rank(k), str(k))):
            text = str(script[key]).strip()[:MAX_PER_SCRIPT]
            if not text:
                continue
            parts.append(text if key == 'output' else '{}: {}'.format(key, text))
    elif script:
        parts.append(str(script)[:MAX_PER_SCRIPT])
    return '\n'.join(parts).strip()[:MAX_EVIDENCE]


def _clip(value, limit) -> str:
    """Trims a model-supplied string to a bounded, single-line value."""
    text = str(value if value is not None else '').strip()
    return text[:limit]


def _extract_json(text: str) -> Optional[Dict[str, Any]]:
    """Finds and parses the first JSON object in a model reply, tolerating code fences and prose."""
    if not text:
        return None
    match = re.search(r'\{.*\}', text, re.S)
    if not match:
        return None
    try:
        data = json.loads(match.group(0))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def refine_identity(identity: Dict[str, Any], evidence: str,
                    complete: Callable[[list], str]) -> Optional[Dict[str, Any]]:
    """
    Asks the model to refine a service identity from nmap's own evidence.

    Args:
        identity (dict): Nmap's identity (service, product, version, cpe, port).
        evidence (str): The probe and NSE output for the service.
        complete (callable): Takes a list of chat messages and returns the model's text reply.

    Returns:
        dict or None: `{service, product, version, cpe, confidence, reason}` with trimmed values, or
        None when the model gave nothing usable.
    """
    prompts = load_prompts('fingerprint_service_prompt')
    nmap_guess = json.dumps({
        'service': identity.get('service') or '',
        'product': identity.get('product') or '',
        'version': identity.get('version') or '',
        'cpe': identity.get('cpe') or '',
        'port': identity.get('port'),
    })
    messages = [
        {'role': 'system', 'content': prompts['system']},
        {'role': 'user', 'content': prompts['user'].format(
            nmap_guess=nmap_guess, evidence=evidence[:MAX_EVIDENCE])},
    ]
    try:
        reply = complete(messages)
    except Exception:  # a model error must never break a scan; keep nmap's identity
        return None
    data = _extract_json(reply)
    if not data:
        return None
    return {
        'service': _clip(data.get('service'), 80),
        'product': _clip(data.get('product'), 120),
        'version': _clip(data.get('version'), 80),
        'cpe': _clip(data.get('cpe'), 200),
        'confidence': _clip(data.get('confidence'), 20).lower(),
        'reason': _clip(data.get('reason'), 500),
    }
