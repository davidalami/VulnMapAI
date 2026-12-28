"""Heuristics when nmap mis-labels a port (e.g. HTTP on 3000 reported as ``ppp``)."""

from __future__ import annotations

import re

HTTP_SERVICE_NAMES = frozenset({
    'http', 'https', 'http-proxy', 'ssl/http', 'http-alt', 'ssl',
})

_HTTP_RESPONSE = re.compile(r'HTTP/\d(?:\.\d)?', re.I)
_HTTP_MARKERS = re.compile(
    r'(text/html|Content-Type:\s*text/html|Set-Cookie:|<!DOCTYPE\s+html|<html\b)',
    re.I,
)

_PRODUCT_MARKERS = (
    (re.compile(r'i_like_gitea|Gitea\s+-\s+Git with a cup of tea', re.I), 'Gitea'),
)


def _looks_like_http(evidence: str) -> bool:
    if not evidence:
        return False
    return _HTTP_RESPONSE.search(evidence) is not None and _HTTP_MARKERS.search(evidence) is not None


def _product_from_evidence(evidence: str) -> str | None:
    for pattern, product in _PRODUCT_MARKERS:
        if pattern.search(evidence):
            return product
    return None


def refine_service_identity(name: str, product: str | None, version: str | None, evidence: str):
    """
    Corrects service name and product when probe output clearly disagrees with ``-sV``.

    Args:
        name (str): Nmap service name.
        product (str | None): Nmap product, if any.
        version (str | None): Nmap version, if any.
        evidence (str): Concatenated ``servicefp`` and script output for the port.

    Returns:
        tuple: ``(name, product, version)`` after refinement.
    """
    name = (name or '').strip()
    product = _clip_text(product)
    version = _clip_text(version)
    evidence = evidence or ''
    if _looks_like_http(evidence) and name not in HTTP_SERVICE_NAMES:
        name = 'http'
    if not product:
        inferred = _product_from_evidence(evidence)
        if inferred:
            product = inferred
    return name, product, version


def _clip_text(value):
    if value is None:
        return None
    text = str(value).strip()
    return text or None