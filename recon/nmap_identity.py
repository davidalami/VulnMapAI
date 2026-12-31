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

# Products whose version lives in application evidence (a banner or NSE output) even when
# nmap's -sV probe leaves the version field empty. UnrealIRCd only reveals its version in
# the IRC registration numerics ("... running version Unreal3.2.8.1"), which nmap never
# reads; a MySQL/MariaDB greeting or mysql-info line carries a dotted version. The first
# capture group is the version.
_UNREAL_VERSION = re.compile(r'Unreal([0-9][0-9A-Za-z.]*)', re.I)
# A dotted number alone is ambiguous: a host-not-allowed error ("Host '192.0.2.10' is not
# allowed to connect to this MySQL server") carries an IPv4 address, not a version. Accept a
# version only with version-specific context: a "Version:" label (mysql-info), or a greeting
# build string whose "-" build suffix an IP never has (e.g. "5.5.62-0ubuntu0.14.04.1").
_SQL_LABELLED_VERSION = re.compile(r'version[:\s]+(\d+\.\d+\.\d+[0-9A-Za-z.\-]*)', re.I)
_SQL_GREETING_VERSION = re.compile(r'\b(\d+\.\d+\.\d+-[0-9A-Za-z][0-9A-Za-z.\-]*)')


def _version_from_evidence(product, evidence):
    """
    Recovers a product version from probe or script evidence when ``-sV`` reported none.

    Args:
        product (str | None): The nmap product, used to gate the ambiguous SQL pattern.
        evidence (str): Concatenated ``servicefp`` and script output for the port.

    Returns:
        tuple: ``(product, version)`` recovered from the evidence; either may be None.
    """
    match = _UNREAL_VERSION.search(evidence)
    if match:
        return 'UnrealIRCd', match.group(1).strip('.')
    if product and re.search(r'mysql|mariadb', product, re.I):
        match = _SQL_LABELLED_VERSION.search(evidence) or _SQL_GREETING_VERSION.search(evidence)
        if match:
            return None, match.group(1)
    return None, None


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
    if not version:
        inferred_product, inferred_version = _version_from_evidence(product, evidence)
        if inferred_version:
            version = inferred_version
            if inferred_product and not product:
                product = inferred_product
    return name, product, version


def _clip_text(value):
    if value is None:
        return None
    text = str(value).strip()
    return text or None