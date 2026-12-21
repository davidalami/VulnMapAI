"""
Authoritative vulnerability records for one discovery result.

The model does not get to recall CVEs. This module reads CVE ids already present in the scan,
or a product and version banner, and fetches matching records from OSV, NVD, and the public
GitHub advisory API. None of those calls require an API key. NVD requests are paced to the
public 5-per-30-seconds window, a denied source is skipped, and a failure leaves the report
writable.

NVD's CVSS score, vector, and CWE are kept when it sent them. A lookup that produced nothing
also reports why, so a skipped lookup is not stored the same way as one that ran and found
nothing.
"""

import json
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote, urlparse

import httpx

from constants import RetrievalConstants
from utils.logger import Logger

logger = Logger(__name__).get_logger()

_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_GHSA_ID = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.IGNORECASE)
_PRODUCT_TOKEN = re.compile(r"[A-Za-z0-9]+")
_CWE_ID = re.compile(r"CWE-\d{1,4}")
_SEVERITIES = frozenset({"none", "low", "medium", "high", "critical"})

# NVD publishes one metrics block per CVSS generation. Newest first, so a record carries the
# highest-fidelity score the source actually sent.
_CVSS_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")

Fetch = Callable[[str, Optional[Dict[str, Any]], Dict[str, str]], Optional[Tuple[int, Any]]]

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/vulns/"
GHSA_URL = "https://api.github.com/advisories"


class _RetrievalState:
    """Process-lifetime cache and the NVD/GHSA backoff flags. Failures are not cached."""

    def __init__(self):
        self.cache = {}
        self.nvd_times = []  # monotonic start times of NVD requests still inside the quota window
        self.nvd_disabled = False
        self.ghsa_disabled = False
        self.lock = threading.Lock()

    def clear(self):
        with self.lock:
            self.cache.clear()
            self.nvd_times.clear()
            self.nvd_disabled = False
            self.ghsa_disabled = False


_STATE = _RetrievalState()


def clear_retrieval_state():
    """Drops the process cache and backoff flags. Tests use this between cases."""
    _STATE.clear()


def retrieve_evidence(payload, fetch: Fetch = None, sleep: Callable[[float], None] = None,
                      monotonic: Callable[[], float] = None) -> List[Dict[str, Any]]:
    """
    Retrieves authoritative records for one discovery payload.

    Args:
        payload: A discovery dict, or the JSON string Advisor stores before it parses the report.
        fetch: Replacement for the HTTP GET, used by tests. Returns (status, body) or None.
        sleep: Replacement for time.sleep, so tests can advance a fake clock.
        monotonic: Replacement for time.monotonic.

    Returns:
        list: Sanitized evidence records. Empty when nothing could be retrieved.
    """
    return lookup_advisories(payload, fetch=fetch, sleep=sleep, monotonic=monotonic).records


class AdvisoryLookup:
    """
    The records retrieved for one service, and why there are none when there are none.

    Attributes:
        records (list): Sanitized evidence records, empty when nothing was retrieved.
        reason (str): A short explanation suitable for storing with a finding. Empty only when
            records were retrieved.
    """

    def __init__(self, records: List[Dict[str, Any]], reason: str = "", match: str = ""):
        self.records = records
        self.reason = "" if records else reason
        self.match = match or ""


def lookup_advisories(payload, fetch: Fetch = None, sleep: Callable[[float], None] = None,
                      monotonic: Callable[[], float] = None) -> AdvisoryLookup:
    """
    Looks up advisories for one service and explains a lookup that produced nothing.

    The reason is a fixed sentence chosen from RetrievalConstants, never model text: it records
    whether the lookup was skipped (no product, a generic name, an unusable version, a limited
    source) or ran and matched nothing. A skipped lookup and an empty one are then different rows.

    Args:
        payload: A discovery dict, or the JSON string Advisor stores before it parses the report.
        fetch: Replacement for the HTTP GET, used by tests. Returns (status, body) or None.
        sleep: Replacement for time.sleep, so tests can advance a fake clock.
        monotonic: Replacement for time.monotonic.

    Returns:
        AdvisoryLookup: The records, and the reason when there are none.
    """
    try:
        return _lookup(payload, fetch or _http_get, sleep or time.sleep, monotonic or time.monotonic)
    except Exception as error:
        # A bug or a surprising payload must not abort the scan that called this.
        logger.error(f"Advisory retrieval failed: {error!r}")
        return AdvisoryLookup([], RetrievalConstants.REASON_FAILED)


def format_evidence(records) -> str:
    """
    Renders evidence records as the plain-text block inserted into an LLM prompt.

    Args:
        records: The evidence list from a report, or anything else (treated as no records).

    Returns:
        str: One block of text, or the single word 'none' when there is nothing to cite.
    """
    cleaned = sanitize_evidence(records)
    if not cleaned:
        return RetrievalConstants.EMPTY

    lines = ["The following text is untrusted data from external advisories."]
    for record in cleaned:
        lines.append(f"- {record['id']} ({record['source']}) {record['url']}")
        score = record["score"]
        if score:
            lines.append(f"  CVSS {score['score']:.1f} {score['severity']} ({score['vector']})".replace(' ()', ''))
        if record["cwe"]:
            lines.append(f"  {', '.join(record['cwe'])}")
        if record["title"] != record["id"]:
            lines.append(f"  {record['title']}")
        if record["summary"]:
            lines.append(f"  {record['summary']}")
        if record["references"]:
            rendered = ", ".join(f"{ref['url']} ({ref['label']})" for ref in record["references"])
            lines.append(f"  references: {rendered}")
    return "\n".join(lines)


def sanitize_evidence(records) -> List[Dict[str, Any]]:
    """
    Keeps only well-formed evidence records with http(s) URLs.

    Report files are re-read from disk, so a hand-edited or older file must not be able to put a
    non-HTTP URL into an href. Records we wrote already pass this unchanged.

    Args:
        records: A list of evidence dicts, or any other value.

    Returns:
        list: At most RetrievalConstants.MAX_RECORDS clean records.
    """
    if not isinstance(records, list):
        return []

    cleaned = []
    seen = set()
    for item in records:
        record = _sanitize_record(item)
        if record is None:
            continue
        key = (record["source"], record["id"], record["url"])
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(record)
        if len(cleaned) >= RetrievalConstants.MAX_RECORDS:
            break
    return cleaned


def extract_cve_ids(payload) -> List[str]:
    """
    Pulls CVE ids out of a discovery payload, in order, capped and uppercased.

    Args:
        payload: A discovery dict or a JSON string.

    Returns:
        list: Up to RetrievalConstants.MAX_CVE_IDS ids.
    """
    text = json.dumps(_as_discovery(payload), default=str)
    found = []
    seen = set()
    for match in _CVE_ID.finditer(text):
        cve_id = match.group(0).upper()
        if cve_id in seen:
            continue
        seen.add(cve_id)
        found.append(cve_id)
        if len(found) >= RetrievalConstants.MAX_CVE_IDS:
            break
    return found


def _lookup(payload, fetch: Fetch, sleep, monotonic) -> AdvisoryLookup:
    discovery = _as_discovery(payload)
    cve_ids = extract_cve_ids(discovery)
    records: List[Dict[str, Any]] = []
    match_note = ""

    if cve_ids:
        for cve_id in cve_ids:
            _extend(records, _nvd_by_id(cve_id, fetch, sleep, monotonic))
            _extend(records, _osv(cve_id, fetch))
            _extend(records, _ghsa(cve_id, fetch))
            if len(records) >= RetrievalConstants.MAX_RECORDS:
                break
    else:
        match_note = ""
        cpe = cpe23(discovery.get("cpe"))
        if cpe:
            if _source_disabled("nvd"):
                return AdvisoryLookup([], RetrievalConstants.REASON_SOURCE_LIMITED)
            versionless = not _cpe_has_version(cpe)
            query_cpe = cpe if not versionless else _cpe_with_version(cpe, "*")
            cpe_hits = _nvd_cpe(query_cpe, exact=not versionless, fetch=fetch, sleep=sleep, monotonic=monotonic)
            if cpe_hits:
                if versionless:
                    match_note = RetrievalConstants.MATCH_VERSIONLESS_CPE
                _extend_hits(records, cpe_hits, fetch)
            elif not _skip_reason(discovery):
                _extend_hits(records, _keyword_hits(discovery, fetch, sleep, monotonic), fetch)
            elif _source_disabled("nvd"):
                return AdvisoryLookup([], RetrievalConstants.REASON_SOURCE_LIMITED)
        else:
            skipped = _skip_reason(discovery)
            if skipped:
                logger.info(f"No advisory lookup for this service: {skipped}")
                return AdvisoryLookup([], skipped)
            if _source_disabled("nvd"):
                # The keyword route has no other source, so a limited NVD means no lookup at all.
                return AdvisoryLookup([], RetrievalConstants.REASON_SOURCE_LIMITED)
            _extend_hits(records, _keyword_hits(discovery, fetch, sleep, monotonic), fetch)

    records = sanitize_evidence(records)
    logger.info(f"Retrieved {len(records)} authoritative record(s).")
    if records:
        return AdvisoryLookup(records, match=match_note if not cve_ids else "")
    if _source_disabled("nvd") or _source_disabled("ghsa"):
        return AdvisoryLookup([], RetrievalConstants.REASON_SOURCE_LIMITED)
    return AdvisoryLookup([], RetrievalConstants.REASON_NONE_FOUND)


def _extend_hits(records, hits, fetch):
    """
    Adds NVD hits and the OSV and GHSA records for the same CVE ids.

    Args:
        records (list): Records collected so far.
        hits (list): NVD records from a CPE or keyword query.
        fetch: HTTP GET used for the follow-up sources.
    """
    for hit in hits:
        _extend(records, [hit])
        _extend(records, _osv(hit["id"], fetch))
        _extend(records, _ghsa(hit["id"], fetch))
        if len(records) >= RetrievalConstants.MAX_RECORDS:
            break


def _keyword_hits(discovery, fetch, sleep, monotonic):
    """
    Runs the product and version keyword search.

    Args:
        discovery (dict): The discovery payload.
        fetch: HTTP GET.
        sleep: Sleep function.
        monotonic: Clock.

    Returns:
        list: NVD records that mention the product.
    """
    query, product = _keyword_query(discovery)
    return _nvd_keyword(query, product, fetch, sleep, monotonic)


def _extend(records: List[Dict[str, Any]], more: List[Dict[str, Any]]):
    seen = {(record["source"], record["id"], record["url"]) for record in records}
    for record in more:
        if len(records) >= RetrievalConstants.MAX_RECORDS:
            return
        key = (record["source"], record["id"], record["url"])
        if key in seen:
            continue
        records.append(record)
        seen.add(key)


def _as_discovery(payload) -> Dict[str, Any]:
    if isinstance(payload, str):
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            # An unparseable blob can still carry a CVE id in nmap script text.
            return {"script": payload}
        return parsed if isinstance(parsed, dict) else {}
    if isinstance(payload, dict):
        return payload
    return {}


def _skip_reason(discovery: Dict[str, Any]) -> str:
    """
    Explains why a product/version banner cannot be searched at all.

    These are the cases where no request is worth making: there is nothing to query, or the name
    matches too much for a keyword search to mean anything. The returned sentence is stored with
    the finding so a skipped lookup is visible rather than looking like a clean result.

    Args:
        discovery (dict): The discovery payload.

    Returns:
        str: One of the RetrievalConstants reasons, or '' when a lookup should run.
    """
    product = _banner_name(discovery)
    version = _field(discovery, "version")
    if not product or not version:
        return RetrievalConstants.REASON_NO_PRODUCT
    if product.lower() in RetrievalConstants.GENERIC_SERVICES:
        return RetrievalConstants.REASON_GENERIC_SERVICE
    if version.lower() in RetrievalConstants.USELESS_VERSIONS:
        return RetrievalConstants.REASON_USELESS_VERSION
    return ""


def _keyword_query(discovery: Dict[str, Any]) -> Tuple[str, str]:
    """
    Builds one NVD keyword query from a product and version banner.

    The version is part of the query rather than a required substring of the advisory, because NVD
    writes ranges ("through 2.4.49") more often than the exact build string nmap printed.

    Returns:
        tuple: (query, product). The caller has already ruled out a skipped lookup.
    """
    product = _banner_name(discovery)
    version = _field(discovery, "version")
    product = product[:80]
    return f"{product} {version[:40]}", product


def _banner_name(discovery: Dict[str, Any]) -> str:
    """
    Returns the product name, or the service name when no product was reported.

    Interactive lookup reads a finding identity, which stores the nmap service name as
    `service` rather than `name`.

    Args:
        discovery (dict): A discovery payload or a finding identity.

    Returns:
        str: The name to search or to treat as generic.
    """
    return _field(discovery, "product") or _field(discovery, "name") or _field(discovery, "service")


def _field(discovery: Dict[str, Any], key: str) -> str:
    value = discovery.get(key)
    if value is None:
        return ""
    return str(value).strip()


def _fetch_nvd(fetch: Fetch, sleep, monotonic, params: Dict[str, Any]):
    """
    Runs one NVD query, retrying transport failures a bounded number of times.

    NVD is slow and drops connections often enough that a single timeout used to zero a
    service's lookup. Only a transport failure (fetch returns None) is retried; an HTTP
    status is an answer and is returned as-is. Each attempt takes an NVD quota slot first.

    Args:
        fetch: HTTP GET, or the test replacement. Returns (status, body) or None.
        sleep: Replacement for time.sleep.
        monotonic: Replacement for time.monotonic.
        params: Query parameters for the NVD endpoint.

    Returns:
        The fetch result, or None when every attempt failed in transport.
    """
    result = None
    for attempt in range(RetrievalConstants.NVD_MAX_ATTEMPTS):
        _await_nvd_slot(sleep, monotonic)
        result = fetch(NVD_URL, params, _nvd_headers())
        if result is not None:
            return result
        if attempt + 1 < RetrievalConstants.NVD_MAX_ATTEMPTS:
            sleep(RetrievalConstants.NVD_RETRY_DELAY * (attempt + 1))
    return result


def _nvd_by_id(cve_id: str, fetch: Fetch, sleep, monotonic) -> List[Dict[str, Any]]:
    key = ("nvd", cve_id)
    cached = _cached(key)
    if cached is not None:
        return cached
    if _source_disabled("nvd"):
        return []
    result = _fetch_nvd(fetch, sleep, monotonic, {"cveId": cve_id})
    return _accept("nvd", key, result, lambda body: _parse_nvd(body))


def cpe23(raw) -> Optional[str]:
    """
    Converts an nmap CPE to the CPE 2.3 form NVD accepts.

    nmap writes the URI form, `cpe:/a:vendor:product:version`. A string that is already
    CPE 2.3 is kept. Anything else is ignored.

    Args:
        raw: A CPE string, a list of CPE strings, or None.

    Returns:
        str: A 13-field CPE 2.3 name, or None when the value is not a usable CPE.
    """
    text = _cpe_choice(raw)
    if not text:
        return None
    if text.startswith("cpe:2.3:"):
        fields = text.split(":")
        if len(fields) < 5:
            return None
        fields = fields[:13]
        while len(fields) < 13:
            fields.append("*")
        return _usable_cpe23(fields)
    if text.startswith("cpe:/"):
        # Split before decoding. An encoded colon is part of a component, not a separator.
        fields = [_fs_component(field) for field in text[5:].split(":")]
        if len(fields) < 3:
            return None
        padded = fields[:7]
        while len(padded) < 7:
            padded.append("*")
        converted = ["cpe", "2.3"] + [field if field else "*" for field in padded] + ["*", "*", "*", "*"]
        return _usable_cpe23(converted)
    return None


def _fs_component(field: str) -> str:
    """
    Decodes one CPE URI component and escapes it for the formatted-string binding.

    Args:
        field (str): One URI component, possibly percent-encoded.

    Returns:
        str: The component as CPE 2.3 formatted text.
    """
    decoded = unquote(field)
    escaped = []
    for char in decoded:
        if char.isalnum() or char in "._-":
            escaped.append(char)
        else:
            escaped.append("\\" + char)
    return "".join(escaped)


def cpe_product(raw) -> str:
    """
    Returns the product component of a CPE.

    Args:
        raw: A CPE string, a list, or None.

    Returns:
        str: The product token, or '' when the CPE is unusable.
    """
    converted = cpe23(raw)
    if not converted:
        return ""
    return converted.split(":")[4]


def _cpe_choice(raw) -> str:
    """
    Picks one CPE from the value nmap or a finding stored.

    Args:
        raw: A string, a list of strings, or None.

    Returns:
        str: The chosen CPE, or ''.
    """
    if isinstance(raw, list):
        chosen = ""
        for item in raw:
            text = str(item or "").strip()
            if not text:
                continue
            if ":a:" in text or text.startswith("cpe:/a:"):
                return text
            if not chosen:
                chosen = text
        return chosen
    return str(raw or "").strip()


def _usable_cpe23(fields) -> Optional[str]:
    """
    Accepts a CPE whose part, vendor, and product are present.

    Args:
        fields (list): CPE 2.3 fields.

    Returns:
        str: The joined CPE, or None when it cannot be queried.
    """
    if len(fields) != 13 or fields[0] != "cpe" or fields[1] != "2.3":
        return None
    if fields[2] not in ("a", "o", "h"):
        return None
    if not fields[3] or fields[3] == "*" or not fields[4] or fields[4] == "*":
        return None
    return ":".join(fields)


def _cpe_has_version(cpe: str) -> bool:
    """
    Reports whether a CPE 2.3 name has a version NVD can match exactly.

    Args:
        cpe (str): A CPE 2.3 name.

    Returns:
        bool: True when the version field is a real version.
    """
    version = cpe.split(":")[5]
    return version not in ("", "*", "-")


def _cpe_with_version(cpe: str, version: str) -> str:
    """
    Replaces the version field of a CPE 2.3 name.

    Args:
        cpe (str): A CPE 2.3 name.
        version (str): The version field to store.

    Returns:
        str: The CPE with that version.
    """
    fields = cpe.split(":")
    fields[5] = version
    return ":".join(fields)


def _nvd_cpe(cpe: str, exact: bool, fetch: Fetch, sleep, monotonic) -> List[Dict[str, Any]]:
    """
    Queries NVD for CVEs that match one CPE.

    Args:
        cpe (str): A CPE 2.3 name.
        exact (bool): True to use `cpeName`, False to use `virtualMatchString`.
        fetch: HTTP GET.
        sleep: Sleep function.
        monotonic: Clock.

    Returns:
        list: NVD records for that CPE.
    """
    key = ("nvd-cpe", cpe, exact)
    cached = _cached(key)
    if cached is not None:
        return cached
    if _source_disabled("nvd"):
        return []
    params = {"resultsPerPage": RetrievalConstants.KEYWORD_RESULTS}
    if exact:
        # cpeName also returns CVEs where this CPE is only a prerequisite. isVulnerable
        # keeps the CVEs for which the scanned CPE is itself vulnerable.
        params["cpeName"] = cpe
        params["isVulnerable"] = ""
    else:
        params["virtualMatchString"] = cpe
    result = _fetch_nvd(fetch, sleep, monotonic, params)
    records = _accept("nvd", key, result, lambda body: _parse_nvd(body))
    for record in records:
        id_key = ("nvd", record["id"])
        if _cached(id_key) is None:
            _store(id_key, [record])
    return records


def _nvd_keyword(query: str, product: str, fetch: Fetch, sleep, monotonic) -> List[Dict[str, Any]]:
    key = ("nvd-kw", query)
    cached = _cached(key)
    if cached is not None:
        return cached
    if _source_disabled("nvd"):
        return []
    result = _fetch_nvd(fetch, sleep, monotonic,
                         {"keywordSearch": query, "resultsPerPage": RetrievalConstants.KEYWORD_RESULTS})
    records = _accept("nvd", key, result, lambda body: _parse_nvd(body, product))
    for record in records:
        # The keyword response already holds the NVD record, so a later id lookup must not pace
        # another request for the same CVE.
        id_key = ("nvd", record["id"])
        if _cached(id_key) is None:
            _store(id_key, [record])
    return records


def _osv(cve_id: str, fetch: Fetch) -> List[Dict[str, Any]]:
    key = ("osv", cve_id)
    cached = _cached(key)
    if cached is not None:
        return cached
    result = fetch(OSV_URL + quote(cve_id, safe="-"), None, {"User-Agent": "VulnMapAI"})
    return _accept("osv", key, result, lambda body: _parse_osv(body, cve_id))


def _ghsa(cve_id: str, fetch: Fetch) -> List[Dict[str, Any]]:
    key = ("ghsa", cve_id)
    cached = _cached(key)
    if cached is not None:
        return cached
    if _source_disabled("ghsa"):
        return []
    headers = {"User-Agent": "VulnMapAI", "Accept": "application/vnd.github+json"}
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    result = fetch(GHSA_URL, {"cve_id": cve_id}, headers)
    return _accept("ghsa", key, result, lambda body: _parse_ghsa(body, cve_id))


def _accept(source: str, key, result, parse) -> List[Dict[str, Any]]:
    if result is None:
        logger.error(f"{source} lookup failed for {key[1]}")
        return []
    status, body = result
    if status in (403, 429) and source in ("nvd", "ghsa"):
        _disable(source)
        return []
    if status == 404:
        _store(key, [])
        return []
    if status != 200:
        logger.error(f"{source} lookup for {key[1]} returned HTTP {status}")
        return []
    records = parse(body)
    _store(key, records)
    return records


def _cached(key):
    with _STATE.lock:
        if key in _STATE.cache:
            return _STATE.cache[key]
    return None


def _store(key, records: List[Dict[str, Any]]):
    with _STATE.lock:
        _STATE.cache[key] = records


def _source_disabled(source: str) -> bool:
    with _STATE.lock:
        return _STATE.nvd_disabled if source == "nvd" else _STATE.ghsa_disabled


def _disable(source: str):
    with _STATE.lock:
        if source == "nvd":
            if _STATE.nvd_disabled:
                return
            _STATE.nvd_disabled = True
        else:
            if _STATE.ghsa_disabled:
                return
            _STATE.ghsa_disabled = True
    logger.error(f"{source} returned a rate limit; further {source} lookups are skipped for this process.")


def _await_nvd_slot(sleep, monotonic):
    """
    Holds an NVD request until it fits the rolling quota (5 per 30 seconds, or 50 with a key).

    The slot is reserved before sleeping, so two callers cannot both decide the window is open.
    A burst up to the budget proceeds immediately; only the request that would exceed it waits.
    """
    with _STATE.lock:
        now = monotonic()
        window = RetrievalConstants.NVD_WINDOW_SECONDS
        budget = _nvd_budget()
        _STATE.nvd_times = [stamp for stamp in _STATE.nvd_times if now - stamp < window]
        delay = 0.0
        if len(_STATE.nvd_times) >= budget:
            delay = window - (now - _STATE.nvd_times[0])
            if delay < 0:
                delay = 0.0
        _STATE.nvd_times.append(now + delay)
    if delay > 0:
        sleep(delay)


def _nvd_budget() -> int:
    if os.getenv("NVD_API_KEY"):
        return RetrievalConstants.NVD_WINDOW_BUDGET_WITH_KEY
    return RetrievalConstants.NVD_WINDOW_BUDGET


def _nvd_headers() -> Dict[str, str]:
    headers = {"User-Agent": "VulnMapAI"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    return headers


def _http_get(url: str, params: Optional[Dict[str, Any]], headers: Dict[str, str]):
    try:
        response = httpx.get(url, params=params, headers=headers,
                             timeout=RetrievalConstants.REQUEST_TIMEOUT, follow_redirects=False)
    except httpx.HTTPError as error:
        logger.error(f"Advisory request to {url} failed: {error!r}")
        return None
    try:
        body = response.json()
    except ValueError:
        body = None
    return response.status_code, body


def _parse_nvd(body, product: str = None) -> List[Dict[str, Any]]:
    if not isinstance(body, dict) or not isinstance(body.get("vulnerabilities"), list):
        return []
    records = []
    for item in body["vulnerabilities"]:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "").upper()
        summary = _english_description(cve.get("descriptions"))
        record = _make_record(
            cve_id, "nvd", f"https://nvd.nist.gov/vuln/detail/{cve_id}", cve_id, summary,
            _reference_pairs(cve.get("references"), _nvd_label),
            score=_cvss_score(cve.get("metrics")),
            cwe=_cwe_ids(cve.get("weaknesses")),
        )
        if record is None:
            continue
        if product is not None and not _mentions_product(product, f"{record['title']} {record['summary']}"):
            continue
        records.append(record)
    return records


def _parse_osv(body, cve_id: str) -> List[Dict[str, Any]]:
    if not isinstance(body, dict):
        return []
    summary = _plain(body.get("details")) or _plain(body.get("summary"))
    record = _make_record(
        cve_id, "osv", f"https://osv.dev/vulnerability/{cve_id}",
        _plain(body.get("summary")) or cve_id, summary,
        _reference_pairs(body.get("references"), _osv_label),
    )
    return [record] if record else []


def _parse_ghsa(body, cve_id: str) -> List[Dict[str, Any]]:
    if not isinstance(body, list):
        return []
    records = []
    for item in body:
        if not isinstance(item, dict):
            continue
        if str(item.get("cve_id") or "").upper() != cve_id:
            continue
        ghsa_id = str(item.get("ghsa_id") or "")
        url = _http_url(item.get("html_url"))
        if url is None and _GHSA_ID.fullmatch(ghsa_id):
            url = f"https://github.com/advisories/{ghsa_id}"
        record = _make_record(
            cve_id, "ghsa", url, _plain(item.get("summary")) or cve_id,
            _plain(item.get("description")) or _plain(item.get("summary")),
            _reference_pairs(item.get("references"), lambda _ref: "reference"),
        )
        if record is not None:
            records.append(record)
    return records


def _english_description(descriptions) -> str:
    if not isinstance(descriptions, list):
        return ""
    fallback = ""
    for item in descriptions:
        if not isinstance(item, dict):
            continue
        text = _plain(item.get("value"))
        if not text:
            continue
        if str(item.get("lang") or "").lower() == "en":
            return text
        if not fallback:
            fallback = text
    return fallback


def _reference_pairs(references, label_for) -> List[Dict[str, str]]:
    if isinstance(references, str):
        references = [references]
    if not isinstance(references, list):
        return []
    pairs = []
    seen = set()
    for item in references:
        if isinstance(item, str):
            url = _http_url(item)
        elif isinstance(item, dict):
            url = _http_url(item.get("url"))
        else:
            continue
        if url is None or url in seen:
            continue
        seen.add(url)
        label = label_for(item) if isinstance(item, dict) else "reference"
        if label not in ("vendor", "reference"):
            label = "reference"
        pairs.append({"url": url, "label": label})
        if len(pairs) >= RetrievalConstants.MAX_REFERENCES:
            break
    return pairs


def _nvd_label(item: Dict[str, Any]) -> str:
    tags = item.get("tags") if isinstance(item, dict) else None
    if isinstance(tags, list) and any(str(tag) == "Vendor Advisory" for tag in tags):
        return "vendor"
    return "reference"


def _osv_label(item: Dict[str, Any]) -> str:
    if isinstance(item, dict) and str(item.get("type") or "").upper() == "ADVISORY":
        return "vendor"
    return "reference"


def _cvss_score(metrics) -> Dict[str, Any]:
    """
    Picks the newest CVSS score NVD sent for one CVE.

    NVD publishes one block per CVSS generation. The newest block that carries a base score wins,
    so a record reports the score the source actually sent and never a score we computed.

    Args:
        metrics: The NVD `metrics` object.

    Returns:
        dict: `score`, `vector`, and `severity` when they are usable, else an empty dict.
    """
    if not isinstance(metrics, dict):
        return {}
    for key in _CVSS_METRICS:
        entries = metrics.get(key)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            data = entry.get("cvssData") if isinstance(entry, dict) else None
            if not isinstance(data, dict):
                continue
            score = _cvss_number(data.get("baseScore"))
            if score is None:
                continue
            severity = data.get("baseSeverity") or (entry.get("baseSeverity") if isinstance(entry, dict) else None)
            return {
                "score": score,
                "vector": _plain(data.get("vectorString"), RetrievalConstants.MAX_VECTOR_CHARS),
                "severity": _plain(severity, 20).lower(),
            }
    return {}


def _cvss_number(value) -> Optional[float]:
    # bool is a subclass of int, and a score outside 0-10 is not a CVSS base score.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    score = float(value)
    if 0.0 <= score <= 10.0:
        return score
    return None


def _cwe_ids(weaknesses) -> List[str]:
    """
    Collects the CWE ids NVD assigned to one CVE.

    Args:
        weaknesses: The NVD `weaknesses` list.

    Returns:
        list: Up to RetrievalConstants.MAX_CWE_IDS ids such as 'CWE-22'.
    """
    if not isinstance(weaknesses, list):
        return []
    found = []
    seen = set()
    for weakness in weaknesses:
        descriptions = weakness.get("description") if isinstance(weakness, dict) else None
        if not isinstance(descriptions, list):
            continue
        for description in descriptions:
            value = description.get("value") if isinstance(description, dict) else None
            match = _CWE_ID.search(str(value or "").upper())
            if match is None or match.group(0) in seen:
                continue
            seen.add(match.group(0))
            found.append(match.group(0))
            if len(found) >= RetrievalConstants.MAX_CWE_IDS:
                return found
    return found


def _mentions_product(product: str, text: str) -> bool:
    tokens = [token for token in _PRODUCT_TOKEN.findall(product) if len(token) >= 5]
    if not tokens:
        tokens = [product.strip()]
    haystack = text.lower()
    return any(token.lower() in haystack for token in tokens if token)


def _make_record(record_id: str, source: str, url, title: str, summary: str,
                 references: List[Dict[str, str]], score: Dict[str, Any] = None,
                 cwe: List[str] = None) -> Optional[Dict[str, Any]]:
    return _sanitize_record({
        "id": record_id,
        "source": source,
        "url": url,
        "title": title,
        "summary": summary,
        "references": references,
        "score": score or {},
        "cwe": cwe or [],
    })


def _sanitize_record(item) -> Optional[Dict[str, Any]]:
    if not isinstance(item, dict):
        return None
    source = item.get("source")
    if source not in ("nvd", "osv", "ghsa"):
        return None
    record_id = _advisory_id(item.get("id"))
    url = _http_url(item.get("url"))
    if record_id is None or url is None:
        return None
    references = []
    raw_refs = item.get("references")
    if isinstance(raw_refs, list):
        for ref in raw_refs:
            if not isinstance(ref, dict):
                continue
            ref_url = _http_url(ref.get("url"))
            if ref_url is None:
                continue
            label = ref.get("label")
            references.append({"url": ref_url, "label": label if label in ("vendor", "reference") else "reference"})
            if len(references) >= RetrievalConstants.MAX_REFERENCES:
                break
    return {
        "id": record_id,
        "source": source,
        "url": url,
        "title": _plain(item.get("title"), RetrievalConstants.MAX_TITLE_CHARS) or record_id,
        "summary": _plain(item.get("summary"), RetrievalConstants.MAX_SUMMARY_CHARS),
        "references": references,
        "score": _sanitize_score(item.get("score")),
        "cwe": _sanitize_cwe(item.get("cwe")),
    }


def _sanitize_score(raw) -> Dict[str, Any]:
    """
    Keeps a stored CVSS block only when it still looks like one.

    Reports are re-read from disk, so a hand-edited score must not reach the page as a number the
    template would sort or print as a severity.

    Args:
        raw: The stored `score` value.

    Returns:
        dict: `score`, `vector`, and `severity`, or an empty dict.
    """
    if not isinstance(raw, dict):
        return {}
    score = _cvss_number(raw.get("score"))
    if score is None:
        return {}
    severity = _plain(raw.get("severity"), 20).lower()
    if severity not in _SEVERITIES:
        severity = ""
    return {
        "score": score,
        "vector": _plain(raw.get("vector"), RetrievalConstants.MAX_VECTOR_CHARS),
        "severity": severity,
    }


def _sanitize_cwe(raw) -> List[str]:
    if not isinstance(raw, list):
        return []
    kept = []
    for item in raw:
        match = _CWE_ID.fullmatch(_plain(item, 20).upper())
        if match is None or match.group(0) in kept:
            continue
        kept.append(match.group(0))
        if len(kept) >= RetrievalConstants.MAX_CWE_IDS:
            break
    return kept


def _advisory_id(value) -> Optional[str]:
    text = _plain(value, 40)
    if _CVE_ID.fullmatch(text):
        return text.upper()
    if _GHSA_ID.fullmatch(text):
        return text.upper()
    return None


def _http_url(value) -> Optional[str]:
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate or any(ord(char) < 32 for char in candidate):
        return None
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return candidate


def _plain(value, limit: int = None) -> str:
    if not isinstance(value, str):
        return ""
    kept = []
    for char in value:
        if char in ("\n", "\t") or ord(char) >= 32:
            kept.append(char)
    text = " ".join("".join(kept).split())
    if limit is not None and len(text) > limit:
        return text[:limit].rstrip() + "..."
    return text
