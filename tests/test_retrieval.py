import json

import pytest

from advising.llm import Advisor, LLMClient, LLMRequestError
from advising.retrieval import (
    clear_retrieval_state,
    extract_cve_ids,
    format_evidence,
    retrieve_evidence,
    sanitize_evidence,
)
from constants import RetrievalConstants


CVE = "CVE-2021-41773"
OSV_URL = f"https://osv.dev/vulnerability/{CVE}"
NVD_URL = f"https://nvd.nist.gov/vuln/detail/{CVE}"
GHSA_URL = "https://github.com/advisories/GHSA-29h7-gr57-5f8r"
VENDOR_URL = "https://httpd.apache.org/security/vulnerabilities_24.html"


@pytest.fixture(autouse=True)
def isolated_retrieval(monkeypatch):
    """Keep one test's cache, backoff, and keys from changing the next test's quota."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    clear_retrieval_state()
    yield
    clear_retrieval_state()


def nvd_vulnerability(cve_id, summary):
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [
                {"lang": "es", "value": "otro"},
                {"lang": "en", "value": summary},
            ],
            "references": [
                {"url": VENDOR_URL, "tags": ["Vendor Advisory"]},
                {"url": "javascript:alert(1)", "tags": ["Vendor Advisory"]},
                {"url": "ftp://example.com/secret", "tags": ["Vendor Advisory"]},
                {"url": "http://www.openwall.com/lists/oss-security/2021/10/05/2", "tags": ["Mailing List"]},
            ],
        }
    }


def nvd_payload(cve_id, summary="Apache HTTP Server 2.4.49 path traversal"):
    return {"vulnerabilities": [nvd_vulnerability(cve_id, summary)]}


def osv_payload(details="A flaw was found in Apache HTTP Server 2.4.49."):
    return {
        "id": CVE,
        "summary": "Apache path traversal",
        "details": details,
        "references": [
            {"type": "ADVISORY", "url": "https://www.openwall.com/lists/oss-security/2021/10/05/2"},
            {"type": "WEB", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
            {"type": "ADVISORY", "url": "javascript:alert(1)"},
        ],
    }


def ghsa_payload():
    return [{
        "ghsa_id": "GHSA-29h7-gr57-5f8r",
        "cve_id": CVE,
        "summary": "Path traversal in Apache",
        "description": "Apache HTTP Server 2.4.49 is vulnerable.",
        "html_url": GHSA_URL,
        "references": [VENDOR_URL, "not a url"],
    }]


def sources_for(cve_id, nvd_summary=None):
    """A fetch() that answers NVD, OSV, and GHSA for one CVE and records the calls."""
    calls = []

    def fetch(url, params, headers):
        calls.append({"url": url, "params": params, "headers": headers})
        if "nvd.nist.gov" in url:
            return 200, nvd_payload(params.get("cveId") or cve_id, nvd_summary or "Apache HTTP Server 2.4.49")
        if "osv.dev" in url:
            return 200, osv_payload()
        if "api.github.com" in url:
            return 200, ghsa_payload() if (params or {}).get("cve_id") == CVE else []
        raise AssertionError(url)

    return calls, fetch


def test_cve_ids_are_normalized_deduped_and_capped():
    payload = {"script": "see cve-2021-41773, CVE-2021-41773, CVE-2020-0001, CVE-2020-0002, CVE-2020-0003"}

    assert extract_cve_ids(payload) == ["CVE-2021-41773", "CVE-2020-0001", "CVE-2020-0002"]
    assert extract_cve_ids("not json but CVE-2020-1234 is here") == ["CVE-2020-1234"]
    assert extract_cve_ids("XCVE-2020-1234") == []


def test_nothing_to_look_up_makes_no_request():
    def fetch(url, params, headers):
        raise AssertionError("no advisory call was warranted")

    assert retrieve_evidence({"host": "10.0.0.1"}, fetch=fetch) == []
    assert retrieve_evidence({"name": "ssh", "version": "8.2"}, fetch=fetch) == []
    assert retrieve_evidence({"product": "OpenSSH", "version": "-"}, fetch=fetch) == []


def test_cve_id_lookup_keeps_http_references_and_labels_vendor_advisories():
    calls, fetch = sources_for(CVE)

    records = retrieve_evidence({"script": {"http-vuln": f"affected by {CVE}"}}, fetch=fetch)
    by_source = {record["source"]: record for record in records}

    assert set(by_source) == {"nvd", "osv", "ghsa"}
    assert by_source["nvd"]["url"] == NVD_URL
    assert by_source["nvd"]["summary"].startswith("Apache HTTP Server")
    assert {"url": VENDOR_URL, "label": "vendor"} in by_source["nvd"]["references"]
    assert all(ref["url"].startswith("http") for record in records for ref in record["references"])
    assert by_source["osv"]["url"] == OSV_URL
    assert by_source["osv"]["title"] == "Apache path traversal"
    assert {"url": "https://www.openwall.com/lists/oss-security/2021/10/05/2", "label": "vendor"} in (
        by_source["osv"]["references"])
    assert by_source["ghsa"]["url"] == GHSA_URL
    assert {"url": VENDOR_URL, "label": "reference"} in by_source["ghsa"]["references"]
    assert "javascript:" not in json.dumps(records)
    assert all("apiKey" not in call["headers"] and "Authorization" not in call["headers"] for call in calls)


def test_long_advisory_text_is_capped():
    def fetch(url, params, headers):
        if "osv.dev" in url:
            return 200, osv_payload(details="A" * 800)
        return 404, None

    records = retrieve_evidence({"script": CVE}, fetch=fetch)

    assert records[0]["source"] == "osv"
    assert records[0]["summary"].endswith("...")
    assert len(records[0]["summary"]) == RetrievalConstants.MAX_SUMMARY_CHARS + len("...")


def test_optional_keys_are_sent_only_when_set(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "nvd-secret")
    monkeypatch.setenv("GITHUB_TOKEN", "gh-secret")
    calls, fetch = sources_for(CVE)

    retrieve_evidence({"script": CVE}, fetch=fetch)

    nvd = next(call for call in calls if "nvd.nist.gov" in call["url"])
    ghsa = next(call for call in calls if "api.github.com" in call["url"])
    assert nvd["headers"]["apiKey"] == "nvd-secret"
    assert ghsa["headers"]["Authorization"] == "Bearer gh-secret"


def _cve_ids(count):
    return " ".join(f"CVE-2024-{index:04d}" for index in range(1, count + 1))


def test_nvd_requests_wait_only_once_the_public_window_is_full(monkeypatch):
    monkeypatch.setattr(RetrievalConstants, "MAX_CVE_IDS", 6)
    clock = {"now": 100.0}
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        clock["now"] += seconds

    def fetch(url, params, headers):
        if "nvd.nist.gov" in url:
            return 200, nvd_payload(params["cveId"], "Apache")
        return 404, None

    retrieve_evidence({"script": _cve_ids(6)}, fetch=fetch, sleep=sleep, monotonic=lambda: clock["now"])

    # Five requests fit in the window. The sixth waits until the oldest one ages out.
    assert slept == [RetrievalConstants.NVD_WINDOW_SECONDS]


def test_an_nvd_key_raises_the_budget_so_a_short_burst_does_not_wait(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "nvd-secret")
    monkeypatch.setattr(RetrievalConstants, "MAX_CVE_IDS", 6)
    slept = []

    def fetch(url, params, headers):
        if "nvd.nist.gov" in url:
            return 200, nvd_payload(params["cveId"])
        return 404, None

    retrieve_evidence({"script": _cve_ids(6)}, fetch=fetch, sleep=lambda seconds: slept.append(seconds),
                      monotonic=lambda: 0.0)

    assert slept == []


def test_a_cached_cve_is_not_fetched_or_paced_again():
    calls, fetch = sources_for(CVE)
    clock = {"now": 0.0}
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        clock["now"] += seconds

    kwargs = {"fetch": fetch, "sleep": sleep, "monotonic": lambda: clock["now"]}
    first = retrieve_evidence({"script": CVE}, **kwargs)
    second = retrieve_evidence({"script": CVE}, **kwargs)

    assert second == first
    assert len(calls) == 3  # one NVD, one OSV, one GHSA
    assert slept == []


def test_a_transport_failure_is_retried_and_a_rate_limit_is_not():
    attempts = {"osv": 0, "nvd": 0, "ghsa": 0}

    def fetch(url, params, headers):
        if "osv.dev" in url:
            attempts["osv"] += 1
            if attempts["osv"] == 1:
                return None
            return 200, osv_payload()
        if "nvd.nist.gov" in url:
            attempts["nvd"] += 1
            if attempts["nvd"] == 1:
                return 500, None
            return 200, nvd_payload(params["cveId"])
        attempts["ghsa"] += 1
        return 403, None

    no_wait = {"sleep": lambda _seconds: None, "monotonic": lambda: 0.0}
    first = retrieve_evidence({"script": CVE}, fetch=fetch, **no_wait)
    assert first == []
    assert attempts == {"osv": 1, "nvd": 1, "ghsa": 1}

    second = retrieve_evidence({"script": "CVE-2020-1234"}, fetch=fetch, **no_wait)

    assert any(record["source"] == "nvd" for record in second)
    assert any(record["source"] == "osv" for record in second)
    assert all(record["source"] != "ghsa" for record in second)
    assert attempts["ghsa"] == 1
    assert attempts["nvd"] == 2
    assert attempts["osv"] == 2


def test_keyword_search_is_used_only_when_the_scan_has_no_cve_id():
    def fetch(url, params, headers):
        if "nvd.nist.gov" not in url:
            return 404, None
        assert params["keywordSearch"] == "Apache httpd 2.4.49p1"
        kept = nvd_vulnerability(CVE, "Apache HTTP Server versions through 2.4.49 are affected.")
        dropped = nvd_vulnerability("CVE-2014-0160", "OpenSSL buffer overflow.")
        return 200, {"vulnerabilities": [kept, dropped]}

    records = retrieve_evidence(
        {"name": "http", "product": "Apache httpd", "version": "2.4.49p1"}, fetch=fetch)

    assert [record["id"] for record in records] == [CVE]
    assert records[0]["source"] == "nvd"
    # The scanned build suffix is not required to appear verbatim; NVD usually writes a range.
    assert "2.4.49p1" not in records[0]["summary"]


def test_an_existing_cve_id_does_not_also_keyword_search():
    calls, fetch = sources_for(CVE)

    retrieve_evidence({"product": "Apache httpd", "version": "2.4.49", "script": CVE}, fetch=fetch)

    assert all("keywordSearch" not in (call["params"] or {}) for call in calls)
    assert any((call["params"] or {}).get("cveId") == CVE for call in calls)


def test_records_are_capped():
    def fetch(url, params, headers):
        if "nvd.nist.gov" in url:
            return 200, nvd_payload(params["cveId"], "Apache")
        if "osv.dev" in url:
            cve_id = url.rstrip("/").split("/")[-1]
            return 200, {"id": cve_id, "summary": cve_id, "details": "Apache detail"}
        cve_id = (params or {}).get("cve_id")
        return 200, [{
            "ghsa_id": "GHSA-29h7-gr57-5f8r",
            "cve_id": cve_id,
            "summary": cve_id,
            "description": "Apache detail",
            "html_url": f"https://github.com/advisories/{cve_id}",
        }]

    records = retrieve_evidence(
        {"script": "CVE-2021-41773 CVE-2021-41774 CVE-2021-42013"},
        fetch=fetch, sleep=lambda _seconds: None, monotonic=lambda: 0.0)

    assert len(records) == RetrievalConstants.MAX_RECORDS


def test_non_http_evidence_from_a_report_file_is_dropped():
    cleaned = sanitize_evidence([
        {"id": CVE, "source": "osv", "url": "javascript:alert(1)", "title": "x", "summary": "y",
         "references": []},
        {"id": CVE, "source": "osv", "url": OSV_URL, "title": "Apache", "summary": "<script>alert(1)</script>",
         "references": [{"url": "javascript:alert(2)", "label": "vendor"},
                        {"url": VENDOR_URL, "label": "nope"}]},
    ])

    assert len(cleaned) == 1
    assert cleaned[0]["summary"] == "<script>alert(1)</script>"
    assert cleaned[0]["references"] == [{"url": VENDOR_URL, "label": "reference"}]
    assert format_evidence([]) == "none"
    assert "untrusted data" in format_evidence(cleaned)
    assert OSV_URL in format_evidence(cleaned)


def test_prepare_report_stores_evidence_and_gives_the_same_text_to_both_prompts(monkeypatch):
    monkeypatch.setenv("LLM_URL", "http://llm.invalid/v1/chat/completions")
    monkeypatch.setenv("LLM_KEY", "test-key")
    record = {"id": CVE, "source": "osv", "url": OSV_URL, "title": "Apache path traversal",
              "summary": "Apache HTTP Server 2.4.49.", "references": [{"url": VENDOR_URL, "label": "vendor"}]}
    seen = {}

    def fake_retrieve(payload):
        seen["payload"] = payload
        return [record]

    sent = []

    def fake_complete(self, messages):
        sent.append(messages[1]["content"])
        return "Vulnerability: CVE-2021-41773"

    monkeypatch.setattr("advising.llm.retrieve_evidence", fake_retrieve)
    monkeypatch.setattr(LLMClient, "complete", fake_complete)

    raw = json.dumps({"host": "10.0.0.1", "port": 80, "script": {"http-vuln": CVE}})
    report = Advisor(raw, "Apache httpd 2.4.49", ["unix/http/cve_2021_41773"], interactive=False).prepare_report()

    assert seen["payload"] == raw
    assert report["evidence"] == [record]
    assert report["full_discovery_result"]["http-vuln"] == CVE
    assert "script" not in report["full_discovery_result"]
    assert len(sent) == 2
    assert all(OSV_URL in content for content in sent)


def test_prepare_report_keeps_evidence_when_the_model_call_fails(monkeypatch):
    monkeypatch.setenv("LLM_URL", "http://llm.invalid/v1/chat/completions")
    monkeypatch.setenv("LLM_KEY", "test-key")
    record = {"id": CVE, "source": "nvd", "url": NVD_URL, "title": CVE, "summary": "Apache.", "references": []}

    monkeypatch.setattr("advising.llm.retrieve_evidence", lambda payload: [record])

    def fail(self, messages):
        raise LLMRequestError("connection refused")

    monkeypatch.setattr(LLMClient, "complete", fail)

    report = Advisor(json.dumps({"script": {"http-vuln": CVE}}), "Apache", [],
                     interactive=False).prepare_report()

    assert report["evidence"] == [record]
    from constants import AdvisorConstants
    assert report["advise"] == AdvisorConstants.LLM_REQUEST_FAILED
    assert report["discoveries"] == AdvisorConstants.LLM_REQUEST_FAILED


def test_an_empty_lookup_is_the_word_none_in_both_prompts(monkeypatch):
    monkeypatch.setenv("LLM_URL", "http://llm.invalid/v1/chat/completions")
    monkeypatch.setenv("LLM_KEY", "test-key")
    sent = []

    monkeypatch.setattr("advising.llm.retrieve_evidence", lambda payload: [])
    monkeypatch.setattr(LLMClient, "complete", lambda self, messages: sent.append(messages[1]["content"]) or "ok")

    report = Advisor(json.dumps({"host": "10.0.0.1"}), "unknown", [], interactive=False).prepare_report()

    assert report["evidence"] == []
    assert all("\nnone" in content or content.endswith("none") for content in sent)
