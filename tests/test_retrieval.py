import json
import time

import pytest

from advising.finding import Finding, HostAdvisories
from advising.llm import Advisor, LLMClient, LLMRequestError
from advising.retrieval import (
    AdvisoryLookup,
    clear_retrieval_state,
    cpe23,
    extract_cve_ids,
    format_evidence,
    lookup_advisories,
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
            "metrics": {
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "baseScore": 7.5,
                        "baseSeverity": "HIGH",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    },
                }],
            },
            "weaknesses": [{
                "source": "nvd@nist.gov",
                "type": "Primary",
                "description": [{"lang": "en", "value": "CWE-22"}],
            }],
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
    assert by_source["nvd"]["score"] == {
        "score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "severity": "high"}
    assert by_source["nvd"]["cwe"] == ["CWE-22"]
    assert by_source["osv"]["score"] == {} and by_source["osv"]["cwe"] == []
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


def test_prepare_report_gives_the_same_records_to_both_prompts_and_the_run(monkeypatch):
    monkeypatch.setenv("LLM_URL", "http://llm.invalid/v1/chat/completions")
    monkeypatch.setenv("LLM_KEY", "test-key")
    record = {"id": CVE, "source": "osv", "url": OSV_URL, "title": "Apache path traversal",
              "summary": "Apache HTTP Server 2.4.49.", "references": [{"url": VENDOR_URL, "label": "vendor"}],
              "score": {}, "cwe": []}
    seen = {}

    def fake_lookup(payload):
        seen["payload"] = payload
        return AdvisoryLookup([record])

    sent = []

    def fake_complete(self, messages):
        sent.append(messages[1]["content"])
        return "Vulnerability: CVE-2021-41773"

    monkeypatch.setattr("advising.llm.lookup_advisories", fake_lookup)
    monkeypatch.setattr(LLMClient, "complete", fake_complete)

    raw = json.dumps({"host": "10.0.0.1", "port": 80, "name": "http", "product": "Apache httpd",
                      "version": "2.4.49", "script": {"http-vuln": CVE}})
    advisor = Advisor(raw, "Apache httpd 2.4.49", interactive=False)
    report = advisor.prepare_report()

    assert seen["payload"] == raw
    assert report["full_discovery_result"]["http-vuln"] == CVE
    assert "script" not in report["full_discovery_result"]
    assert len(sent) == 2
    assert all(OSV_URL in content for content in sent)
    assert report["finding"]["identity"] == {
        "host": "10.0.0.1", "port": 80, "protocol": "tcp",
        "product": "Apache httpd", "version": "2.4.49", "service": "http", "script": {"http-vuln": CVE},
        "cpe": "",
    }
    assert report["finding"]["advisory_ids"] == [CVE]
    assert report["finding"]["status"] == "ranked"
    assert report["finding"]["proof_of_concept"] is None
    # The records themselves belong in run.json, once per host, not in this service file.
    assert "evidence" not in report
    assert advisor.advisories.records() == [{**record, "ports": [80]}]


def test_prepare_report_keeps_the_records_when_the_model_call_fails(monkeypatch):
    monkeypatch.setenv("LLM_URL", "http://llm.invalid/v1/chat/completions")
    monkeypatch.setenv("LLM_KEY", "test-key")
    record = {"id": CVE, "source": "nvd", "url": NVD_URL, "title": CVE, "summary": "Apache.",
              "references": [], "score": {}, "cwe": []}

    monkeypatch.setattr("advising.llm.lookup_advisories", lambda payload: AdvisoryLookup([record]))

    def fail(self, messages):
        raise LLMRequestError("connection refused")

    monkeypatch.setattr(LLMClient, "complete", fail)

    advisor = Advisor(json.dumps({"host": "10.0.0.1", "port": 443}), "Apache", interactive=False)
    report = advisor.prepare_report()

    assert report["finding"]["advisory_ids"] == [CVE]
    assert advisor.advisories.records() == [{**record, "ports": [443]}]
    from constants import AdvisorConstants
    assert report["advise"] == AdvisorConstants.LLM_REQUEST_FAILED
    assert report["discoveries"] == AdvisorConstants.LLM_REQUEST_FAILED


def test_an_empty_lookup_is_the_word_none_in_both_prompts_and_records_why(monkeypatch):
    monkeypatch.setenv("LLM_URL", "http://llm.invalid/v1/chat/completions")
    monkeypatch.setenv("LLM_KEY", "test-key")
    sent = []

    monkeypatch.setattr("advising.llm.lookup_advisories",
                        lambda payload: AdvisoryLookup([], RetrievalConstants.REASON_GENERIC_SERVICE))
    monkeypatch.setattr(LLMClient, "complete", lambda self, messages: sent.append(messages[1]["content"]) or "ok")

    report = Advisor(json.dumps({"host": "10.0.0.1"}), "unknown", interactive=False).prepare_report()

    assert report["finding"]["advisory_ids"] == []
    assert all("\nnone" in content or content.endswith("none") for content in sent)
    assert report["finding"]["advisory_reason"] == RetrievalConstants.REASON_GENERIC_SERVICE


# --- why a lookup produced nothing ---------------------------------------------------------------

def test_a_skipped_lookup_reports_the_reason_without_a_request():
    def fetch(url, params, headers):
        raise AssertionError("a skipped lookup must not make a request")

    cases = [
        ({"host": "10.0.0.1"}, RetrievalConstants.REASON_NO_PRODUCT),
        ({"name": "ssh", "version": "8.2"}, RetrievalConstants.REASON_GENERIC_SERVICE),
        ({"product": "OpenSSH", "version": "-"}, RetrievalConstants.REASON_USELESS_VERSION),
    ]
    for payload, expected in cases:
        lookup = lookup_advisories(payload, fetch=fetch)
        assert lookup.records == []
        assert lookup.reason == expected


def test_an_nmap_cpe_uri_becomes_cpe_23():
    assert cpe23("cpe:/a:apache:http_server:2.4.49") == (
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    )
    assert cpe23("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") == (
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    )
    assert cpe23("not-a-cpe") is None
    assert cpe23("cpe:/a:nsclient:nsclient%2b%2b:0.5.2") == (
        "cpe:2.3:a:nsclient:nsclient\\+\\+:0.5.2:*:*:*:*:*:*:*"
    )
    assert cpe23("cpe:/a:vendor:prod%3auct:1.0") == (
        "cpe:2.3:a:vendor:prod\\:uct:1.0:*:*:*:*:*:*:*"
    )


def test_a_versioned_cpe_is_queried_by_cpe_name():
    calls = []

    def fetch(url, params, headers):
        calls.append(params or {})
        if "nvd.nist.gov" in url:
            assert params["cpeName"] == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
            assert "isVulnerable" in params
            assert "keywordSearch" not in params
            return 200, nvd_payload(CVE)
        return 404, None

    lookup = lookup_advisories({
        "name": "http",
        "product": "Apache httpd",
        "version": "2.4.49",
        "cpe": "cpe:/a:apache:http_server:2.4.49",
    }, fetch=fetch)

    assert [record["id"] for record in lookup.records] == [CVE]
    assert lookup.match == ""
    assert all("keywordSearch" not in call for call in calls)


def test_a_versionless_cpe_uses_a_virtual_match_and_says_so():
    def fetch(url, params, headers):
        if "nvd.nist.gov" in url:
            assert params["virtualMatchString"] == "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
            assert "cpeName" not in params
            return 200, nvd_payload(CVE)
        return 404, None

    lookup = lookup_advisories({
        "name": "http",
        "cpe": "cpe:/a:apache:http_server",
    }, fetch=fetch)

    assert [record["id"] for record in lookup.records] == [CVE]
    assert lookup.match == RetrievalConstants.MATCH_VERSIONLESS_CPE
    assert lookup.reason == ""


def test_a_cpe_miss_falls_back_to_keyword_search():
    calls = []

    def fetch(url, params, headers):
        calls.append(params or {})
        if "nvd.nist.gov" in url and "cpeName" in (params or {}):
            return 200, {"vulnerabilities": []}
        if "nvd.nist.gov" in url:
            assert params["keywordSearch"] == "Apache httpd 2.4.49"
            return 200, nvd_payload(CVE, "Apache HTTP Server 2.4.49 path traversal")
        return 404, None

    lookup = lookup_advisories({
        "product": "Apache httpd",
        "version": "2.4.49",
        "cpe": "cpe:/a:apache:http_server:2.4.49",
    }, fetch=fetch)

    assert [record["id"] for record in lookup.records] == [CVE]
    assert any("cpeName" in call for call in calls)
    assert any(call.get("keywordSearch") == "Apache httpd 2.4.49" for call in calls)


def test_a_generic_name_with_a_cpe_is_looked_up():
    def fetch(url, params, headers):
        if "nvd.nist.gov" in url:
            assert "cpeName" in params
            return 200, nvd_payload(CVE)
        return 404, None

    lookup = lookup_advisories({
        "name": "http",
        "version": "2.4.49",
        "cpe": "cpe:/a:apache:http_server:2.4.49",
    }, fetch=fetch)

    assert [record["id"] for record in lookup.records] == [CVE]


def test_a_cve_id_still_skips_cpe_and_keyword_search():
    calls = []

    def fetch(url, params, headers):
        calls.append(params or {})
        if "nvd.nist.gov" in url:
            return 200, nvd_payload(params["cveId"])
        return 404, None

    lookup_advisories({
        "script": CVE,
        "cpe": "cpe:/a:apache:http_server:2.4.49",
        "product": "Apache httpd",
        "version": "2.4.49",
    }, fetch=fetch)

    assert all("cpeName" not in call and "virtualMatchString" not in call and "keywordSearch" not in call
               for call in calls)
    assert any(call.get("cveId") == CVE for call in calls)


def test_a_lookup_that_ran_and_found_nothing_says_so():
    def fetch(url, params, headers):
        return 404, None

    lookup = lookup_advisories({"product": "Apache httpd", "version": "2.4.49"}, fetch=fetch)

    assert lookup.records == []
    assert lookup.reason == RetrievalConstants.REASON_NONE_FOUND


def test_a_rate_limited_source_is_reported_as_the_reason():
    def fetch(url, params, headers):
        return 429, None

    lookup = lookup_advisories({"product": "Apache httpd", "version": "2.4.49"}, fetch=fetch)

    assert lookup.records == []
    assert lookup.reason == RetrievalConstants.REASON_SOURCE_LIMITED


def test_a_crash_in_retrieval_is_reported_as_failed():
    def fetch(url, params, headers):
        raise RuntimeError("bug")

    lookup = lookup_advisories({"product": "Apache httpd", "version": "2.4.49"}, fetch=fetch)

    assert lookup.records == []
    assert lookup.reason == RetrievalConstants.REASON_FAILED


# --- CVSS and CWE ---------------------------------------------------------------------------------

def test_newest_cvss_generation_wins_and_older_ones_are_ignored():
    vulnerability = nvd_vulnerability(CVE, "Apache")
    vulnerability["cve"]["metrics"] = {
        "cvssMetricV2": [{"cvssData": {"baseScore": 5.0, "vectorString": "AV:N/AC:L"}}],
        "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL",
                                        "vectorString": "CVSS:3.1/AV:N"}}],
    }

    def fetch(url, params, headers):
        if "nvd.nist.gov" in url:
            return 200, {"vulnerabilities": [vulnerability]}
        return 404, None

    records = retrieve_evidence({"script": CVE}, fetch=fetch)

    assert records[0]["score"] == {"score": 9.8, "vector": "CVSS:3.1/AV:N", "severity": "critical"}


def test_a_cve_without_metrics_has_no_score_rather_than_a_guess():
    vulnerability = nvd_vulnerability(CVE, "Apache")
    vulnerability["cve"].pop("metrics")
    vulnerability["cve"].pop("weaknesses")

    def fetch(url, params, headers):
        if "nvd.nist.gov" in url:
            return 200, {"vulnerabilities": [vulnerability]}
        return 404, None

    records = retrieve_evidence({"script": CVE}, fetch=fetch)

    assert records[0]["score"] == {}
    assert records[0]["cwe"] == []


def test_an_out_of_range_or_non_numeric_score_is_dropped():
    def fetch(url, params, headers):
        if "nvd.nist.gov" in url:
            return 200, {"vulnerabilities": [{
                "cve": {
                    "id": CVE,
                    "descriptions": [{"lang": "en", "value": "Apache"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": "high"}}]},
                    "weaknesses": [{"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]}],
                },
            }]}
        return 404, None

    records = retrieve_evidence({"script": CVE}, fetch=fetch)

    assert records[0]["score"] == {}
    assert records[0]["cwe"] == []


def test_stored_scores_are_sanitized_on_read():
    cleaned = sanitize_evidence([
        {"id": CVE, "source": "nvd", "url": NVD_URL, "title": CVE, "summary": "x", "references": [],
         "score": {"score": 12, "vector": "v", "severity": "catastrophic"},
         "cwe": ["CWE-22", "not a cwe", "CWE-22", "CWE-79"]},
    ])

    assert cleaned[0]["score"] == {}
    assert cleaned[0]["cwe"] == ["CWE-22", "CWE-79"]


def test_evidence_text_names_the_score_and_the_weakness():
    text = format_evidence([{
        "id": CVE, "source": "nvd", "url": NVD_URL, "title": CVE, "summary": "Apache",
        "references": [], "score": {"score": 7.5, "vector": "CVSS:3.1/AV:N", "severity": "high"},
        "cwe": ["CWE-22"],
    }])

    assert "CVSS 7.5 high" in text
    assert "CWE-22" in text


# --- NVD transport retry --------------------------------------------------------------------------------
# A single NVD timeout must not zero the lookup: the CPE query is retried a bounded number of
# times, still paced through the NVD slot waiter.

def _cpe_payload():
    return {
        "name": "http", "product": "Apache httpd", "version": "2.4.49",
        "cpe": "cpe:/a:apache:http_server:2.4.49",
    }


def test_nvd_cpe_query_retries_after_a_transport_failure():
    attempts = []

    def fetch(url, params, headers):
        if "nvd.nist.gov" in url and (params or {}).get("cpeName"):
            attempts.append(params)
            return None if len(attempts) == 1 else (200, nvd_payload(CVE))
        if "nvd.nist.gov" in url:
            return (200, {"vulnerabilities": []})
        return (404, None)

    result = lookup_advisories(
        _cpe_payload(), fetch=fetch, sleep=lambda _seconds: None, monotonic=time.monotonic)

    assert [record["id"] for record in result.records] == [CVE]
    assert len(attempts) == 2


def test_nvd_cpe_query_gives_up_after_the_bounded_retries():
    attempts = []

    def fetch(url, params, headers):
        if "nvd.nist.gov" in url and (params or {}).get("cpeName"):
            attempts.append(params)
            return None
        if "nvd.nist.gov" in url:
            return None
        return (404, None)

    result = lookup_advisories(
        _cpe_payload(), fetch=fetch, sleep=lambda _seconds: None, monotonic=time.monotonic)

    assert result.records == []
    assert len(attempts) == RetrievalConstants.NVD_MAX_ATTEMPTS


# --- one record per CVE -----------------------------------------------------------------------------------
# The same CVE returned by NVD and OSV is one advisory, not two. The finding lists its id once,
# and the per-host store keeps one record (the scored one when sources disagree).

def test_finding_advisory_ids_are_not_duplicated_across_sources():
    finding = Finding(
        host="10.0.0.5", port=80,
        advisories=[{"id": CVE}, {"id": CVE}, {"id": "CVE-2020-0001"}],
    )

    assert finding.advisory_ids == [CVE, "CVE-2020-0001"]


def test_host_advisories_store_one_record_per_cve_preferring_the_scored_one():
    store = HostAdvisories("10.0.0.5")
    store.add(80, [{"id": CVE, "source": "osv", "score": {}}])
    store.add(443, [{"id": CVE, "source": "nvd", "score": {"score": 7.5, "severity": "high"}}])

    records = store.records()

    assert len(records) == 1
    assert records[0]["ports"] == [80, 443]
    assert records[0]["score"] == {"score": 7.5, "severity": "high"}
