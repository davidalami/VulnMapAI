import json

import pytest

import advising.qa as qa
import webapp.app as webapp

REPORT = {
    "title": "Apache httpd 2.4.49",
    "exploits": ["unix/http/cve_2021_41773 [version-confirmed]"],
    "discoveries": "Apache 2.4.49 with path traversal.",
    "advise": "Vulnerability: CVE-2021-41773",
    "full_discovery_result": {"host": "10.0.0.1", "port": 80},
}

RUN_ID = "20260101T000000000000Z"


def report_url(name):
    """Builds the viewer URL for one service file in the fixture run."""
    return f"/run/{RUN_ID}/{name}"


@pytest.fixture
def client(tmp_path):
    """A Flask test client whose report folder holds one run with a modern and a legacy report."""
    run = tmp_path / RUN_ID
    run.mkdir()
    (run / "run.json").write_text(json.dumps({
        "targets": ["10.0.0.0/24"],
        "start": "2026-01-01T00:00:00+00:00",
        "finish": "2026-01-01T00:01:00+00:00",
        "status": "completed",
    }))
    (run / "svc.json").write_text(json.dumps(REPORT))
    (run / "legacy.json").write_text(json.dumps({
        **REPORT,
        "exploits": "unix/http/x [version-confirmed]<br>linux/http/y [service-only]",
    }))
    webapp.app.config['REPORT_FOLDER'] = str(tmp_path)
    webapp.app.config['OPEN_RUN'] = None
    return webapp.app.test_client()


@pytest.fixture
def configured_llm(monkeypatch):
    monkeypatch.setenv('LLM_URL', 'http://llm.invalid/v1/chat/completions')
    monkeypatch.setenv('LLM_KEY', 'test-key')


def test_report_page_lists_each_exploit_separately(client):
    body = client.get('/run/20260101T000000000000Z/svc.json').get_data(as_text=True)
    assert 'unix/http/cve_2021_41773 [version-confirmed]' in body


def test_report_page_renders_legacy_joined_exploits(client):
    body = client.get('/run/20260101T000000000000Z/legacy.json').get_data(as_text=True)
    assert 'linux/http/y [service-only]' in body


def test_exploit_lines_accepts_both_report_shapes():
    assert qa.exploit_lines("a<br>b") == ["a", "b"]
    assert qa.exploit_lines(["a", "", " b "]) == ["a", "b"]
    assert qa.exploit_lines(None) == []


def test_report_page_includes_question_form(client):
    body = client.get('/run/20260101T000000000000Z/svc.json').get_data(as_text=True)
    assert 'Ask about this report' in body
    assert 'No authoritative record was retrieved for this service.' in body
    assert 'not endorsed or certified by the NVD' in body


def test_report_page_escapes_evidence_and_drops_non_http_urls(client):
    from pathlib import Path

    folder = Path(webapp.app.config['REPORT_FOLDER']) / RUN_ID
    (folder / "evidence.json").write_text(json.dumps({
        **REPORT,
        "evidence": [
            {
                "id": "CVE-2021-41773",
                "source": "osv",
                "url": "https://osv.dev/vulnerability/CVE-2021-41773",
                "title": "Apache path traversal",
                "summary": "<script>alert(1)</script>",
                "references": [
                    {"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "label": "vendor"},
                    {"url": "javascript:alert(2)", "label": "vendor"},
                ],
            },
            {
                "id": "CVE-2021-41773",
                "source": "nvd",
                "url": "javascript:alert(3)",
                "title": "bad",
                "summary": "bad",
                "references": [],
            },
        ],
    }))

    body = client.get(report_url('evidence.json')).get_data(as_text=True)

    assert 'https://osv.dev/vulnerability/CVE-2021-41773' in body
    assert 'https://httpd.apache.org/security/vulnerabilities_24.html' in body
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in body
    assert '<script>alert' not in body
    assert 'javascript:' not in body


def test_report_context_puts_evidence_ahead_of_the_raw_scan():
    context = qa.build_report_context({
        **REPORT,
        "evidence": [{
            "id": "CVE-2021-41773",
            "source": "osv",
            "url": "https://osv.dev/vulnerability/CVE-2021-41773",
            "title": "Apache path traversal",
            "summary": "Apache HTTP Server 2.4.49.",
            "references": [],
        }],
    })

    assert context.index("## Evidence") < context.index("## Raw scan result")
    assert "https://osv.dev/vulnerability/CVE-2021-41773" in context


@pytest.mark.parametrize('name', [
    '../config.py', '..%2fwebapp%2fapp.py', 'missing.json', 'svc.txt', 'run.json',
])
def test_report_routes_reject_names_outside_the_report_folder(client, name):
    assert client.get(f'/run/{RUN_ID}/{name}').status_code == 404
    assert client.post(f'/run/{RUN_ID}/{name}/ask', json={'question': 'hi'}).status_code == 404


def test_question_is_answered_from_the_stored_report(client, configured_llm, monkeypatch):
    sent = {}

    def fake_complete(self, messages):
        sent['messages'] = messages
        return "Port 80 runs Apache 2.4.49."

    monkeypatch.setattr(qa.LLMClient, 'complete', fake_complete)

    response = client.post('/run/20260101T000000000000Z/svc.json/ask', json={'question': 'What runs on port 80?'})

    assert response.status_code == 200
    assert response.get_json() == {'answer': 'Port 80 runs Apache 2.4.49.'}
    context = sent['messages'][1]['content']
    assert '10.0.0.1' in context and 'CVE-2021-41773' in context
    assert 'What runs on port 80?' in context


def test_empty_question_is_rejected_without_calling_the_model(client, configured_llm, monkeypatch):
    def explode(self, messages):
        raise AssertionError("the model must not be called for an empty question")

    monkeypatch.setattr(qa.LLMClient, 'complete', explode)

    response = client.post('/run/20260101T000000000000Z/svc.json/ask', json={'question': '   '})

    assert response.status_code == 400
    assert 'question' in response.get_json()['error'].lower()


def test_oversized_question_is_rejected(client, configured_llm):
    question = 'x' * (qa.ReportQuestionAnswerer.MAX_QUESTION_CHARS + 1)
    response = client.post('/run/20260101T000000000000Z/svc.json/ask', json={'question': question})
    assert response.status_code == 400


def test_unconfigured_llm_reports_service_unavailable(client, monkeypatch):
    monkeypatch.delenv('LLM_URL', raising=False)
    monkeypatch.delenv('LLM_KEY', raising=False)

    response = client.post('/run/20260101T000000000000Z/svc.json/ask', json={'question': 'Anything?'})

    assert response.status_code == 503
    assert 'not configured' in response.get_json()['error'].lower()


def test_llm_failure_is_reported_as_bad_gateway(client, configured_llm, monkeypatch):
    def fail(self, messages):
        raise qa.LLMRequestError("connection refused")

    monkeypatch.setattr(qa.LLMClient, 'complete', fail)

    response = client.post('/run/20260101T000000000000Z/svc.json/ask', json={'question': 'Anything?'})

    assert response.status_code == 502
    assert 'try again' in response.get_json()['error'].lower()


def test_report_context_is_capped(monkeypatch):
    monkeypatch.setattr(qa.ReportQaConstants, 'MAX_CONTEXT_CHARS', 100)
    context = qa.build_report_context({**REPORT, "discoveries": "x" * 5000})
    assert len(context) == 100


@pytest.mark.parametrize('body', ['["not", "a", "mapping"]', '"just a string"', '42', '{bad json'])
def test_malformed_request_bodies_are_rejected_cleanly(client, configured_llm, body):
    response = client.post('/run/20260101T000000000000Z/svc.json/ask', data=body, content_type='application/json')
    assert response.status_code == 400
    assert 'question' in response.get_json()['error'].lower()


def test_non_string_question_is_rejected(client, configured_llm):
    response = client.post('/run/20260101T000000000000Z/svc.json/ask', json={'question': ['a', 'b']})
    assert response.status_code == 400


def test_form_encoded_post_is_rejected(client, configured_llm, monkeypatch):
    """A plain HTML form can be posted cross-site, so only JSON bodies are accepted."""
    def explode(self, messages):
        raise AssertionError("a forged form post must not reach the model")

    monkeypatch.setattr(qa.LLMClient, 'complete', explode)

    response = client.post('/run/20260101T000000000000Z/svc.json/ask', data={'question': 'hi'})
    assert response.status_code == 415


def test_cross_origin_json_post_is_rejected(client, configured_llm):
    response = client.post('/run/20260101T000000000000Z/svc.json/ask', json={'question': 'hi'},
                           headers={'Origin': 'http://evil.example'})
    assert response.status_code == 415


def test_same_origin_json_post_is_accepted(client, configured_llm, monkeypatch):
    monkeypatch.setattr(qa.LLMClient, 'complete', lambda self, messages: "fine")

    response = client.post('/run/20260101T000000000000Z/svc.json/ask', json={'question': 'hi'},
                           headers={'Origin': 'http://localhost'})

    assert response.status_code == 200
