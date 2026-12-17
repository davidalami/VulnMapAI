import json
import os
from pathlib import Path

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
)

from advising.qa import ReportQuestionAnswerer, ReportQuestionError, exploit_lines
from advising.retrieval import sanitize_evidence
from config import REPORT_DIR
from constants import RetrievalConstants

app = Flask(__name__)

app.config['REPORT_FOLDER'] = str(REPORT_DIR.absolute())

# Reports are rendered from JSON written by the scanner, so the templates get a small normalizing helper
# rather than duplicating the exploits-shape handling in Jinja.
app.jinja_env.globals['exploit_lines'] = exploit_lines
app.jinja_env.globals['nvd_notice'] = RetrievalConstants.NVD_NOTICE
app.jinja_env.globals['no_evidence_message'] = RetrievalConstants.NO_EVIDENCE


def _report_path(filename: str) -> Path:
    """
    Resolves a report filename inside the report folder.

    Report names come straight from the URL, so the resolved path is checked to still live in the report
    folder: without that, '/report/../../etc/passwd' style names would escape it.

    Args:
        filename (str): The report filename as requested.

    Returns:
        Path: The report path, guaranteed to be inside the report folder.

    Raises:
        FileNotFoundError: If the name is not a file directly inside the report folder.
    """
    folder = Path(app.config['REPORT_FOLDER']).resolve()
    candidate = (folder / filename).resolve()

    if candidate.parent != folder or candidate.suffix != '.json' or not candidate.is_file():
        raise FileNotFoundError(filename)
    return candidate


def _load_report(filename: str) -> dict:
    """
    Reads and parses one report file from the report folder.

    Args:
        filename (str): The report filename as requested.

    Returns:
        dict: The report payload.
    """
    return json.loads(_report_path(filename).read_text())


@app.route('/')
def index():
    """
    Serve the main index page which displays a list of all HTML reports.

    The function scans the report folder as specified in the app's configuration
    for all HTML files and then renders them in the `index.html` template.

    Returns:
        Rendered HTML template with the list of HTML report files.
    """
    files = [f for f in os.listdir(app.config['REPORT_FOLDER']) if f.endswith('.json')]
    return render_template("index.html", files=files)


@app.route('/report/<path:filename>')
def serve_report(filename):
    """
    Serves a specific report file from the configured report directory.

    Returns:
        The rendered report page, or a 404 when the name does not name a report in the report folder.
    """
    try:
        kwargs = _load_report(filename)
    except (OSError, ValueError):
        return "Report not found.", 404

    if isinstance(kwargs, dict):
        # Drop non-HTTP URLs before they can become hrefs. Older reports have no evidence key.
        kwargs["evidence"] = sanitize_evidence(kwargs.get("evidence"))

    return render_template("report_template.html", **kwargs)


def _is_trusted_json_request() -> bool:
    """
    Checks that a POST is a same-origin JSON request, which is what makes CSRF impossible here.

    A cross-site page cannot send 'application/json' without a CORS preflight this app never approves, so
    requiring the JSON content type already blocks forged form posts; the Origin check rejects the case
    where a browser sends one anyway.

    Returns:
        bool: True when the body is JSON and the Origin, if sent, matches this host.
    """
    if not request.is_json:
        return False

    origin = request.headers.get('Origin')
    if origin is None:
        # No Origin: not a browser cross-site request (curl, a test client). The JSON check still applies.
        return True
    return origin.rstrip('/') == request.host_url.rstrip('/')


@app.route('/report/<path:filename>/ask', methods=['POST'])
def ask_report_question(filename):
    """
    Answers a question about one report and returns the answer as JSON for in-page display.

    The report is re-read from disk rather than accepted from the request, so the model only sees scan
    output this server generated. Answers are returned as plain text in JSON, which lets the browser
    insert them without the risk of executing model-produced markup.

    Returns:
        Response: {'answer': str} on success, or {'error': str} with a 4xx/5xx status.
    """
    try:
        report = _load_report(filename)
    except (OSError, ValueError):
        return jsonify({'error': 'Report not found.'}), 404

    if not _is_trusted_json_request():
        return jsonify({'error': 'Expected a same-origin JSON request.'}), 415

    payload = request.get_json(silent=True)
    # A JSON body could be a list or scalar; only a mapping can carry a 'question'.
    question = payload.get('question', '') if hasattr(payload, 'get') else ''

    answerer = ReportQuestionAnswerer(report)
    try:
        answer = answerer.answer(question)
    except ReportQuestionError as error:
        return jsonify({'error': str(error)}), error.status

    return jsonify({'answer': answer})


if __name__ == '__main__':
    app.run()
