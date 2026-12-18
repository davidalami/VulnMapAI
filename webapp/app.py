import json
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
from orchestration.run_store import (
    advisories_for,
    list_runs,
    run_directory,
    service_filenames,
    service_path,
)

app = Flask(__name__)

app.config['REPORT_FOLDER'] = str(REPORT_DIR.absolute())

# Reports are rendered from JSON written by the scanner, so the templates get a small normalizing helper
# rather than duplicating the exploits-shape handling in Jinja.
app.jinja_env.globals['exploit_lines'] = exploit_lines
app.jinja_env.globals['nvd_notice'] = RetrievalConstants.NVD_NOTICE
app.jinja_env.globals['no_evidence_message'] = RetrievalConstants.NO_EVIDENCE


def _report_root() -> Path:
    """
    Returns:
        Path: The configured report directory.
    """
    return Path(app.config['REPORT_FOLDER'])


def _load_report(run_id: str, filename: str) -> dict:
    """
    Reads and parses one service report from a run directory.

    Args:
        run_id (str): The run directory name.
        filename (str): The service filename as requested.

    Returns:
        dict: The report payload.

    Raises:
        FileNotFoundError: If the run or the file is not inside the report folder.
        ValueError: If the file is not JSON.
    """
    return json.loads(service_path(_report_root(), run_id, filename).read_text())


def _attach_advisories(report: dict, run_id: str) -> dict:
    """
    Puts this service's advisories back into the payload before it is rendered or answered.

    Advisories are stored once per host in `run.json`, keyed by the ports they matched, so the
    records a service cites are looked up here rather than duplicated in its own file. A report
    written before that change carries an `evidence` list of its own, which is kept.

    Args:
        report (dict): The stored service payload.
        run_id (str): The run the service belongs to.

    Returns:
        dict: The payload with an `evidence` list, sanitized to http(s) URLs.
    """
    identity = (report.get('finding') or {}).get('identity') or {}
    records = advisories_for(_report_root(), run_id, identity.get('host'), identity.get('port'))
    report['evidence'] = sanitize_evidence(records or report.get('evidence'))
    return report


def _render_index(run_id=None):
    """
    Renders the scan list, opening one run.

    With no run id, the newest start time is opened. A requested id that is not a run is a 404.

    Args:
        run_id (str): Run directory name, or None to open the latest.

    Returns:
        The rendered index, or a 404 response.
    """
    root = _report_root()
    runs = list_runs(root)
    if run_id is None:
        current = runs[0] if runs else None
    else:
        current = next((item for item in runs if item['id'] == run_id), None)
        if current is None:
            return 'Scan not found.', 404

    services = []
    if current is not None:
        try:
            services = service_filenames(run_directory(root, current['id']))
        except FileNotFoundError:
            return 'Scan not found.', 404

    return render_template('index.html', runs=runs, current=current, services=services)


@app.route('/')
def index():
    """
    Lists kept scans and opens the latest one.

    Returns:
        Rendered HTML for the newest run, or an empty state when no run has been written.
    """
    return _render_index()


@app.route('/run/<run_id>')
def show_run(run_id):
    """
    Opens one kept scan.

    Returns:
        Rendered HTML for that run, or a 404 when the id is not a run directory.
    """
    return _render_index(run_id)


@app.route('/run/<run_id>/<filename>')
def serve_report(run_id, filename):
    """
    Serves one service report from a run directory.

    Returns:
        The rendered report page, or a 404 when the name does not name a service file in that run.
    """
    try:
        kwargs = _load_report(run_id, filename)
    except (OSError, ValueError):
        return 'Report not found.', 404

    if isinstance(kwargs, dict):
        # Advisories live once per host in run.json; this service cites the ones that matched its port.
        kwargs = _attach_advisories(kwargs, run_id)
        kwargs['run_id'] = run_id

    return render_template('report_template.html', **kwargs)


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


@app.route('/run/<run_id>/<filename>/ask', methods=['POST'])
def ask_report_question(run_id, filename):
    """
    Answers a question about one service report and returns the answer as JSON for in-page display.

    The report is re-read from disk rather than accepted from the request, so the model only sees scan
    output this server generated. Answers are returned as plain text in JSON, which lets the browser
    insert them without the risk of executing model-produced markup.

    Returns:
        Response: {'answer': str} on success, or {'error': str} with a 4xx/5xx status.
    """
    try:
        report = _load_report(run_id, filename)
    except (OSError, ValueError):
        return jsonify({'error': 'Report not found.'}), 404

    if not _is_trusted_json_request():
        return jsonify({'error': 'Expected a same-origin JSON request.'}), 415

    payload = request.get_json(silent=True)
    # A JSON body could be a list or scalar; only a mapping can carry a 'question'.
    question = payload.get('question', '') if hasattr(payload, 'get') else ''

    answerer = ReportQuestionAnswerer(_attach_advisories(report, run_id))
    try:
        answer = answerer.answer(question)
    except ReportQuestionError as error:
        return jsonify({'error': str(error)}), error.status

    return jsonify({'answer': answer})


if __name__ == '__main__':
    app.run()
