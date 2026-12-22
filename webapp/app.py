import json
import os
from pathlib import Path

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
)

from advising.qa import ReportQuestionAnswerer, ReportQuestionError, exploit_lines
from advising.retrieval import sanitize_evidence
from config import PROJECT_ROOT, REPORT_DIR
from constants import RetrievalConstants
from engage.web import create_engage_blueprint
from orchestration.compare import compare_runs
from orchestration.run_store import (
    advisories_for,
    list_runs,
    run_directory,
    service_filenames,
    service_path,
)

app = Flask(__name__)

app.config['REPORT_FOLDER'] = str(REPORT_DIR.absolute())
app.config['OPEN_RUN'] = None

# The Engage workspace keeps its own database, separate from the scan runs it imports from.
ENGAGE_UI_ROOT = PROJECT_ROOT / 'ui'
ENGAGE_DATA_FILE = PROJECT_ROOT / 'report' / 'engage-db.json'

app.register_blueprint(create_engage_blueprint(
    ui_root=ENGAGE_UI_ROOT,
    data_file=ENGAGE_DATA_FILE,
    report_root=REPORT_DIR,
    latency_ms=int(os.environ.get('ENGAGE_LATENCY_MS', '0') or 0),
))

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

    With no run id, `--serve RUN` opens that run when it was named, otherwise the newest
    start time is opened. A requested id that is not a run is a 404.

    Args:
        run_id (str): Run directory name, or None to open the configured or latest run.

    Returns:
        The rendered index, or a 404 response.
    """
    root = _report_root()
    runs = list_runs(root)
    if run_id is None:
        run_id = app.config.get('OPEN_RUN') or None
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

    return render_template(
        'index.html', runs=runs, current=current, services=services,
        comparable=_finished_runs(runs),
    )


@app.route('/')
def index():
    """
    Lists kept scans and opens the latest one, or the run named by `--serve`.

    Returns:
        Rendered HTML for the opened run, or an empty state when no run has been written.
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


def _finished_runs(runs):
    """
    Keeps runs that have finished, so a scan still in progress is not compared.

    Args:
        runs (list): Summaries from list_runs().

    Returns:
        list: Runs whose status is `completed` or `failed`.
    """
    return [run for run in runs if run.get('status') in ('completed', 'failed')]


def _compare_page(left_id=None, right_id=None):
    """
    Renders the compare picker, or the diff for two runs.

    Args:
        left_id (str): One run directory name, or None to show the picker.
        right_id (str): The other run directory name, or None to show the picker.

    Returns:
        The rendered compare page, or a 404 when a named run cannot be compared.
    """
    runs = _finished_runs(list_runs(_report_root()))
    if not left_id or not right_id:
        return render_template('compare.html', runs=runs, diff=None)

    try:
        diff = compare_runs(_report_root(), left_id, right_id)
    except (FileNotFoundError, ValueError):
        return 'Scan not found.', 404
    return render_template('compare.html', runs=runs, diff=diff)


@app.route('/compare')
def compare_picker():
    """
    Shows the compare picker, or redirects a pair of query ids to the compare path.

    Returns:
        The picker page, a redirect, or a 404 when the pair cannot be compared.
    """
    left_id = request.args.get('left')
    right_id = request.args.get('right')
    if left_id and right_id:
        if left_id == right_id:
            return 'Scan not found.', 404
        try:
            run_directory(_report_root(), left_id)
            run_directory(_report_root(), right_id)
        except FileNotFoundError:
            return 'Scan not found.', 404
        return redirect('/compare/{}/{}'.format(left_id, right_id))
    return _compare_page()


@app.route('/compare/<left_id>/<right_id>')
def compare_two_runs(left_id, right_id):
    """
    Compares two kept scans.

    The earlier start is the baseline, whichever order the ids were requested in.

    Returns:
        The rendered diff, or a 404 when either id is missing, unsafe, or the same run.
    """
    return _compare_page(left_id, right_id)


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
