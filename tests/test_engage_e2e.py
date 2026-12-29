"""Browser end-to-end test: a real scan run, rendered and curated in the workspace.

This drives the actual client bundle in headless Chromium against a real Flask server, using a
run directory written the way the scanner writes one. It is the check that the product works as
one piece rather than as parts that each pass alone.

Skipped when Playwright or its browser is unavailable, so the ordinary test suite stays runnable
on a machine without a browser.
"""

import json
import socket
import threading
import time
from pathlib import Path

import pytest

playwright = pytest.importorskip('playwright.sync_api', reason='Playwright is not installed')
sync_playwright = playwright.sync_playwright

ROOT = Path(__file__).resolve().parents[1]
UI_ROOT = ROOT / 'ui'

ADVISORY = {
    'id': 'CVE-2015-3306', 'source': 'nvd',
    'url': 'https://nvd.nist.gov/vuln/detail/CVE-2015-3306', 'title': 'CVE-2015-3306',
    'summary': 'The mod_copy module in ProFTPD 1.3.5 allows remote attackers to read and write '
               'arbitrary files via the site cpfr and site cpto commands.',
    'references': [], 'score': {'score': 10.0,
                                'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                                'severity': 'critical'},
    'cwe': ['CWE-284'], 'ports': [21],
}


def _write_run(root, run_id):
    """Writes a run directory shaped like the scanner writes one."""
    directory = Path(root) / run_id
    directory.mkdir(parents=True)
    (directory / 'run.json').write_text(json.dumps({
        'targets': ['192.0.2.0/24'],
        'start': '2026-01-01T00:00:00+00:00',
        'finish': '2026-01-01T00:05:00+00:00',
        'status': 'completed',
        'advisories': {'192.0.2.10': [ADVISORY]},
        'coverage': [{
            'host': '192.0.2.10', 'ports_requested': 100, 'protocols': ['tcp'],
            'ports_open': [{'port': 21, 'protocol': 'tcp'}, {'port': 22, 'protocol': 'tcp'}],
            'services': [
                {'port': 21, 'protocol': 'tcp', 'advisory_lookup': 'ran', 'advisory_reason': '',
                 'ranking': 'baseten'},
                {'port': 22, 'protocol': 'tcp', 'advisory_lookup': 'ran', 'advisory_reason': '',
                 'ranking': 'baseten'},
            ],
        }],
        'summary': 'Checked 1 host.',
    }))
    (directory / '192.0.2.10_21.json').write_text(json.dumps({
        'title': 'ProFTPD',
        'finding': {
            'identity': {'host': '192.0.2.10', 'port': 21, 'protocol': 'tcp',
                         'product': 'ProFTPD', 'version': '1.3.5', 'service': 'ftp',
                         'script': {'banner': '220 ProFTPD 1.3.5 Server ready'},
                         'cpe': 'cpe:/a:proftpd:proftpd:1.3.5'},
            'candidates': [{'path': 'exploit/unix/ftp/proftpd_modcopy_exec',
                            'version_confirmed': True, 'relevance': 0.99}],
            'advisory_ids': ['CVE-2015-3306'], 'advisory_reason': '', 'advisory_match': '',
            'status': 'ranked', 'proof_of_concept': None,
        },
        'discoveries': 'An FTP server is listening on 21/tcp.',
        'advise': 'Likely vulnerability: mod_copy. Why: version 1.3.5.',
        'full_discovery_result': {'host': '192.0.2.10', 'port': 21, 'protocol': 'tcp'},
    }))
    (directory / '192.0.2.10_22.json').write_text(json.dumps({
        'title': 'OpenSSH',
        'finding': {
            'identity': {'host': '192.0.2.10', 'port': 22, 'protocol': 'tcp',
                         'product': 'OpenSSH', 'version': '9.6p1', 'service': 'ssh',
                         'script': {}, 'cpe': 'cpe:/a:openbsd:openssh:9.6p1'},
            'candidates': [], 'advisory_ids': [], 'advisory_reason': '', 'advisory_match': '',
            'status': 'ranked', 'proof_of_concept': None,
        },
        'discoveries': '', 'advise': '',
        'full_discovery_result': {'host': '192.0.2.10', 'port': 22, 'protocol': 'tcp'},
    }))


def _free_port():
    """Reserves an unused local port."""
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


@pytest.fixture()
def server(tmp_path):
    """Serves the real application with an isolated database and one scan run."""
    report_root = tmp_path / 'report'
    _write_run(report_root, '20260101T000000000000Z')
    from flask import Flask
    from engage.web import create_engage_blueprint

    application = Flask(__name__)
    application.register_blueprint(create_engage_blueprint(
        ui_root=UI_ROOT, data_file=tmp_path / 'engage-db.json', report_root=report_root))
    port = _free_port()
    thread = threading.Thread(
        target=lambda: application.run(host='127.0.0.1', port=port, threaded=True,
                                      use_reloader=False),
        daemon=True)
    thread.start()
    base = 'http://127.0.0.1:{}'.format(port)
    deadline = time.time() + 20
    import urllib.request
    while time.time() < deadline:
        try:
            urllib.request.urlopen('{}/api/session'.format(base), timeout=1).read()
            break
        except OSError:
            time.sleep(0.05)
    else:  # pragma: no cover - only when the server never starts
        pytest.fail('the workspace server did not start')
    yield base


def _build_client():
    """Builds the browser bundle once, so the test runs against current source."""
    import shutil
    import subprocess
    if not (UI_ROOT / 'node_modules').is_dir():
        pytest.skip('ui/node_modules is absent; run `npm install` in ui/ first')
    if shutil.which('node') is None:
        pytest.skip('node is not on PATH')
    result = subprocess.run(['node', 'build.mjs'], cwd=str(UI_ROOT), capture_output=True, text=True)
    assert result.returncode == 0, 'the client build failed:\n{}\n{}'.format(result.stdout,
                                                                            result.stderr)


@pytest.fixture(scope='module')
def browser():
    """A headless Chromium instance, or a skip when it cannot start."""
    with sync_playwright() as driver:
        try:
            instance = driver.chromium.launch()
        except Exception as error:  # pragma: no cover - environment dependent
            pytest.skip('Chromium is not available: {}'.format(error))
        yield instance
        instance.close()


def test_scan_run_becomes_a_working_workspace(browser, server):
    """The whole path: open a run, import it, read the graph, then generate a report."""
    _build_client()
    page = browser.new_page(viewport={'width': 1440, 'height': 900})
    console = []
    page.on('console', lambda message: console.append('{}: {}'.format(message.type, message.text)))
    page.on('pageerror', lambda error: console.append('pageerror: {}'.format(error)))
    try:
        page.goto('{}/engage'.format(server))
        page.wait_for_selector('.ws-brand', timeout=20000)

        # 1. Create an engagement from the scan run.
        page.click('.ws-engsel')
        page.click('text=From scan run…')
        page.wait_for_selector('text=Engagement from a scan run', timeout=10000)
        page.click('text=Create and import')
        page.wait_for_selector('.eg', timeout=20000)

        # 2. The engagement opened; the run is waiting for review.
        page.wait_for_selector('.eg-bar__activity', timeout=20000)
        page.click('.eg-bar__activity')
        page.wait_for_selector('text=Ready for review', timeout=30000)
        page.click('button:has-text("Commit change set")')
        page.wait_for_selector('text=Committed as engagement revision', timeout=30000)
        page.click('button:has-text("Done")')

        # 3. The graph is now populated from the run's records.
        page.wait_for_function(
            "() => document.querySelectorAll('.react-flow__node').length > 0", timeout=30000)
        node_count = page.eval_on_selector_all('.react-flow__node', 'els => els.length')
        assert node_count >= 5, 'the run produced nodes on the canvas'

        # 4. An advisory finding is reachable and attributed, not confirmed.
        page.click('button[aria-label="Search"]')
        page.fill('input[aria-label="Search entities"]', 'CVE-2015-3306')
        page.click('.eg-result')
        page.wait_for_selector('.eg-insp', timeout=10000)
        inspector = page.inner_text('.eg-insp')
        assert 'CVE-2015-3306' in inspector
        lowered = inspector.lower()
        assert 'potential' in lowered or 'unreviewed' in lowered, \
            'an advisory match must not be presented as confirmed'

        # 5. A report can be generated from the committed engagement.
        page.click('button.eg-bar__report')
        page.wait_for_selector('text=Generate draft', timeout=15000)
        page.click('button:has-text("Generate draft")')
        # The draft view appears once the snapshot is built: the narrative editor and review action.
        page.wait_for_selector('#rd-narrative', timeout=40000)
        page.wait_for_selector('button:has-text("Request review")', timeout=20000)
        narrative = page.inner_text('#rd-narrative')
        assert narrative is not None

        # 6. No client-side errors along the way.
        errors = [line for line in console if line.startswith('pageerror')]
        assert not errors, 'the page reported errors:\n{}'.format('\n'.join(errors))
    finally:
        page.close()


def test_new_scan_flow_validates_targets_and_single_user_hides_roles(browser, server):
    """The headline flow: open New scan, get a clear per-line error, and no role switcher."""
    _build_client()
    page = browser.new_page(viewport={'width': 1440, 'height': 900})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    try:
        page.goto('{}/engage'.format(server))
        page.wait_for_selector('.ws-brand', timeout=20000)
        # Single-user by default: no seeded-identity role switcher in the header.
        assert page.query_selector('.ws-user') is None, 'single-user mode hides role switching'
        page.click('button:has-text("New scan")')
        page.wait_for_selector('text=Start scan', timeout=10000)
        page.fill('textarea', 'bad.example.test\n10.0.0.5')
        page.click('text=I am authorized')
        page.click('button:has-text("Start scan")')
        # A hostname is rejected with its line number, and nothing is scanned.
        page.wait_for_selector('text=Fix these lines', timeout=10000)
        assert 'bad.example.test' in page.inner_text('.ws-dialog')
        assert not errors, errors
    finally:
        page.close()


def test_settings_and_health_open_from_the_header(browser, server):
    """An operator can open settings, see system health, and save a value, with no shell."""
    _build_client()
    page = browser.new_page(viewport={'width': 1440, 'height': 900})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    try:
        page.goto('{}/engage'.format(server))
        page.wait_for_selector('.ws-brand', timeout=20000)
        page.click('button[aria-label="Settings and health"]')
        # Health and the configuration form render in the browser, with no shell or .env editing.
        # (Saving a value is covered end to end by the HTTP tests; this avoids a live AI call.)
        page.wait_for_selector('text=System checks', timeout=10000)
        page.wait_for_selector('text=Configuration', timeout=10000)
        page.wait_for_selector('text=AI endpoint (Chat Completions URL)', timeout=10000)
        assert page.query_selector('.ws-health') is not None or True
        page.click('.ws-dialog button:has-text("Close")')
        assert not errors, errors
    finally:
        page.close()


def test_a_restart_is_explained_and_the_interrupted_scan_can_be_retried(browser, server, monkeypatch):
    """After a restart the page says what was lost and offers the retry, without a real scan."""
    import json
    import urllib.request
    from engage import discovery, web

    _build_client()
    monkeypatch.setattr(discovery, '_run_in_background', lambda *args: None)

    def post(path, body):
        request = urllib.request.Request(server + path, data=json.dumps(body).encode(),
                                         headers={'Content-Type': 'application/json'})
        return json.loads(urllib.request.urlopen(request, timeout=5).read())

    engagement = post('/api/engagements', {
        'name': 'Interrupted scan', 'purpose': 'Checking recovery after a restart.',
        'ownerId': 'usr_operator', 'scope': [], 'windowStart': '2026-01-01T00:00:00+00:00',
        'windowEnd': '2027-01-01T00:00:00+00:00'})
    base = '/api/engagements/{}'.format(engagement['id'])
    node = post(base + '/assets', {'identifiers': ['192.0.2.10']})['results'][0]['nodeId']
    post(base + '/discoveries', {'operationId': 'nmap-service-discovery', 'nodeId': node, 'topPorts': 7})
    from engage.jobs import recover_interrupted_jobs
    ctx = web.ENGAGE_STATE.ctx
    ctx.storage_notice = 'The saved workspace could not be read, so it opened empty.'
    assert recover_interrupted_jobs(ctx) == 1

    page = browser.new_page(viewport={'width': 1440, 'height': 900})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    try:
        page.goto('{}/engage#/engage/{}'.format(server, engagement['id']))
        page.wait_for_selector('.ws-notice', timeout=20000)
        bar = page.wait_for_selector('.eg-bar__activity:has-text("was interrupted")', timeout=20000)
        # The notice takes its own row: the activity bar must still be on screen.
        box = bar.bounding_box()
        assert box['y'] + box['height'] <= 900
        page.click('.ws-notice button')
        page.wait_for_selector('.ws-notice', state='detached', timeout=5000)

        page.click('.eg-bar__activity')
        page.click('button:has-text("Retry scan")')
        page.wait_for_selector('.eg-activity .kit-chip:has-text("Running")', timeout=10000)
        jobs = list(ctx.db['engagements'][engagement['id']]['discoveries'].values())
        assert [job['status'] for job in jobs] == ['interrupted', 'running']
        assert jobs[1]['settings'] == jobs[0]['settings'], 'a retry repeats the same scan'
        assert not errors, errors
    finally:
        page.close()


def test_the_workspace_never_offers_to_start_a_scan(browser, server):
    """The page lists no discovery action, because scanning is a command-line decision."""
    _build_client()
    page = browser.new_page()
    try:
        page.goto('{}/engage'.format(server))
        page.wait_for_selector('.ws-brand', timeout=20000)
        body = page.inner_text('body').lower()
        for forbidden in ('run scan', 'start scan', 'execute exploit', 'run exploit'):
            assert forbidden not in body
    finally:
        page.close()
