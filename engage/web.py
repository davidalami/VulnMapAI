"""The Engage HTTP API, served by Flask alongside the existing scan viewer.

Every route is under `/api`, plus the built client bundles under `/assets` and the page at
`/engage`. The scan viewer keeps `/`, `/run/...` and `/compare`, so nothing that worked before
changes address.

There is deliberately no command or execution route: the workspace reads, records and curates.
A scan is started from the command line.
"""

from __future__ import annotations

import json
import os
import queue
import threading
from pathlib import Path

from flask import Blueprint, Response, jsonify, redirect, request, send_from_directory

from engage import auth as auth_module
from engage import chat as chat_service
from engage import discovery as discovery_service
from engage import evidence as evidence_service
from engage import execution as execution_service
from engage import findings as findings_service
from engage import graph as graph_service
from engage import ingest as ingest_service
from engage import jobs as jobs_service
from engage import settings as settings_service
from engage import modules as modules_service
from engage import reports as reports_service
from engage import scans as scans_service
from engage.core import (
    ApiError, Context, can, forbidden, get_user, invalid, not_found, now_iso, permissions_of,
)
from engage.importers.builtin import IMPORTERS, importer_info
from engage.run_adapter import fixture_document, records_for_run, run_summaries

# The client ships one inline theme script before the bundle loads. Its hash is computed at
# startup so the page can keep a CSP that allows no inline script at all.
CSP_TEMPLATE = (
    "default-src 'self'; script-src 'self'{inline}; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


class EngageState:
    """Process-wide store, plus the paths the page is served from."""

    def __init__(self, ui_root, data_file, latency_ms=0, report_root=None):
        self.ui_root = Path(ui_root)
        self.report_root = Path(report_root) if report_root else None
        self.ctx = Context(data_file=str(data_file) if data_file else None, latency_ms=latency_ms)
        # Read the database before serving. Without this the workspace would start empty and the
        # first save would overwrite every engagement already recorded.
        if not self.ctx.load() and data_file:
            print('[engage] starting with an empty workspace: no database at {}'.format(data_file))
        # Settings live beside the workspace database. Load them before the first request so a key
        # saved in the UI is visible to the scan engine, which reads the environment.
        self.settings_file = (Path(data_file).parent / 'settings.json') if data_file else None
        settings_service.load_settings(self.settings_file)
        # Single-user is the default: one local administrator, no role switching, no seeded names.
        # A team deployment sets VULNMAPAI_SINGLE_USER=0 to bring the roles back.
        self.single_user = (os.getenv('VULNMAPAI_SINGLE_USER') or '1').strip() != '0'
        self.default_user_id = 'usr_admin' if self.single_user else None
        from config import SERVER_PORT, server_host
        self.auth = auth_module.Auth(host=server_host(), port=SERVER_PORT,
                                     single_user=self.single_user)
        if self.auth.mode != 'off':
            print('[engage] access protection: {} mode. Open: {}'.format(
                self.auth.mode, self.auth.access_url()))
        self.theme_script_hash = self._theme_hash()
        self.csp = CSP_TEMPLATE.format(
            inline=" 'sha256-{}'".format(self.theme_script_hash) if self.theme_script_hash else '')
        self._seed_lock = threading.Lock()
        self._recovery_lock = threading.Lock()
        self._recovered = False

    def recover_jobs_once(self):
        """
        Marks jobs from an earlier process as interrupted, before the first request is handled.

        This waits for a request instead of running at import: a command-line scan imports the
        application too, and must not mark the jobs of a server that is still running. Only the
        process that owns the port receives requests.
        """
        if self._recovered:
            return
        with self._recovery_lock:
            if not self._recovered:
                jobs_service.recover_interrupted_jobs(self.ctx, self.report_root)
                self._recovered = True

    def _theme_hash(self):
        """Returns the base64 sha256 of the page's inline theme script, or None.

        A CSP hash source must be base64, not hex. A hex digest is syntactically valid and
        silently matches nothing, so the theme script was blocked and the saved theme never
        applied while the policy looked correct.
        """
        import base64
        import hashlib
        page = self.ui_root / 'web' / 'index.html'
        try:
            text = page.read_text(encoding='utf-8')
        except OSError:
            return None
        start = text.find('<script>')
        if start == -1:
            return None
        start += len('<script>')
        end = text.find('</script>', start)
        if end == -1:
            return None
        digest = hashlib.sha256(text[start:end].encode('utf-8')).digest()
        return base64.b64encode(digest).decode('ascii')


def _json_body():
    """
    Reads the request body as a JSON object.

    Returns:
        dict: The parsed body, or an empty dict.

    Raises:
        ApiError: 415 for a non-JSON request, 422 for malformed JSON.
    """
    if request.method not in ('POST', 'PUT', 'PATCH'):
        return {}
    if not request.is_json:
        raise ApiError(415, 'unsupported_media_type', 'Expected a JSON request body.')
    payload = request.get_json(silent=True)
    if payload is None:
        raise invalid('Request body is not valid JSON.')
    if not isinstance(payload, dict):
        raise invalid('Request body must be a JSON object.')
    return payload


def _current_user(state):
    """
    Resolves the acting identity.

    With access protection on, the identity comes from the signed session, not from an editable
    cookie, and single-user mode is always the administrator. With it off, the legacy cookie (used
    by the team-mode role switcher) applies, falling back to the configured default.

    Args:
        state (EngageState): The store.

    Returns:
        dict: The user record.
    """
    if state.auth.mode != 'off':
        uid = state.auth.verify(request.cookies.get(auth_module.SESSION_COOKIE))
        if state.single_user or not uid:
            uid = 'usr_admin'
        return get_user(state.ctx, uid)
    return get_user(state.ctx, request.cookies.get('engage_user') or state.default_user_id)


def _challenge_html(state):
    """A tiny, asset-free page shown to an unauthenticated browser."""
    if state.auth.mode == 'network':
        return (
            '<!doctype html><meta charset=utf-8><title>VulnMapAI — sign in</title>'
            '<body style="font:16px system-ui;max-width:360px;margin:12vh auto;padding:0 16px">'
            '<h1 style="font-size:20px">VulnMapAI</h1>'
            '<p>Enter the access password.</p>'
            '<form id=f><input id=p type=password autofocus style="width:100%;padding:8px;font-size:16px">'
            '<button style="margin-top:10px;padding:8px 14px">Sign in</button>'
            '<p id=e style="color:#b00"></p></form>'
            '<script>f.onsubmit=async e=>{e.preventDefault();'
            'let r=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},'
            'body:JSON.stringify({password:p.value})});'
            'if(r.ok){location.href="/engage"}else{document.getElementById("e").textContent="Incorrect password."}};'
            '</script>')
    return (
        '<!doctype html><meta charset=utf-8><title>VulnMapAI</title>'
        '<body style="font:16px system-ui;max-width:420px;margin:12vh auto;padding:0 16px">'
        '<h1 style="font-size:20px">VulnMapAI</h1>'
        '<p>This workspace is open only from the link the launcher provides on this machine. '
        'Start VulnMapAI from its launcher, or re-open the access link it printed.</p>')


def _session_payload(state, user):
    """
    Builds the session response.

    Args:
        state (EngageState): The store.
        user (dict): The acting user.

    Returns:
        dict: User, permissions and the identities the workspace can switch between.
    """
    return {'user': user, 'permissions': permissions_of(user), 'users': state.ctx.db['users']}


ENGAGE_STATE = None  # set by create_engage_blueprint


def create_engage_blueprint(ui_root, data_file, report_root=None, latency_ms=0):
    """
    Builds the Engage blueprint.

    Args:
        ui_root (Path): The `ui/` directory holding the client and its build output.
        data_file (Path): Where the engagement database is kept.
        report_root (Path): The directory holding scan runs.
        latency_ms (int): Simulated latency, for exercising progress states.

    Returns:
        Blueprint: The registered routes.
    """
    global ENGAGE_STATE
    ENGAGE_STATE = EngageState(ui_root, data_file, latency_ms=latency_ms, report_root=report_root)
    state = ENGAGE_STATE
    blueprint = Blueprint('engage', __name__)

    def _security():
        # Host allowlist defeats DNS rebinding; checked only when access protection is on, so the
        # test client and an embedded deployment are unaffected.
        if state.auth.mode != 'off' and not state.auth.host_allowed(request.host):
            return Response('Unrecognized host.', status=400, mimetype='text/plain')
        # A state-changing request must be same-origin when the browser declares an Origin.
        if not state.auth.origin_ok(request.method, request.headers.get('Origin'), request.host):
            return jsonify({'error': {'code': 'forbidden',
                                      'message': 'Cross-origin request refused.'}}), 403
        if state.auth.mode == 'off':
            return None
        if request.path in ('/auth', '/api/login', '/api/health'):
            return None
        if state.auth.verify(request.cookies.get(auth_module.SESSION_COOKIE)):
            return None
        if request.path.startswith('/api/'):
            return jsonify({'error': {'code': 'unauthorized',
                                      'message': 'Sign in to use the workspace.'}}), 401
        return Response(_challenge_html(state), status=401, mimetype='text/html')

    blueprint.before_request(_security)
    blueprint.before_request(state.recover_jobs_once)

    # ---------------------------------------------------------------- error handling

    @blueprint.errorhandler(ApiError)
    def _api_error(error):
        return jsonify(error.body()), error.status

    def guard(fn):
        """Runs a handler, converting an unexpected failure into the standard envelope."""
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except ApiError as error:
                return jsonify(error.body()), error.status
            except Exception as error:  # an unhandled bug must not leak a stack trace
                print('[engage] unhandled error: {}'.format(error))
                return jsonify({'error': {'code': 'internal',
                                          'message': 'Internal error. No change was committed.'}}), 500
        wrapper.__name__ = fn.__name__
        return wrapper

    def ok(payload, status=200):
        """Returns a JSON response with the no-store headers the client expects."""
        response = jsonify(payload)
        response.status_code = status
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    def download(result):
        """Returns an export as an attachment."""
        response = Response(result['body'], mimetype=result['type'])
        safe = ''.join(character if character.isalnum() or character in '._-' else '_'
                       for character in result['filename'])
        response.headers['Content-Disposition'] = 'attachment; filename="{}"'.format(safe)
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    # ---------------------------------------------------------------- session and catalogs

    @blueprint.route('/api/session', methods=['GET'])
    @guard
    def session():
        user = _current_user(state)
        return ok(_session_payload(state, user))

    @blueprint.route('/api/session', methods=['POST'])
    @guard
    def switch_session():
        body = _json_body()
        user = next((item for item in state.ctx.db['users'] if item['id'] == body.get('userId')), None)
        if user is None:
            raise invalid('Unknown mock user.')
        response = ok(_session_payload(state, user))
        response.set_cookie('engage_user', user['id'], httponly=True, samesite='Strict', path='/')
        return response

    def _set_session(response, user_id):
        response.set_cookie(auth_module.SESSION_COOKIE, state.auth.issue(user_id),
                            httponly=True, samesite='Strict', path='/',
                            max_age=auth_module.SESSION_MAX_AGE)

    @blueprint.route('/auth')
    def auth_token():
        if state.auth.mode == 'local' and state.auth.check_token(request.args.get('token', '')):
            response = redirect('/engage')
            _set_session(response, 'usr_admin')
            return response
        return Response(_challenge_html(state), status=401, mimetype='text/html')

    @blueprint.route('/api/login', methods=['POST'])
    @guard
    def login():
        if state.auth.mode == 'network' and state.auth.check_password(_json_body().get('password', '')):
            response = ok({'ok': True})
            _set_session(response, 'usr_admin')
            return response
        raise forbidden('Incorrect password.')

    @blueprint.route('/api/logout', methods=['POST'])
    @guard
    def logout():
        response = ok({'ok': True})
        response.delete_cookie(auth_module.SESSION_COOKIE, path='/')
        return response

    @blueprint.route('/api/capabilities', methods=['GET'])
    @guard
    def capabilities():
        payload = {
            # Discovery is the one operation that touches the network passively, and a module run
            # is the one that acts on it. Both take a closed set of settings and check permissions.
            'maxArtifactBytes': evidence_service.MAX_ARTIFACT_BYTES,
            'mock': False,
            'scanRuns': True,
            # Empty unless the saved workspace could not be read when the server started.
            'storageNotice': state.ctx.storage_notice,
            # When true, the client hides role switching and the seeded identities.
            'singleUser': state.single_user,
            # off | local | network: the client shows Sign out only when a session exists.
            'authMode': state.auth.mode,
        }
        payload.update(discovery_service.discovery_capabilities())
        payload.update(execution_service.execution_capabilities())
        payload.update(chat_service.chat_capabilities())
        return ok(payload)

    # ---------------------------------------------------------------- settings and health

    def _require_admin(what):
        user = _current_user(state)
        if not can(user, 'engagement.create'):
            raise forbidden('Your role is not permitted to {}.'.format(what),
                            {'permission': 'engagement.create'})
        return user

    @blueprint.route('/api/health', methods=['GET'])
    @guard
    def health():
        return ok(settings_service.health(state.report_root))

    @blueprint.route('/api/settings', methods=['GET'])
    @guard
    def get_settings():
        _require_admin('view settings')
        return ok(settings_service.public_settings(state.settings_file))

    @blueprint.route('/api/settings', methods=['PUT'])
    @guard
    def put_settings():
        _require_admin('change settings')
        return ok(settings_service.update_settings(state.settings_file, _json_body()))

    @blueprint.route('/api/settings/test-llm', methods=['POST'])
    @guard
    def test_llm():
        _require_admin('test the AI endpoint')
        return ok(settings_service.test_llm())

    @blueprint.route('/api/importers', methods=['GET'])
    @guard
    def importers():
        return ok([importer_info(item) for item in IMPORTERS])

    @blueprint.route('/api/fixtures', methods=['GET'])
    @guard
    def fixtures():
        return ok([])

    @blueprint.route('/api/report-templates', methods=['GET'])
    @guard
    def templates():
        return ok(list(reports_service.TEMPLATES))

    @blueprint.route('/api/scan-runs/compare', methods=['GET'])
    @guard
    def compare_scan_runs():
        from orchestration.compare import compare_runs
        left = request.args.get('left')
        right = request.args.get('right')
        if not left or not right or left == right:
            raise invalid('Choose two different runs to compare.')
        try:
            return ok(compare_runs(state.report_root, left, right))
        except (FileNotFoundError, ValueError):
            raise not_found()

    @blueprint.route('/api/scan-runs', methods=['GET'])
    @guard
    def scan_runs():
        if state.report_root is None:
            return ok([])
        runs = run_summaries(state.report_root)
        return ok([{
            'id': run['id'], 'targets': run['targets'], 'start': run['start'],
            'finish': run['finish'], 'status': run['status'],
            'summary': (run.get('summary') or '')[:2000],
            'advisoryCount': sum(len(items) for items in (run.get('advisories') or {}).values()),
        } for run in runs])

    # ---------------------------------------------------------------- engagements

    @blueprint.route('/api/engagements', methods=['GET'])
    @guard
    def list_engagements():
        return ok(graph_service.list_engagements(state.ctx, _current_user(state)))

    @blueprint.route('/api/engagements', methods=['POST'])
    @guard
    def create_engagement():
        return ok(graph_service.create_engagement(state.ctx, _current_user(state), _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>', methods=['GET'])
    @guard
    def engagement(engagement_id):
        user = _current_user(state)
        doc = graph_service.get_doc(state.ctx, user, engagement_id)
        return ok(graph_service.engagement_summary(doc, user))

    @blueprint.route('/api/engagements/<engagement_id>/graph', methods=['GET'])
    @guard
    def graph(engagement_id):
        return ok(graph_service.read_graph(state.ctx, _current_user(state), engagement_id))

    @blueprint.route('/api/engagements/<engagement_id>/assets', methods=['POST'])
    @guard
    def add_assets(engagement_id):
        return ok(graph_service.add_assets(state.ctx, _current_user(state), engagement_id, _json_body()))

    @blueprint.route('/api/engagements/<engagement_id>/nodes/<node_id>', methods=['GET'])
    @guard
    def node(engagement_id, node_id):
        return ok(graph_service.read_node_detail(state.ctx, _current_user(state), engagement_id, node_id))

    @blueprint.route('/api/engagements/<engagement_id>/nodes/<node_id>', methods=['DELETE'])
    @guard
    def remove_node(engagement_id, node_id):
        return ok(graph_service.remove_asset(state.ctx, _current_user(state), engagement_id, node_id))

    @blueprint.route('/api/engagements/<engagement_id>/nodes/<node_id>/notes', methods=['POST'])
    @guard
    def add_note(engagement_id, node_id):
        return ok(graph_service.add_note(state.ctx, _current_user(state), engagement_id, node_id,
                                         _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/nodes/<node_id>/advisories', methods=['GET'])
    @guard
    def advisories(engagement_id, node_id):
        return ok(findings_service.list_advisories(state.ctx, _current_user(state), engagement_id, node_id))

    @blueprint.route('/api/engagements/<engagement_id>/notes/<note_id>', methods=['PATCH'])
    @guard
    def edit_note(engagement_id, note_id):
        return ok(graph_service.edit_note(state.ctx, _current_user(state), engagement_id, note_id,
                                          _json_body()))

    @blueprint.route('/api/engagements/<engagement_id>/edges', methods=['POST'])
    @guard
    def add_edge(engagement_id):
        return ok(graph_service.add_edge(state.ctx, _current_user(state), engagement_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/history', methods=['GET'])
    @guard
    def history(engagement_id):
        limit = request.args.get('limit', type=int) or 100
        return ok(graph_service.read_history(state.ctx, _current_user(state), engagement_id,
                                             min(500, limit)))

    # ---------------------------------------------------------------- findings

    @blueprint.route('/api/engagements/<engagement_id>/findings', methods=['POST'])
    @guard
    def record_finding(engagement_id):
        return ok(findings_service.record_finding(state.ctx, _current_user(state), engagement_id,
                                                  _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/findings/<finding_id>', methods=['PATCH'])
    @guard
    def update_finding(engagement_id, finding_id):
        return ok(findings_service.update_finding(state.ctx, _current_user(state), engagement_id,
                                                  finding_id, _json_body()))

    @blueprint.route('/api/engagements/<engagement_id>/findings/<finding_id>/review', methods=['POST'])
    @guard
    def review_finding(engagement_id, finding_id):
        return ok(findings_service.review_finding(state.ctx, _current_user(state), engagement_id,
                                                  finding_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/findings/<finding_id>/remediations',
                     methods=['POST'])
    @guard
    def assign_remediation(engagement_id, finding_id):
        return ok(findings_service.assign_remediation(state.ctx, _current_user(state), engagement_id,
                                                      finding_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/remediations/<remediation_id>', methods=['PATCH'])
    @guard
    def update_remediation(engagement_id, remediation_id):
        return ok(findings_service.update_remediation(state.ctx, _current_user(state), engagement_id,
                                                      remediation_id, _json_body()))

    @blueprint.route('/api/engagements/<engagement_id>/observations/<observation_id>', methods=['PATCH'])
    @guard
    def update_observation(engagement_id, observation_id):
        return ok(findings_service.update_observation(state.ctx, _current_user(state), engagement_id,
                                                      observation_id, _json_body()))

    # ---------------------------------------------------------------- evidence

    @blueprint.route('/api/engagements/<engagement_id>/evidence', methods=['GET'])
    @guard
    def list_evidence(engagement_id):
        return ok(evidence_service.list_evidence(state.ctx, _current_user(state), engagement_id))

    @blueprint.route('/api/engagements/<engagement_id>/evidence', methods=['POST'])
    @guard
    def add_evidence(engagement_id):
        return ok(evidence_service.add_evidence(state.ctx, _current_user(state), engagement_id,
                                                _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/evidence/<evidence_id>', methods=['PATCH'])
    @guard
    def update_evidence(engagement_id, evidence_id):
        return ok(evidence_service.update_evidence(state.ctx, _current_user(state), engagement_id,
                                                   evidence_id, _json_body()))

    @blueprint.route('/api/engagements/<engagement_id>/evidence/<evidence_id>/links', methods=['POST'])
    @guard
    def link_evidence(engagement_id, evidence_id):
        return ok(evidence_service.link_existing_evidence(state.ctx, _current_user(state), engagement_id,
                                                          evidence_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/evidence/<evidence_id>/verify', methods=['POST'])
    @guard
    def verify_evidence(engagement_id, evidence_id):
        return ok(evidence_service.verify_evidence(state.ctx, _current_user(state), engagement_id,
                                                   evidence_id), 201)

    @blueprint.route('/api/engagements/<engagement_id>/evidence/<evidence_id>/content', methods=['GET'])
    @guard
    def evidence_content(engagement_id, evidence_id):
        variant = request.args.get('variant')
        if variant not in (None, 'original', 'redacted'):
            raise invalid('variant must be original or redacted.')
        return ok(evidence_service.read_evidence_content(
            state.ctx, _current_user(state), engagement_id, evidence_id, variant))

    # ---------------------------------------------------------------- imports

    @blueprint.route('/api/engagements/<engagement_id>/imports', methods=['GET'])
    @guard
    def list_imports(engagement_id):
        return ok(ingest_service.list_imports(state.ctx, _current_user(state), engagement_id))

    @blueprint.route('/api/engagements/<engagement_id>/imports', methods=['POST'])
    @guard
    def create_import(engagement_id):
        body = _json_body()
        if body.get('runId'):
            body = _import_from_run(state, _current_user(state), engagement_id, body)
        return ok(ingest_service.create_import(state.ctx, _current_user(state), engagement_id, body, []), 201)

    @blueprint.route('/api/engagements/<engagement_id>/imports/<import_id>', methods=['GET'])
    @guard
    def read_import(engagement_id, import_id):
        return ok(ingest_service.read_import(state.ctx, _current_user(state), engagement_id, import_id))

    @blueprint.route('/api/engagements/<engagement_id>/imports/<import_id>/commit', methods=['POST'])
    @guard
    def commit_import(engagement_id, import_id):
        return ok(ingest_service.commit_import(state.ctx, _current_user(state), engagement_id,
                                               import_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/imports/<import_id>/cancel', methods=['POST'])
    @guard
    def cancel_import(engagement_id, import_id):
        return ok(ingest_service.cancel_import(state.ctx, _current_user(state), engagement_id,
                                               import_id), 201)

    @blueprint.route('/api/engagements/<engagement_id>/nodes/<node_id>/modules', methods=['GET'])
    @guard
    def module_candidates(engagement_id, node_id):
        return ok(modules_service.list_candidates(state.ctx, _current_user(state), engagement_id,
                                                  node_id))

    # ---------------------------------------------------------------- chat

    @blueprint.route('/api/engagements/<engagement_id>/nodes/<node_id>/chat', methods=['POST'])
    @guard
    def node_chat(engagement_id, node_id):
        return ok(chat_service.ask_about_node(state.ctx, _current_user(state), engagement_id,
                                              node_id, _json_body()))

    @blueprint.route('/api/engagements/<engagement_id>/nodes/<node_id>/chat/resume', methods=['POST'])
    @guard
    def node_chat_resume(engagement_id, node_id):
        return ok(chat_service.resume_chat(state.ctx, _current_user(state), engagement_id,
                                           node_id, _json_body()))

    # ---------------------------------------------------------------- discovery

    @blueprint.route('/api/engagements/<engagement_id>/discoveries', methods=['GET'])
    @guard
    def list_discoveries(engagement_id):
        return ok(discovery_service.list_discoveries(state.ctx, _current_user(state), engagement_id))

    @blueprint.route('/api/engagements/<engagement_id>/discoveries', methods=['POST'])
    @guard
    def start_discovery(engagement_id):
        return ok(discovery_service.start_discovery(state.ctx, _current_user(state), engagement_id,
                                                    _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/discoveries/<job_id>', methods=['GET'])
    @guard
    def read_discovery(engagement_id, job_id):
        return ok(discovery_service.read_discovery(state.ctx, _current_user(state), engagement_id,
                                                   job_id))

    @blueprint.route('/api/engagements/<engagement_id>/discoveries/<job_id>/cancel', methods=['POST'])
    @guard
    def cancel_discovery(engagement_id, job_id):
        return ok(discovery_service.cancel_discovery(state.ctx, _current_user(state), engagement_id,
                                                     job_id))

    # ---------------------------------------------------------------- scans (New scan)

    @blueprint.route('/api/scans', methods=['POST'])
    @guard
    def create_and_scan():
        return ok(scans_service.create_and_scan(state.ctx, _current_user(state), _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/scans', methods=['GET'])
    @guard
    def list_scans(engagement_id):
        return ok(scans_service.list_scans(state.ctx, _current_user(state), engagement_id))

    @blueprint.route('/api/engagements/<engagement_id>/scans', methods=['POST'])
    @guard
    def start_scan(engagement_id):
        return ok(scans_service.start_scan(state.ctx, _current_user(state), engagement_id,
                                           _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/scans/<job_id>', methods=['GET'])
    @guard
    def read_scan(engagement_id, job_id):
        return ok(scans_service.read_scan(state.ctx, _current_user(state), engagement_id, job_id))

    @blueprint.route('/api/engagements/<engagement_id>/scans/<job_id>/cancel', methods=['POST'])
    @guard
    def cancel_scan(engagement_id, job_id):
        return ok(scans_service.cancel_scan(state.ctx, _current_user(state), engagement_id, job_id))

    # ---------------------------------------------------------------- module runs

    @blueprint.route('/api/engagements/<engagement_id>/module-runs', methods=['GET'])
    @guard
    def list_module_runs(engagement_id):
        return ok(execution_service.list_module_runs(state.ctx, _current_user(state),
                                                     engagement_id))

    @blueprint.route('/api/engagements/<engagement_id>/module-runs', methods=['POST'])
    @guard
    def start_module_run(engagement_id):
        return ok(execution_service.start_module_run(state.ctx, _current_user(state),
                                                     engagement_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/module-runs/<job_id>', methods=['GET'])
    @guard
    def read_module_run(engagement_id, job_id):
        return ok(execution_service.read_module_run(state.ctx, _current_user(state),
                                                    engagement_id, job_id))

    # ---------------------------------------------------------------- view state

    @blueprint.route('/api/engagements/<engagement_id>/view', methods=['GET'])
    @guard
    def read_view(engagement_id):
        return ok(graph_service.read_view(state.ctx, _current_user(state), engagement_id))

    @blueprint.route('/api/engagements/<engagement_id>/view', methods=['PUT'])
    @guard
    def save_view(engagement_id):
        return ok(graph_service.save_view(state.ctx, _current_user(state), engagement_id, _json_body()))

    # ---------------------------------------------------------------- reports

    @blueprint.route('/api/engagements/<engagement_id>/reports', methods=['GET'])
    @guard
    def list_reports(engagement_id):
        return ok(reports_service.list_reports(state.ctx, _current_user(state), engagement_id))

    @blueprint.route('/api/engagements/<engagement_id>/reports', methods=['POST'])
    @guard
    def create_report(engagement_id):
        return ok(reports_service.create_report(state.ctx, _current_user(state), engagement_id,
                                                _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/reports/<report_id>', methods=['GET'])
    @guard
    def read_report(engagement_id, report_id):
        return ok(reports_service.read_report(state.ctx, _current_user(state), engagement_id, report_id))

    @blueprint.route('/api/engagements/<engagement_id>/reports/<report_id>', methods=['PATCH'])
    @guard
    def patch_report(engagement_id, report_id):
        return ok(reports_service.patch_report(state.ctx, _current_user(state), engagement_id,
                                               report_id, _json_body()))

    @blueprint.route('/api/engagements/<engagement_id>/reports/<report_id>/request-review',
                     methods=['POST'])
    @guard
    def request_review(engagement_id, report_id):
        return ok(reports_service.request_review(state.ctx, _current_user(state), engagement_id,
                                                 report_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/reports/<report_id>/publish', methods=['POST'])
    @guard
    def publish_report(engagement_id, report_id):
        return ok(reports_service.publish_report(state.ctx, _current_user(state), engagement_id,
                                                 report_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/reports/<report_id>/new-version',
                     methods=['POST'])
    @guard
    def new_version(engagement_id, report_id):
        return ok(reports_service.new_report_version(state.ctx, _current_user(state), engagement_id,
                                                     report_id, _json_body()), 201)

    @blueprint.route('/api/engagements/<engagement_id>/reports/<report_id>/cancel', methods=['POST'])
    @guard
    def cancel_report(engagement_id, report_id):
        return ok(reports_service.cancel_report(state.ctx, _current_user(state), engagement_id,
                                                report_id), 201)

    @blueprint.route('/api/engagements/<engagement_id>/reports/<report_id>/export', methods=['GET'])
    @guard
    def export_report(engagement_id, report_id):
        fmt = request.args.get('format', 'json')
        return download(reports_service.export_report(state.ctx, _current_user(state), engagement_id,
                                                      report_id, fmt))

    @blueprint.route('/api/engagements/<engagement_id>/export', methods=['GET'])
    @guard
    def export_engagement(engagement_id):
        fmt = request.args.get('format', 'json')
        return download(reports_service.export_engagement(state.ctx, _current_user(state),
                                                          engagement_id, fmt))

    # ---------------------------------------------------------------- events

    @blueprint.route('/api/events', methods=['GET'])
    @guard
    def events():
        engagement_id = request.args.get('engagement') or ''
        user = _current_user(state)
        doc = graph_service.get_doc(state.ctx, user, engagement_id)
        reports_only = not graph_service.can(user, 'graph.read')
        channel = queue.Queue()
        state.ctx.stats['sseConnects'] += 1

        def sink(event):
            # Readers only learn about published reports.
            if reports_only:
                if event['type'] != 'report.status':
                    return
                if (event.get('payload') or {}).get('report', {}).get('status') != 'published':
                    return
            channel.put(event)

        unsubscribe = state.ctx.bus.subscribe(engagement_id, sink)

        def stream():
            try:
                yield 'retry: 3000\n\n'
                hello = {
                    'engagementId': engagement_id, 'seq': state.ctx.bus.seq,
                    'revision': 0 if reports_only else doc['meta']['revision'],
                    'type': 'notice', 'at': now_iso(), 'payload': {'connected': True},
                }
                yield 'id: {}\ndata: {}\n\n'.format(hello['seq'], json.dumps(hello))
                while True:
                    try:
                        event = channel.get(timeout=15)
                    except queue.Empty:
                        ping = {'engagementId': engagement_id, 'seq': state.ctx.bus.seq, 'revision': 0,
                                'type': 'ping', 'at': now_iso(), 'payload': {}}
                        yield 'data: {}\n\n'.format(json.dumps(ping))
                        continue
                    yield 'id: {}\ndata: {}\n\n'.format(event['seq'], json.dumps(event))
            finally:
                unsubscribe()

        response = Response(stream(), mimetype='text/event-stream')
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Accel-Buffering'] = 'no'
        return response

    # ---------------------------------------------------------------- page and assets

    @blueprint.route('/engage')
    @blueprint.route('/engage/')
    # The client routes on the URL hash, but a link may also arrive as a path segment; either
    # way the same page is served and the client decides what to open.
    @blueprint.route('/engage/<path:rest>')
    def page(rest=None):
        index = state.ui_root / 'web' / 'index.html'
        if not index.is_file():
            return Response('The workspace client has not been built. Run `npm run build` in ui/.',
                            status=503, mimetype='text/plain')
        response = Response(index.read_text(encoding='utf-8'), mimetype='text/html')
        response.headers['Content-Security-Policy'] = state.csp
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    @blueprint.route('/assets/<path:filename>')
    def assets(filename):
        directory = state.ui_root / 'dist' / 'assets'
        response = send_from_directory(str(directory), filename)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Cache-Control'] = 'no-cache'
        return response

    return blueprint


def _import_from_run(state, user, engagement_id, body):
    """
    Resolves a `runId` request into an artifact upload.

    Args:
        state (EngageState): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        body (dict): The request, with `runId`.

    Returns:
        dict: A body carrying `filename` and `content` instead of `runId`.

    Raises:
        ApiError: 404 for an unknown run, 422 when there is nothing to import.
    """
    if state.report_root is None:
        raise not_found()
    run_id = body['runId']
    if not isinstance(run_id, str):
        raise invalid('runId must be a string.', {'field': 'runId'})
    try:
        records, warnings = records_for_run(state.report_root, run_id)
    except FileNotFoundError:
        raise not_found()
    if not records:
        raise invalid('That run recorded nothing that can be imported.', {'field': 'runId'})
    content = fixture_document(records, run_id)
    if warnings:
        print('[engage] run {}: {}'.format(run_id, '; '.join(warnings)))
    return {'importerId': 'vulnmapai-fixture', 'filename': '{}.json'.format(run_id), 'content': content}
