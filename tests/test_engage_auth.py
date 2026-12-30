"""Tests for workspace access protection.

The gate is off by default (so the rest of the suite and an embedded deployment are unaffected).
These exercise it turned on: a local one-time token, a network password, the Host allowlist that
defeats DNS rebinding, the same-origin check on writes, and that the acting identity comes from the
signed session rather than an editable cookie.
"""

from pathlib import Path

import pytest
from flask import Flask

from engage import web
from engage.auth import SESSION_COOKIE
from engage.web import create_engage_blueprint

UI_ROOT = Path(__file__).resolve().parents[1] / 'ui'


def _app(tmp_path, monkeypatch, **env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    application = Flask(__name__)
    application.register_blueprint(create_engage_blueprint(
        ui_root=UI_ROOT, data_file=tmp_path / 'engage-db.json', report_root=tmp_path / 'report'))
    application.config['TESTING'] = True
    return application, web.ENGAGE_STATE.auth


def test_off_by_default_so_the_session_route_is_open(tmp_path, monkeypatch):
    monkeypatch.delenv('VULNMAPAI_AUTH', raising=False)
    application, auth = _app(tmp_path, monkeypatch)
    assert auth.mode == 'off'
    assert application.test_client().get('/api/session').status_code == 200


def test_local_mode_needs_the_one_time_token(tmp_path, monkeypatch):
    application, auth = _app(tmp_path, monkeypatch, VULNMAPAI_AUTH='local')
    client = application.test_client()
    assert client.get('/api/session').status_code == 401
    # The liveness probe stays open so a container health check works without a session.
    assert client.get('/api/health').status_code == 200
    # The page is challenged too, without leaking workspace assets.
    assert client.get('/engage').status_code == 401
    # A wrong token does not authenticate.
    assert client.get('/auth?token=wrong').status_code == 401
    # The real token sets a session and the workspace opens.
    opened = client.get('/auth?token={}'.format(auth.token))
    assert opened.status_code in (301, 302)
    session = client.get('/api/session')
    assert session.status_code == 200
    assert session.get_json()['user']['role'] == 'administrator'


def test_logout_ends_the_session(tmp_path, monkeypatch):
    application, auth = _app(tmp_path, monkeypatch, VULNMAPAI_AUTH='local')
    client = application.test_client()
    client.get('/auth?token={}'.format(auth.token))
    assert client.get('/api/session').status_code == 200
    assert client.post('/api/logout').status_code == 200
    assert client.get('/api/session').status_code == 401


def test_network_mode_needs_the_password(tmp_path, monkeypatch):
    application, auth = _app(tmp_path, monkeypatch, VULNMAPAI_AUTH='network', VULNMAPAI_PASSWORD='hunter2')
    assert auth.mode == 'network'
    client = application.test_client()
    assert client.get('/api/session').status_code == 401
    assert client.post('/api/login', json={'password': 'nope'}).status_code == 403
    assert client.post('/api/login', json={'password': 'hunter2'}).status_code == 200
    assert client.get('/api/session').status_code == 200


def test_network_mode_accepts_a_non_ascii_password(tmp_path, monkeypatch):
    # compare_digest rejects str with non-ASCII; a correct "café" password must still log in, not 500.
    application, auth = _app(tmp_path, monkeypatch, VULNMAPAI_AUTH='network', VULNMAPAI_PASSWORD='café-p\u00e9')
    assert auth.mode == 'network'
    client = application.test_client()
    assert client.post('/api/login', json={'password': 'wrong-\u00e9'}).status_code == 403
    assert client.post('/api/login', json={'password': 'café-p\u00e9'}).status_code == 200
    assert client.get('/api/session').status_code == 200


def test_network_mode_without_a_password_falls_back_to_local(tmp_path, monkeypatch):
    monkeypatch.delenv('VULNMAPAI_PASSWORD', raising=False)
    _application, auth = _app(tmp_path, monkeypatch, VULNMAPAI_AUTH='network')
    assert auth.mode == 'local' and auth.token, 'it must not expose the server with no password'


def test_an_unrecognized_host_is_refused(tmp_path, monkeypatch):
    application, _auth = _app(tmp_path, monkeypatch, VULNMAPAI_AUTH='local')
    response = application.test_client().get('/api/session', headers={'Host': 'evil.example'})
    assert response.status_code == 400


def test_a_cross_origin_write_is_refused(tmp_path, monkeypatch):
    application, _auth = _app(tmp_path, monkeypatch, VULNMAPAI_AUTH='local')
    # Even the exempt login route is refused when the Origin is foreign.
    response = application.test_client().post('/api/login', json={'password': 'x'},
                                              headers={'Origin': 'http://evil.example'})
    assert response.status_code == 403


def test_the_identity_comes_from_the_session_not_an_editable_cookie(tmp_path, monkeypatch):
    application, auth = _app(tmp_path, monkeypatch, VULNMAPAI_AUTH='local')
    client = application.test_client()
    client.get('/auth?token={}'.format(auth.token))
    # Forging the legacy role cookie does not change who you act as.
    client.set_cookie('engage_user', 'usr_reader')
    assert client.get('/api/session').get_json()['user']['role'] == 'administrator'
