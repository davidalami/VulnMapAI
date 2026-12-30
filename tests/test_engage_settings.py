"""Tests for browser-set configuration and the health check.

The two guarantees that matter: a secret is never returned to the client, and a value the real
environment supplied is read-only and is never shadowed by the settings file.
"""

import json
import os
import stat

import pytest
from flask import Flask

from engage import settings
from engage.core import ApiError
from engage.web import create_engage_blueprint
from pathlib import Path

UI_ROOT = Path(__file__).resolve().parents[1] / 'ui'
KEYS = ('LLM_URL', 'LLM_KEY', 'LLM_MODEL', 'NVD_API_KEY', 'GITHUB_TOKEN', 'BASETEN_API_KEY',
        'BASETEN_MODEL')


@pytest.fixture()
def clean(monkeypatch):
    """No key comes from the environment, so every setting is editable from the UI."""
    for key in KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr('engage.settings._ENV_PROVIDED', frozenset())


def test_a_saved_secret_is_never_returned_to_the_client(clean, tmp_path):
    path = tmp_path / 'settings.json'
    settings.update_settings(path, {'LLM_URL': 'http://x/v1', 'LLM_KEY': 'super-secret',
                                    'LLM_MODEL': 'm1'})
    fields = {f['key']: f for f in settings.public_settings(path)['fields']}
    assert fields['LLM_KEY']['secret'] is True
    assert 'value' not in fields['LLM_KEY'], 'a secret value must not be sent to the client'
    assert fields['LLM_KEY']['configured'] is True
    assert fields['LLM_URL']['value'] == 'http://x/v1'
    assert 'super-secret' not in json.dumps(settings.public_settings(path))


def test_saving_applies_to_the_environment_and_persists_private(clean, tmp_path):
    path = tmp_path / 'settings.json'
    settings.update_settings(path, {'LLM_KEY': 'k1'})
    assert os.environ['LLM_KEY'] == 'k1', 'the scan engine reads the environment'
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode & 0o077 == 0, 'a file that can hold API keys must be owner-only ({:o})'.format(mode)
    # A fresh process re-applies it from disk without overriding the environment.
    del os.environ['LLM_KEY']
    settings.load_settings(path)
    assert os.environ['LLM_KEY'] == 'k1'


def test_clearing_a_value_removes_it(clean, tmp_path):
    path = tmp_path / 'settings.json'
    settings.update_settings(path, {'LLM_KEY': 'k1'})
    settings.update_settings(path, {'LLM_KEY': ''})
    assert 'LLM_KEY' not in os.environ
    assert settings.public_settings(path)['fields']
    assert {k: v for k, v in json.loads(path.read_text()).items()} == {}


def test_an_environment_value_is_read_only(monkeypatch, tmp_path):
    for key in KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv('LLM_URL', 'http://from-env/v1')
    monkeypatch.setattr('engage.settings._ENV_PROVIDED', frozenset({'LLM_URL'}))
    path = tmp_path / 'settings.json'
    fields = {f['key']: f for f in settings.public_settings(path)['fields']}
    assert fields['LLM_URL']['source'] == 'environment' and fields['LLM_URL']['editable'] is False
    with pytest.raises(ApiError) as caught:
        settings.update_settings(path, {'LLM_URL': 'http://override/v1'})
    assert caught.value.status == 422
    assert os.environ['LLM_URL'] == 'http://from-env/v1'
    # A saved value never shadows the environment, even if one is already on disk.
    path.write_text(json.dumps({'LLM_URL': 'http://stale/v1'}))
    settings.load_settings(path)
    assert os.environ['LLM_URL'] == 'http://from-env/v1'


def test_update_rejects_an_unknown_key(clean, tmp_path):
    with pytest.raises(ApiError) as caught:
        settings.update_settings(tmp_path / 's.json', {'SHELL': '/bin/sh'})
    assert caught.value.status == 422


def test_health_names_required_checks_and_the_features_the_rest_affect(clean, tmp_path):
    report = settings.health(tmp_path / 'report')
    by_id = {c['id']: c for c in report['checks']}
    assert by_id['storage']['status'] == 'ok' and by_id['storage']['required'] is True
    assert {'nmap', 'storage', 'metasploit', 'llm', 'index'} <= set(by_id)
    assert by_id['llm']['status'] == 'warn' and by_id['llm']['feature']
    assert report['ok'] == (not report['blocking'])


@pytest.mark.skipif(
    hasattr(os, 'geteuid') and os.geteuid() == 0,
    reason='root bypasses directory permissions, so a read-only dir is still writable',
)
def test_health_blocks_when_the_data_directory_is_not_writable(clean, tmp_path):
    blocked = tmp_path / 'ro'
    blocked.mkdir()
    blocked.chmod(0o500)
    try:
        report = settings.health(blocked / 'sub')
        assert 'storage' in report['blocking'] and report['ok'] is False
    finally:
        blocked.chmod(0o700)


def test_test_llm_reports_when_nothing_is_configured(clean):
    assert settings.test_llm()['ok'] is False


# ---------------------------------------------------------------- HTTP surface


@pytest.fixture()
def client(tmp_path, monkeypatch):
    for key in KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr('engage.settings._ENV_PROVIDED', frozenset())
    application = Flask(__name__)
    application.register_blueprint(create_engage_blueprint(
        ui_root=UI_ROOT, data_file=tmp_path / 'engage-db.json', report_root=tmp_path / 'report'))
    application.config['TESTING'] = True
    return application.test_client()


def _as(client, user_id):
    assert client.post('/api/session', json={'userId': user_id}).status_code == 200
    return client


def test_health_is_readable_without_special_permission(client):
    _as(client, 'usr_reader')
    assert client.get('/api/health').status_code == 200


def test_settings_require_an_administrator_or_operator(client):
    _as(client, 'usr_reader')
    assert client.get('/api/settings').status_code == 403
    assert client.put('/api/settings', json={'LLM_MODEL': 'm'}).status_code == 403
    _as(client, 'usr_operator')
    assert client.get('/api/settings').status_code == 200
    saved = client.put('/api/settings', json={'LLM_MODEL': 'm9'})
    assert saved.status_code == 200
    assert [f for f in saved.get_json()['fields'] if f['key'] == 'LLM_MODEL'][0]['value'] == 'm9'
