"""Tests for what survives a restart: an unusable database, and jobs cut short by one."""

import json
import os
from pathlib import Path

import pytest
from flask import Flask

from engage.core import Context
from engage.jobs import INTERRUPTED, recover_interrupted_jobs
from engage.web import create_engage_blueprint
from orchestration.run_store import create_scan_run

UI_ROOT = Path(__file__).resolve().parents[1] / 'ui'


def _database(run_id=None):
    """A saved database holding one unfinished and one finished job of each kind."""
    return {'version': 1, 'users': [], 'engagements': {'eng_a': {
        'meta': {'revision': 1},
        'discoveries': {
            'dsc_live': {'id': 'dsc_live', 'status': 'running', 'stage': 'Scanning', 'runId': run_id,
                         'error': None},
            'dsc_done': {'id': 'dsc_done', 'status': 'complete', 'stage': 'Done', 'runId': None,
                         'error': None}},
        'moduleRuns': {
            'mrun_live': {'id': 'mrun_live', 'status': 'running', 'stage': 'Running', 'error': None},
            'mrun_done': {'id': 'mrun_done', 'status': 'failed', 'stage': 'Failed',
                          'error': {'code': 'module_run_failed', 'message': 'kept'}}},
    }}}


def _client(tmp_path, data_file):
    application = Flask(__name__)
    application.register_blueprint(create_engage_blueprint(
        ui_root=UI_ROOT, data_file=data_file, report_root=tmp_path / 'report'))
    return application.test_client()


@pytest.mark.parametrize('content', [
    '{"version": 1, "engag', '{"version": 2, "engagements": {}}', '[]', ''])
def test_an_unusable_database_is_kept_when_the_workspace_saves(tmp_path, content):
    data_file = tmp_path / 'engage-db.json'
    data_file.write_text(content)
    ctx = Context(data_file=str(data_file))

    assert ctx.load() is False
    ctx.save_now()

    backups = list(tmp_path.glob('engage-db.json.corrupt-*'))
    assert [path.read_text() for path in backups] == [content]
    assert backups[0].name in ctx.storage_notice
    assert json.loads(data_file.read_text())['version'] == 1, 'the new workspace still saves'


def test_nothing_is_saved_when_the_unusable_database_cannot_be_moved(tmp_path, monkeypatch):
    data_file = tmp_path / 'engage-db.json'
    data_file.write_text('broken')

    def refuse(_source, _target):
        raise PermissionError('read-only directory')

    monkeypatch.setattr(os, 'rename', refuse)
    ctx = Context(data_file=str(data_file))
    assert ctx.load() is False
    ctx.save_now()

    assert data_file.read_text() == 'broken'
    assert 'not being saved' in ctx.storage_notice


def test_a_missing_or_healthy_database_raises_no_notice(tmp_path):
    data_file = tmp_path / 'engage-db.json'
    assert Context(data_file=str(data_file)).load() is False
    data_file.write_text(json.dumps(_database()))
    ctx = Context(data_file=str(data_file))
    assert ctx.load() is True
    assert ctx.storage_notice == ''
    assert list(tmp_path.glob('*.corrupt-*')) == []


def test_the_client_is_told_when_the_workspace_was_unreadable(tmp_path):
    data_file = tmp_path / 'engage-db.json'
    data_file.write_text('broken')
    notice = _client(tmp_path, data_file).get('/api/capabilities').get_json()['storageNotice']
    assert 'could not be read' in notice
    assert str(tmp_path) not in notice, 'the notice names the file, not where the server keeps it'


def test_only_unfinished_jobs_are_marked_interrupted():
    ctx = Context()
    ctx.db = _database()
    assert recover_interrupted_jobs(ctx) == 2
    doc = ctx.db['engagements']['eng_a']
    assert doc['discoveries']['dsc_live']['status'] == INTERRUPTED
    assert doc['moduleRuns']['mrun_live']['status'] == INTERRUPTED
    assert 'check the target' in doc['moduleRuns']['mrun_live']['error']['message']
    assert doc['discoveries']['dsc_done']['status'] == 'complete'
    assert doc['moduleRuns']['mrun_done']['error']['message'] == 'kept'
    assert recover_interrupted_jobs(ctx) == 0


def test_recovery_waits_for_the_first_request_and_runs_once(tmp_path):
    """Importing the application must not touch jobs another server may still be running."""
    run = create_scan_run(tmp_path / 'report', ['192.0.2.10'])
    other = create_scan_run(tmp_path / 'report', ['192.0.2.11'])
    data_file = tmp_path / 'engage-db.json'
    data_file.write_text(json.dumps(_database(run.id)))

    client = _client(tmp_path, data_file)
    from engage import web
    ctx = web.ENGAGE_STATE.ctx
    job = ctx.db['engagements']['eng_a']['discoveries']['dsc_live']
    assert job['status'] == 'running'

    client.get('/api/session')
    assert job['status'] == INTERRUPTED
    assert json.loads((run.directory / 'run.json').read_text())['status'] == 'failed'
    assert json.loads((other.directory / 'run.json').read_text())['status'] == 'running', \
        'a run no interrupted job owns may belong to a scan in another process'

    # A job this process starts later is live, so a later request leaves it alone.
    job['status'] = 'running'
    client.get('/api/session')
    assert job['status'] == 'running'


def test_a_missing_run_directory_does_not_stop_recovery(tmp_path):
    ctx = Context()
    ctx.db = _database('20260101T000000000000Z')
    assert recover_interrupted_jobs(ctx, tmp_path) == 2
