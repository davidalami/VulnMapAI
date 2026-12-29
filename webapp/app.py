"""The Flask application: it hosts the Engage workspace and its API.

VulnMapAI is browser-only. This module builds the app, mounts the workspace blueprint (which serves
`/engage`, the `/api` surface, the built client under `/assets`, and access protection), and points
the site root at the workspace. There is no server-rendered scan viewer any more; a saved run is read
inside Engage.
"""

import os
from pathlib import Path

from flask import Flask, redirect

from config import PROJECT_ROOT, REPORT_DIR
from engage.web import create_engage_blueprint

app = Flask(__name__)

app.config['REPORT_FOLDER'] = str(REPORT_DIR.absolute())

ENGAGE_UI_ROOT = PROJECT_ROOT / 'ui'
ENGAGE_DATA_FILE = REPORT_DIR / 'engage-db.json'

app.register_blueprint(create_engage_blueprint(
    ui_root=ENGAGE_UI_ROOT,
    data_file=ENGAGE_DATA_FILE,
    report_root=REPORT_DIR,
    latency_ms=int(os.environ.get('ENGAGE_LATENCY_MS', '0') or 0),
))


@app.route('/')
def home():
    """
    Sends the site root to the workspace.

    Returns:
        A redirect to `/engage`.
    """
    return redirect('/engage')


if __name__ == '__main__':
    app.run()
