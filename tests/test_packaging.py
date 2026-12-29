"""Checks that a locally built image carries no scan results or credentials."""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / 'build' / 'final_image' / 'Dockerfile'
DOCKERIGNORE = ROOT / '.dockerignore'

# The image's own test stage copies the tests but not these build files.
pytestmark = pytest.mark.skipif(not DOCKERFILE.is_file(), reason='build files are not in this tree')


def test_scan_results_and_secrets_stay_out_of_the_build_context():
    ignored = {line.strip() for line in DOCKERIGNORE.read_text().splitlines()}
    assert {'report/', '.env', '.venv/', '**/node_modules/'} <= ignored


def test_the_image_does_not_copy_scan_results():
    copies = [line for line in DOCKERFILE.read_text().splitlines() if line.startswith('COPY')]
    assert copies and not any('report' in line.split() or './report' in line for line in copies)


def test_the_image_listens_where_a_published_port_can_reach_it():
    assert 'VULNMAPAI_HOST=0.0.0.0' in DOCKERFILE.read_text()


COMPOSE = ROOT / 'compose.yml'
LAUNCH_SH = ROOT / 'launch.sh'
LAUNCH_PS1 = ROOT / 'launch.ps1'


def test_the_image_builds_the_ui_and_ships_it():
    text = DOCKERFILE.read_text()
    assert 'AS ui' in text and 'npm run build' in text, 'the client is built in-image'
    assert 'COPY --from=ui /ui/dist ./ui/dist' in text, 'the built client is copied in'
    assert 'VULNMAPAI_DATA_DIR=/data' in text, 'state lives on one mounted volume'


def test_compose_publishes_only_to_loopback_with_protection_on():
    text = COMPOSE.read_text()
    assert '127.0.0.1:1337:1337' in text, 'the port must not be exposed beyond this machine'
    assert 'VULNMAPAI_AUTH: "local"' in text, 'access protection is on by default'
    assert '/data' in text and 'vulnmapai-data' in text, 'state is on a named volume'
    assert 'healthcheck' in text


def test_launchers_exist_for_the_major_platforms():
    assert LAUNCH_SH.is_file() and LAUNCH_PS1.is_file()
    import os
    import stat
    assert stat.S_IMODE(LAUNCH_SH.stat().st_mode) & stat.S_IXUSR, 'launch.sh must be executable'
    assert 'compose up' in LAUNCH_SH.read_text()
    assert 'compose up' in LAUNCH_PS1.read_text()
