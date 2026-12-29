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
    assert 'ENV VULNMAPAI_HOST=0.0.0.0' in DOCKERFILE.read_text()
