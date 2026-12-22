"""Turn a finished scan run into an Engage engagement.

A run directory holds `run.json` (targets, coverage, advisories) and one `<host>_<port>.json`
per service, plus the nmap XML from both passes. This module reads those files and produces the
normalized records the importers already understand, so a real scan lands in the graph through
the same reconciliation path as any imported artifact.

Two things are deliberately conservative:

* The service file is the record. A service the scan found but never finished a report for still
  appears as a target and a coverage note, not as a finding.
* Advisories become attributed observations and potential findings, never confirmed ones. A CVE
  match is version correlation, which is not proof the host is affected.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from orchestration.run_store import (
    RUN_FILE, list_runs, read_run_record, run_directory, service_filenames,
)

_UDP_SUFFIX = '_udp'
_SEVERITY_RANK = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'informational': 4, 'unknown': 5}


def slug_for(run_id):
    """
    Builds a stable engagement identifier for a run.

    Args:
        run_id (str): Run directory name.

    Returns:
        str: An identifier usable in a URL.
    """
    return re.sub(r'[^a-z0-9]+', '-', str(run_id).lower()).strip('-')


def engagement_name_for(run):
    """
    Builds a readable engagement name from a run summary.

    Args:
        run (dict): A summary from `list_runs`.

    Returns:
        str: Display name.
    """
    targets = run.get('targets') or ['(no target recorded)']
    joined = ', '.join(targets)
    if len(joined) > 60:
        joined = '{}…'.format(joined[:59])
    return 'Scan {} — {}'.format(run['id'], joined)


def _service_identity(payload):
    """Reads the identity block from a stored service report."""
    finding = payload.get('finding') if isinstance(payload, dict) else None
    identity = finding.get('identity') if isinstance(finding, dict) else None
    return identity if isinstance(identity, dict) else {}


def _severity_from_advisory(record):
    """
    Maps an advisory record's CVSS severity onto the closed severity vocabulary.

    Args:
        record (dict): An advisory record from `run.json`.

    Returns:
        str: One of `critical`, `high`, `medium`, `low`, `informational`, `unknown`.
    """
    score = record.get('score')
    severity = None
    if isinstance(score, dict):
        severity = score.get('severity')
        if not severity and isinstance(score.get('score'), (int, float)):
            value = float(score['score'])
            severity = ('critical' if value >= 9.0 else 'high' if value >= 7.0
                        else 'medium' if value >= 4.0 else 'low' if value > 0 else 'informational')
    if isinstance(severity, str) and severity.lower() in _SEVERITY_RANK:
        return severity.lower()
    return 'unknown'


def _cvss_from_advisory(record):
    """Reads a CVSS score and vector from an advisory record."""
    score = record.get('score')
    if not isinstance(score, dict) or not isinstance(score.get('score'), (int, float)):
        return None
    vector = score.get('vector') or ''
    version = '4.0' if str(vector).startswith('CVSS:4') else (
        '3.1' if str(vector).startswith('CVSS:3.1') else (
            '3.0' if str(vector).startswith('CVSS:3.0') else '2.0'))
    return {'score': float(score['score']), 'vector': str(vector), 'version': version}


def _observations_for_service(payload, host, port, protocol, observed_at):
    """
    Turns one service report into observations and an optional advisory finding.

    Args:
        payload (dict): The stored service report.
        host (str): Host the report belongs to.
        port (int): Port number.
        protocol (str): `tcp` or `udp`.
        observed_at (str): When the scan observed it.

    Returns:
        tuple: `(records, findings)` where findings are normalized finding records.
    """
    records = []
    findings = []
    identity = _service_identity(payload)
    script = identity.get('script') if isinstance(identity.get('script'), dict) else {}
    for script_id, output in sorted(script.items()):
        text = str(output)
        if not text.strip():
            continue
        records.append({
            'type': 'observation', 'asset': host, 'observedAt': observed_at, 'port': port,
            'transport': protocol, 'obsKind': 'nse:{}'.format(str(script_id)[:50]),
            'title': 'NSE {}'.format(str(script_id)[:50]),
            'value': {'output': text[:4000]},
        })
    finding = payload.get('finding') if isinstance(payload.get('finding'), dict) else {}
    for key, label in (('discoveries', 'What the scan discovered'),
                       ('advise', 'Suggested next step')):
        text = payload.get(key)
        if isinstance(text, str) and text.strip():
            records.append({
                'type': 'observation', 'asset': host, 'observedAt': observed_at, 'port': port,
                'transport': protocol, 'obsKind': 'analysis:{}'.format(key),
                'title': '{} — {}/{}'.format(label, port, protocol),
                'value': {'text': text[:4000]},
            })
    reason = finding.get('advisory_reason')
    if isinstance(reason, str) and reason.strip():
        records.append({
            'type': 'observation', 'asset': host, 'observedAt': observed_at, 'port': port,
            'transport': protocol, 'obsKind': 'advisory:skipped',
            'title': 'Advisory lookup for {}/{}'.format(port, protocol),
            'value': {'reason': reason[:2000]},
        })
    match_note = finding.get('advisory_match')
    if isinstance(match_note, str) and match_note.strip():
        records.append({
            'type': 'observation', 'asset': host, 'observedAt': observed_at, 'port': port,
            'transport': protocol, 'obsKind': 'advisory:match-note',
            'title': 'Advisory match scope for {}/{}'.format(port, protocol),
            'value': {'note': match_note[:2000]},
        })
    candidates = finding.get('candidates') if isinstance(finding.get('candidates'), list) else []
    confirmed = [item.get('path') for item in candidates
                 if isinstance(item, dict) and item.get('version_confirmed')]
    if candidates:
        records.append({
            'type': 'observation', 'asset': host, 'observedAt': observed_at, 'port': port,
            'transport': protocol, 'obsKind': 'metasploit:candidates',
            'title': 'Ranked Metasploit candidates for {}/{}'.format(port, protocol),
            'value': {
                'candidates': ['{} (relevance {:.2f}){}'.format(
                    item.get('path'), float(item.get('relevance') or 0),
                    ' [version-confirmed]' if item.get('version_confirmed') else '')
                    for item in candidates[:40] if isinstance(item, dict) and item.get('path')],
                'versionConfirmed': [path for path in confirmed if path][:40],
            },
        })
    proof = finding.get('proof_of_concept')
    if isinstance(proof, str) and proof.strip():
        records.append({
            'type': 'observation', 'asset': host, 'observedAt': observed_at, 'port': port,
            'transport': protocol, 'obsKind': 'metasploit:proof-of-concept',
            'title': 'Authorized module returned a session on {}/{}'.format(port, protocol),
            'value': {'session': proof[:2000]},
        })
    return records, findings


def advisory_records(run, host, port):
    """
    Returns the advisories `run.json` stored for one service.

    Args:
        run (dict): The run record.
        host (str): Host identifier.
        port (int): Port number.

    Returns:
        list: Advisory records whose `ports` include this port.
    """
    stored = (run.get('advisories') or {}).get(str(host)) or []
    return [item for item in stored if isinstance(item, dict) and port in (item.get('ports') or [])]


def finding_for_advisory(record, host, port, protocol, observed_at):
    """
    Builds a potential finding from one advisory record.

    Args:
        record (dict): An advisory record.
        host (str): Host identifier.
        port (int): Port number.
        protocol (str): `tcp` or `udp`.
        observed_at (str): Observation time.

    Returns:
        dict: A normalized finding record.
    """
    advisory_id = str(record.get('id') or 'unknown')
    cve = [advisory_id.upper()] if advisory_id.upper().startswith('CVE-') else []
    summary = record.get('summary') or record.get('title') or advisory_id
    return {
        'type': 'finding', 'asset': host, 'observedAt': observed_at, 'port': port,
        'transport': protocol,
        'key': 'advisory:{}'.format(advisory_id),
        'title': '{} on {}/{}'.format(advisory_id, port, protocol),
        'severity': _severity_from_advisory(record),
        'severitySource': 'Attributed to {}; not independently assessed'.format(record.get('source') or 'an advisory source'),
        'severityRationale': 'Severity is taken from the advisory. It has not been adjusted for this asset.',
        'description': str(summary)[:5000],
        'impact': 'Recorded from an advisory that matched this service by product and version. '
                  'The affected build has not been confirmed.',
        'recommendation': 'Confirm the deployed version with the service owner, then apply the vendor fix '
                          'for {} if the advisory applies.'.format(advisory_id),
        'limitations': 'Version correlation only. No test of the weakness was performed, and a reported '
                       'version can be inaccurate or backported.',
        'cve': cve,
        'cwe': [str(item).upper() for item in (record.get('cwe') or [])
                if re.match(r'^CWE-\d{1,5}$', str(item).upper())],
        'cvss': _cvss_from_advisory(record),
        'exposure': 'unknown',
        'assetImportance': 'unknown',
    }


def records_for_run(report_root, run_id):
    """
    Reads one run directory and returns normalized records for import.

    Args:
        report_root (Path): The directory holding every run.
        run_id (str): Run directory name.

    Returns:
        tuple: `(records, warnings)`.

    Raises:
        FileNotFoundError: When the run does not exist.
    """
    directory = run_directory(report_root, run_id)
    run = read_run_record(directory) or {}
    warnings = []
    status = run.get('status')
    if status == 'running':
        warnings.append('This run was still in progress when it was imported; its results may be incomplete.')
    start = run.get('start') if isinstance(run.get('start'), str) else None
    finish = run.get('finish') if isinstance(run.get('finish'), str) else None
    observed_at = finish or start or '1970-01-01T00:00:00+00:00'
    records = []

    coverage_hosts = set()
    for row in run.get('coverage') or []:
        if isinstance(row, dict) and isinstance(row.get('host'), str):
            coverage_hosts.add(row['host'])
            records.append({'type': 'host', 'asset': row['host'], 'observedAt': observed_at})
            requested = row.get('ports_requested')
            open_ports = row.get('ports_open') or []
            summary = 'Requested {} {} port{}; {} open.'.format(
                requested if isinstance(requested, int) else 'an unknown number of',
                '/'.join(row.get('protocols') or ['tcp']),
                '' if requested == 1 else 's', len(open_ports))
            records.append({
                'type': 'observation', 'asset': row['host'], 'observedAt': observed_at,
                'obsKind': 'coverage', 'title': 'Scan coverage',
                'value': {
                    'summary': summary,
                    'portsRequested': requested if isinstance(requested, int) else None,
                    'portsOpen': ['{}/{}'.format(item.get('port'), item.get('protocol'))
                                  for item in open_ports if isinstance(item, dict)],
                    'osMatch': row.get('os_match') or None,
                },
            })
            for service in row.get('services') or []:
                if not isinstance(service, dict):
                    continue
                records.append({
                    'type': 'observation', 'asset': row['host'], 'observedAt': observed_at,
                    'port': service.get('port'), 'transport': service.get('protocol') or 'tcp',
                    'obsKind': 'coverage:service', 'title': 'Advisory lookup and ranking',
                    'value': {
                        'advisoryLookup': service.get('advisory_lookup'),
                        'advisoryReason': service.get('advisory_reason') or None,
                        'ranking': service.get('ranking'),
                    },
                })

    seen_hosts = set()
    for filename in service_filenames(directory):
        path = directory / filename
        try:
            payload = json.loads(path.read_text())
        except (OSError, ValueError):
            warnings.append('{} could not be read and was skipped.'.format(filename))
            continue
        if not isinstance(payload, dict):
            warnings.append('{} is not a service report and was skipped.'.format(filename))
            continue
        identity = _service_identity(payload)
        host = identity.get('host')
        port = identity.get('port')
        if not isinstance(host, str) or not isinstance(port, int):
            warnings.append('{} has no host or port and was skipped.'.format(filename))
            continue
        protocol = 'udp' if identity.get('protocol') == 'udp' or filename.endswith('{}.json'.format(_UDP_SUFFIX)) else 'tcp'
        if host not in seen_hosts:
            seen_hosts.add(host)
            records.append({'type': 'host', 'asset': host, 'observedAt': observed_at})
        product = identity.get('product') or None
        version = identity.get('version') or None
        records.append({
            'type': 'service', 'asset': host, 'observedAt': observed_at, 'port': port,
            'transport': protocol, 'name': identity.get('service') or None,
            'product': product, 'version': version,
            'confidence': 'high' if (product and version) else ('medium' if product else 'low'),
        })
        if product:
            records.append({
                'type': 'technology', 'asset': host, 'observedAt': observed_at, 'port': port,
                'transport': protocol, 'name': product, 'version': version,
                'confidence': 'high' if version else 'medium',
            })
        extra, _ = _observations_for_service(payload, host, port, protocol, observed_at)
        records.extend(extra)
        for advisory in advisory_records(run, host, port):
            records.append(finding_for_advisory(advisory, host, port, protocol, observed_at))

    for host in coverage_hosts - seen_hosts:
        if not any(item.get('asset') == host and item.get('type') == 'service' for item in records):
            warnings.append('{} had no finished service report; only its coverage is recorded.'.format(host))
    return records, warnings


def fixture_document(records, run_id):
    """
    Wraps normalized records in the fixture envelope the importer reads.

    Args:
        records (list): Normalized records.
        run_id (str): Run directory name, recorded as the producing tool version.

    Returns:
        str: JSON text.
    """
    return json.dumps({
        'format': 'vulnmapai-fixture',
        'version': 1,
        'tool': 'vulnmapai',
        'toolVersion': run_id,
        'records': records,
    }, indent=1)


def run_summaries(report_root):
    """
    Lists runs that have a record, newest first.

    Args:
        report_root (Path): The directory holding every run.

    Returns:
        list: Run summaries from `list_runs`.
    """
    return list_runs(Path(report_root))
