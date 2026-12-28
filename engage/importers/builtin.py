"""The importers themselves: normalized fixture JSON, Nmap XML and ffuf JSON."""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from engage.contracts import SEVERITIES
from engage.core import to_iso
from engage.importers.xml import XmlError, child_of, children_of, parse_xml
from recon.nmap_identity import refine_service_identity


class ImportFormatError(Exception):
    """An artifact that this importer cannot read."""


_PORT_RE = re.compile(r'^\d+$')
_CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')
_CWE_RE = re.compile(r'^CWE-\d{1,5}$')
_METHOD_RE = re.compile(r'^[A-Z]{3,10}$')


def _clip(value, limit):
    """Returns text truncated to `limit`, or None for a missing value."""
    if value is None:
        return None
    return str(value)[:limit]


def _nmap_port_evidence(service_attrs, script_nodes):
    """Joins ``servicefp`` and NSE output for identity refinement."""
    parts = []
    fingerprint = service_attrs.get('servicefp')
    if fingerprint:
        parts.append(fingerprint)
    for script in script_nodes:
        output = script.attrs.get('output')
        if output:
            parts.append(output)
    return '\n'.join(parts)


def _port(value):
    """Returns a valid port number, or None."""
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if 1 <= number <= 65535 else None


def _when(value, fallback):
    """
    Converts an observed timestamp.

    Nmap and ffuf write epoch seconds, and XML attributes arrive as text, so a numeric string is
    read as a Unix timestamp before it is treated as an ISO date.

    Args:
        value: Candidate timestamp.
        fallback (str): Used when the value cannot be read.

    Returns:
        str: An ISO-8601 timestamp.
    """
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return to_iso(int(text), fallback)
    return to_iso(value, fallback)


# --------------------------------------------------------------------------- normalized fixture


def _validate_record(raw, fallback_time):
    """
    Validates one normalized fixture record.

    Args:
        raw: The record as written in the artifact.
        fallback_time (str): Timestamp used when the record has none.

    Returns:
        dict: `{'record': ...}` or `{'error': ...}`.
    """
    if not isinstance(raw, dict):
        return {'error': 'record is not an object'}
    asset = raw.get('asset')
    if not isinstance(asset, str) or not asset:
        return {'error': 'record has no asset identifier'}
    base = {'type': raw.get('type'), 'asset': asset, 'observedAt': _when(raw.get('observedAt'), fallback_time)}

    def service_fields():
        if raw.get('port') is None:
            return {}
        number = _port(raw['port'])
        if number is None:
            return None
        return {'port': number, 'transport': 'udp' if raw.get('transport') == 'udp' else 'tcp'}

    kind = raw.get('type')
    if kind == 'host':
        return {'record': dict(base)}
    if kind == 'service':
        fields = service_fields()
        if fields is None or 'port' not in fields:
            return {'error': 'service record needs a valid port'}
        confidence = raw.get('confidence') if raw.get('confidence') in ('high', 'medium', 'low') else 'unknown'
        record = dict(base, **fields)
        record.update({
            'name': _clip(raw.get('name'), 80), 'product': _clip(raw.get('product'), 120),
            'version': _clip(raw.get('version'), 80), 'confidence': confidence,
        })
        return {'record': record}
    if kind == 'technology':
        fields = service_fields()
        if fields is None:
            return {'error': 'technology record has an invalid port'}
        name = raw.get('name')
        if not isinstance(name, str) or not name.strip():
            return {'error': 'technology record needs a name'}
        confidence = raw.get('confidence') if raw.get('confidence') in ('high', 'medium', 'low') else 'unknown'
        record = dict(base, **fields)
        record.update({'name': name.strip()[:120], 'version': _clip(raw.get('version'), 80),
                       'confidence': confidence})
        return {'record': record}
    if kind == 'endpoint':
        fields = service_fields()
        if fields is None or 'port' not in fields:
            return {'error': 'endpoint record needs a valid port'}
        path = raw.get('path')
        if not isinstance(path, str) or not path.startswith('/'):
            return {'error': 'endpoint record needs a path starting with /'}
        record = dict(base, **fields)
        record.update({
            'method': raw['method'] if _METHOD_RE.match(raw.get('method') or '') else 'GET',
            'path': path[:300],
            'statusCode': raw.get('statusCode') if isinstance(raw.get('statusCode'), int) else None,
            'contentLength': raw.get('contentLength') if isinstance(raw.get('contentLength'), int) else None,
            'serviceName': _clip(raw.get('serviceName'), 40),
        })
        return {'record': record}
    if kind == 'observation':
        fields = service_fields()
        if fields is None:
            return {'error': 'observation record has an invalid port'}
        title = raw.get('title')
        if not isinstance(title, str) or not title.strip():
            return {'error': 'observation record needs a title'}
        value = {}
        if isinstance(raw.get('value'), dict):
            for index, (key, item) in enumerate(raw['value'].items()):
                if index >= 30:
                    break
                if item is None or isinstance(item, (str, int, float, bool)):
                    value[key[:60]] = item[:4000] if isinstance(item, str) else item
                elif isinstance(item, list):
                    value[key[:60]] = [str(entry)[:300] for entry in item[:50]]
        record = dict(base, **fields)
        record.update({'obsKind': _clip(raw.get('obsKind') or 'note', 60), 'title': title.strip()[:160],
                       'value': value})
        return {'record': record}
    if kind == 'finding':
        fields = service_fields()
        if fields is None:
            return {'error': 'finding record has an invalid port'}
        key = raw.get('key')
        if not isinstance(key, str) or not key:
            return {'error': 'finding record needs a stable key'}
        title = raw.get('title')
        if not isinstance(title, str) or not title.strip():
            return {'error': 'finding record needs a title'}

        def identifiers(value, pattern):
            if not isinstance(value, list):
                return []
            return [str(item).upper() for item in value if pattern.match(str(item).upper())]

        cve = identifiers(raw.get('cve'), _CVE_RE)
        cvss = raw.get('cvss')
        epss = raw.get('epss')
        kev = raw.get('kev')
        record = dict(base, **fields)
        record.update({
            'key': key[:120], 'title': title.strip()[:200],
            'severity': raw.get('severity') if raw.get('severity') in SEVERITIES else 'unknown',
            'severitySource': _clip(raw.get('severitySource'), 200) or '',
            'severityRationale': _clip(raw.get('severityRationale'), 2000) or '',
            'description': _clip(raw.get('description'), 5000) or '',
            'impact': _clip(raw.get('impact'), 3000) or '',
            'recommendation': _clip(raw.get('recommendation'), 3000) or '',
            'limitations': _clip(raw.get('limitations'), 3000) or '',
            'cve': cve, 'cwe': identifiers(raw.get('cwe'), _CWE_RE),
            'cveStatus': 'listed' if cve else ('not-applicable' if raw.get('cveStatus') == 'not-applicable'
                                               else 'unknown'),
            'cvss': {'score': cvss['score'], 'vector': _clip(cvss.get('vector'), 200) or '',
                     'version': _clip(cvss.get('version'), 10) or ''}
                    if isinstance(cvss, dict) and isinstance(cvss.get('score'), (int, float)) else None,
            'epss': {'value': epss['value'], 'date': _clip(epss.get('date'), 30) or '',
                     'source': _clip(epss.get('source'), 120) or ''}
                    if isinstance(epss, dict) and isinstance(epss.get('value'), (int, float)) else None,
            'kev': {'listed': kev['listed'], 'source': _clip(kev.get('source'), 120) or '',
                    'date': _clip(kev.get('date'), 30) or ''}
                   if isinstance(kev, dict) and isinstance(kev.get('listed'), bool) else None,
            'exposure': raw.get('exposure') if raw.get('exposure') in ('internet-facing', 'internal') else 'unknown',
            'assetImportance': raw.get('assetImportance') if raw.get('assetImportance') in ('high', 'medium', 'low')
                               else 'unknown',
        })
        return {'record': record}
    if kind == 'evidence':
        fields = service_fields()
        if fields is None:
            return {'error': 'evidence record has an invalid port'}
        title = raw.get('title')
        text = raw.get('text')
        if not isinstance(title, str) or not isinstance(text, str) or not text:
            return {'error': 'evidence record needs a title and text'}
        record = dict(base, **fields)
        record.update({'title': title[:200], 'text': text[:200_000],
                       'findingKey': _clip(raw.get('findingKey'), 120),
                       'relationship': 'contradicts' if raw.get('relationship') == 'contradicts' else 'supports'})
        return {'record': record}
    return {'error': 'unsupported record type "{}"'.format(str(kind)[:40])}


def _parse_fixture(text, now):
    """
    Parses the normalized fixture format.

    Args:
        text (str): Artifact text.
        now (str): Fallback timestamp.

    Returns:
        dict: Normalized output.
    """
    try:
        doc = json.loads(text)
    except ValueError as error:
        raise ImportFormatError('Not valid JSON: {}'.format(error))
    if not isinstance(doc, dict) or doc.get('format') != 'vulnmapai-fixture':
        raise ImportFormatError('Missing "format": "vulnmapai-fixture".')
    if str(doc.get('version')) != '1':
        raise ImportFormatError('Unsupported fixture version "{}". Supported: 1.'.format(doc.get('version')))
    if not isinstance(doc.get('records'), list):
        raise ImportFormatError('"records" must be a list.')
    out = {
        'format': {'name': 'vulnmapai-fixture', 'version': '1',
                   'tool': _clip(doc.get('tool'), 80), 'toolVersion': _clip(doc.get('toolVersion'), 40)},
        'records': [], 'warnings': [], 'unsupported': [],
    }
    fallback = _when(doc.get('generatedAt'), now)
    for index, raw in enumerate(doc['records'][:5000]):
        validated = _validate_record(raw, fallback)
        if validated.get('record'):
            out['records'].append(validated['record'])
        else:
            out['unsupported'].append({'record': 'records[{}]'.format(index),
                                       'reason': validated.get('error')})
    if len(doc['records']) > 5000:
        out['warnings'].append('Only the first 5000 of {} records were read.'.format(len(doc['records'])))
    return out


FIXTURE_IMPORTER = {
    'id': 'vulnmapai-fixture',
    'name': 'VulnMapAI normalized fixture (JSON)',
    'description': 'Synthetic or manually prepared records already in the common observation schema. '
                   'Intended for demos and tests.',
    'accepts': ['.json'],
    'formatVersions': 'vulnmapai-fixture version 1',
    'limitations': [
        'Records are trusted to describe what was observed; nothing is verified against the asset.',
        'Imported findings are recorded as unreviewed until an operator or reviewer makes a validation decision.',
    ],
    'detect': lambda text: re.search(r'"format"\s*:\s*"vulnmapai-fixture"', text[:2000]) is not None,
    'parse': _parse_fixture,
}


# --------------------------------------------------------------------------- Nmap XML


def _parse_nmap(text, now):
    """
    Parses Nmap XML output into hosts, services, technologies and NSE observations.

    Args:
        text (str): Artifact text.
        now (str): Fallback timestamp.

    Returns:
        dict: Normalized output.
    """
    try:
        doc = parse_xml(text)
    except XmlError as error:
        raise ImportFormatError('Could not read XML: {}'.format(error))
    run = child_of(doc, 'nmaprun')
    if run is None:
        raise ImportFormatError('Root element <nmaprun> not found. Is this Nmap XML output (-oX)?')
    out = {
        'format': {'name': 'nmaprun', 'version': _clip(run.attrs.get('xmloutputversion'), 20),
                   'tool': _clip(run.attrs.get('scanner') or 'nmap', 40),
                   'toolVersion': _clip(run.attrs.get('version'), 20)},
        'records': [], 'warnings': [], 'unsupported': [],
    }
    run_time = _when(run.attrs.get('start'), now)
    non_open = 0
    down = 0
    for host in children_of(run, 'host'):
        status = child_of(host, 'status')
        if status is not None and status.attrs.get('state') and status.attrs['state'] != 'up':
            down += 1
            continue
        address = next((item for item in children_of(host, 'address')
                        if item.attrs.get('addrtype') in ('ipv4', 'ipv6')), None)
        if address is None or not address.attrs.get('addr'):
            out['unsupported'].append({'record': 'host', 'reason': 'host has no IPv4/IPv6 address'})
            continue
        asset = address.attrs['addr']
        observed_at = _when(host.attrs.get('endtime'), run_time)
        out['records'].append({'type': 'host', 'asset': asset, 'observedAt': observed_at})
        names = child_of(host, 'hostnames')
        hostnames = [item.attrs.get('name') for item in children_of(names, 'hostname')] if names else []
        hostnames = [name for name in hostnames if name]
        if hostnames:
            out['records'].append({'type': 'observation', 'asset': asset, 'observedAt': observed_at,
                                   'obsKind': 'hostnames', 'title': 'Reported hostnames',
                                   'value': {'hostnames': hostnames[:20]}})
        ports = child_of(host, 'ports')
        for port_node in (children_of(ports, 'port') if ports else []):
            state = child_of(port_node, 'state')
            if state is None or state.attrs.get('state') != 'open':
                non_open += 1
                continue
            number = _port(port_node.attrs.get('portid'))
            if number is None:
                out['unsupported'].append({'record': 'port {}'.format(str(port_node.attrs.get('portid'))[:12]),
                                           'reason': 'invalid port number'})
                continue
            protocol = port_node.attrs.get('protocol')
            transport = 'udp' if protocol == 'udp' else 'tcp'
            if protocol and protocol not in ('tcp', 'udp'):
                out['unsupported'].append({'record': '{} {}/{}'.format(asset, number, protocol),
                                           'reason': 'unsupported transport protocol'})
                continue
            service = child_of(port_node, 'service')
            confidence = 'unknown'
            if service is not None:
                try:
                    conf = int(service.attrs.get('conf') or 0)
                except ValueError:
                    conf = 0
                confidence = 'high' if conf >= 8 else 'medium' if conf >= 5 else 'low'
            service_attrs = service.attrs if service is not None else {}
            script_nodes = children_of(port_node, 'script')
            service_name, service_product, service_version = refine_service_identity(
                service_attrs.get('name') or '',
                service_attrs.get('product'),
                service_attrs.get('version'),
                _nmap_port_evidence(service_attrs, script_nodes),
            )
            out['records'].append({
                'type': 'service', 'asset': asset, 'observedAt': observed_at, 'port': number,
                'transport': transport, 'name': _clip(service_name, 80),
                'product': _clip(service_product, 120),
                'version': _clip(service_version, 80), 'confidence': confidence,
            })
            if service_product:
                out['records'].append({
                    'type': 'technology', 'asset': asset, 'observedAt': observed_at, 'port': number,
                    'transport': transport, 'name': _clip(service_product, 120),
                    'version': _clip(service_version, 80), 'confidence': confidence,
                })
            for script in script_nodes:
                if not script.attrs.get('id'):
                    continue
                out['records'].append({
                    'type': 'observation', 'asset': asset, 'observedAt': observed_at, 'port': number,
                    'transport': transport, 'obsKind': 'nse:{}'.format(_clip(script.attrs['id'], 50)),
                    'title': 'NSE {}'.format(_clip(script.attrs['id'], 50)),
                    'value': {'output': (script.attrs.get('output') or '')[:4000]},
                })
        hostscript = child_of(host, 'hostscript')
        for script in (children_of(hostscript, 'script') if hostscript else []):
            if not script.attrs.get('id'):
                continue
            out['records'].append({
                'type': 'observation', 'asset': asset, 'observedAt': observed_at,
                'obsKind': 'nse:{}'.format(_clip(script.attrs['id'], 50)),
                'title': 'NSE {}'.format(_clip(script.attrs['id'], 50)),
                'value': {'output': (script.attrs.get('output') or '')[:4000]},
            })
        if child_of(host, 'os') is not None:
            out['unsupported'].append({'record': '{} OS detection'.format(asset),
                                       'reason': 'OS detection data is not imported'})
        if child_of(host, 'trace') is not None:
            out['unsupported'].append({'record': '{} traceroute'.format(asset),
                                       'reason': 'traceroute data is not imported'})
    if non_open:
        out['warnings'].append('{} closed or filtered port{} not imported.'.format(
            non_open, '' if non_open == 1 else 's'))
    if down:
        out['warnings'].append('{} host{} reported as down {} skipped.'.format(
            down, '' if down == 1 else 's', 'was' if down == 1 else 'were'))
    if not out['records']:
        out['warnings'].append('The report contains no hosts that are up.')
    return out


NMAP_IMPORTER = {
    'id': 'nmap-xml',
    'name': 'Nmap XML output (-oX)',
    'description': 'Hosts, open ports, service detection and NSE script output from an operator-produced '
                   'Nmap XML report.',
    'accepts': ['.xml'],
    'formatVersions': 'nmaprun XML; validated against synthetic samples shaped like Nmap 7.9x output',
    'limitations': [
        'Only open ports are imported; closed and filtered ports are counted in a warning.',
        'NSE script output is recorded as an observation. It is never converted into a finding automatically.',
        'OS detection, traceroute and timing data are not imported.',
    ],
    'detect': lambda text: re.search(r'<nmaprun[\s>]', text[:4000]) is not None,
    'parse': _parse_nmap,
}


# --------------------------------------------------------------------------- ffuf JSON


def _parse_ffuf(text, now):
    """
    Parses ffuf JSON results into endpoints under the matching service.

    Args:
        text (str): Artifact text.
        now (str): Fallback timestamp.

    Returns:
        dict: Normalized output.
    """
    try:
        doc = json.loads(text)
    except ValueError as error:
        raise ImportFormatError('Not valid JSON: {}'.format(error))
    if not isinstance(doc, dict) or not isinstance(doc.get('results'), list):
        raise ImportFormatError('Expected a top-level "results" list as written by ffuf -of json.')
    out = {'format': {'name': 'ffuf-json', 'version': None, 'tool': 'ffuf', 'toolVersion': None},
           'records': [], 'warnings': [], 'unsupported': []}
    observed_at = _when(doc.get('time'), now)
    config = doc.get('config') if isinstance(doc.get('config'), dict) else {}
    method = config.get('method') if _METHOD_RE.match(config.get('method') or '') else 'GET'
    if doc.get('commandline') is not None:
        out['warnings'].append('The commandline field was not imported.')
    seen_services = set()
    for index, result in enumerate(doc['results'][:2000]):
        if not isinstance(result, dict):
            out['unsupported'].append({'record': 'results[{}]'.format(index), 'reason': 'result is not an object'})
            continue
        try:
            parsed = urlsplit(str(result.get('url') or ''))
            if not parsed.hostname:
                raise ValueError('no host')
        except ValueError:
            out['unsupported'].append({'record': 'results[{}]'.format(index), 'reason': 'result has no valid url'})
            continue
        if parsed.scheme not in ('http', 'https'):
            out['unsupported'].append({'record': 'results[{}]'.format(index),
                                       'reason': 'unsupported scheme {}'.format(parsed.scheme or '(none)')})
            continue
        asset = parsed.hostname
        try:
            number = _port(parsed.port) if parsed.port else (443 if parsed.scheme == 'https' else 80)
        except ValueError:
            number = None
        if number is None:
            out['unsupported'].append({'record': 'results[{}]'.format(index), 'reason': 'invalid port'})
            continue
        key = '{}|{}'.format(asset, number)
        if key not in seen_services:
            seen_services.add(key)
            out['records'].append({
                'type': 'service', 'asset': asset, 'observedAt': observed_at, 'port': number,
                'transport': 'tcp', 'name': 'https' if parsed.scheme == 'https' else 'http',
                'product': None, 'version': None, 'confidence': 'low',
            })
        status = result.get('status')
        length = result.get('length')
        out['records'].append({
            'type': 'endpoint', 'asset': asset, 'observedAt': observed_at, 'port': number,
            'transport': 'tcp', 'method': method, 'path': (parsed.path or '/')[:300],
            'statusCode': status if isinstance(status, int) else None,
            'contentLength': length if isinstance(length, int) else None,
        })
    if len(doc['results']) > 2000:
        out['warnings'].append('Only the first 2000 of {} results were read.'.format(len(doc['results'])))
    return out


FFUF_IMPORTER = {
    'id': 'ffuf-json',
    'name': 'ffuf JSON output (-of json)',
    'description': 'Recorded web resources from an operator-produced ffuf JSON result file, mapped to '
                   'endpoints under the matching service.',
    'accepts': ['.json'],
    'formatVersions': 'ffuf JSON with a top-level results[] list; validated against synthetic samples '
                      'shaped like ffuf 2.x output',
    'limitations': [
        'Each result becomes a recorded endpoint (method, path, status, length). Response bodies are not part of this format.',
        'The commandline and request header configuration are deliberately not imported, since they can contain secrets.',
        'At most 2000 results are read from one file.',
    ],
    'detect': lambda text: re.search(r'"results"\s*:', text) is not None
                           and re.search(r'"commandline"\s*:|"FUZZ"', text) is not None,
    'parse': _parse_ffuf,
}


IMPORTERS = (FIXTURE_IMPORTER, NMAP_IMPORTER, FFUF_IMPORTER)


def importer_info(importer):
    """
    Args:
        importer (dict): An importer definition.

    Returns:
        dict: The public description the client lists.
    """
    return {key: importer[key] for key in
            ('id', 'name', 'description', 'accepts', 'formatVersions', 'limitations')}


def find_importer(importer_id):
    """
    Args:
        importer_id (str): Importer identifier.

    Returns:
        dict: The importer, or None.
    """
    return next((item for item in IMPORTERS if item['id'] == importer_id), None)


def detect_importer(text):
    """
    Picks the first importer that recognizes the artifact.

    Args:
        text (str): Artifact text.

    Returns:
        dict: The importer, or None.
    """
    return next((item for item in IMPORTERS if item['detect'](text)), None)
