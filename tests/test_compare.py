import json

from orchestration.compare import compare_runs


def _write_run(root, run_id, start, payload, services):
    directory = root / run_id
    directory.mkdir()
    record = {
        'targets': payload.get('targets', ['10.0.0.0/24']),
        'start': start,
        'finish': start,
        'status': payload.get('status', 'completed'),
    }
    if 'coverage' in payload:
        record['coverage'] = payload['coverage']
    if 'advisories' in payload:
        record['advisories'] = payload['advisories']
    (directory / 'run.json').write_text(json.dumps(record))
    for name, service in services.items():
        (directory / name).write_text(json.dumps(service))
    return directory


def _service(host, port, protocol='tcp', product='Apache', version='2.4.49',
             confirmed=False, path='unix/http/example'):
    return {
        'title': '{} {}'.format(product, version),
        'finding': {
            'identity': {
                'host': host,
                'port': port,
                'protocol': protocol,
                'product': product,
                'version': version,
                'service': 'http',
                'script': {},
            },
            'candidates': [{
                'path': path,
                'version_confirmed': confirmed,
                'relevance': 1,
            }],
            'advisory_ids': [],
            'status': 'version-confirmed' if confirmed else 'ranked',
            'proof_of_concept': None,
        },
        'discoveries': '',
        'advise': '',
        'full_discovery_result': {'host': host, 'port': port, 'protocol': protocol},
    }


def test_compare_reports_ports_versions_advisories_and_modules(tmp_path):
    _write_run(tmp_path, 'earlier', '2026-01-01T00:00:00+00:00', {
        'coverage': [{
            'host': '10.0.0.5',
            'ports_open': [{'port': 80, 'protocol': 'tcp'}, {'port': 22, 'protocol': 'tcp'}],
        }],
        'advisories': {
            '10.0.0.5': [{
                'id': 'CVE-2021-41773', 'source': 'nvd', 'ports': [80],
            }],
        },
    }, {
        '10.0.0.5_80.json': _service('10.0.0.5', 80, version='2.4.49', confirmed=False),
        '10.0.0.5_22.json': _service(
            '10.0.0.5', 22, product='OpenSSH', version='8.9',
            confirmed=True, path='unix/ssh/example',
        ),
    })
    _write_run(tmp_path, 'later', '2026-06-01T00:00:00+00:00', {
        'coverage': [{
            'host': '10.0.0.5',
            'ports_open': [{'port': 80, 'protocol': 'tcp'}, {'port': 443, 'protocol': 'tcp'}],
        }],
        'advisories': {
            '10.0.0.5': [{
                'id': 'CVE-2021-42013', 'source': 'nvd', 'ports': [80],
            }],
        },
    }, {
        '10.0.0.5_80.json': _service('10.0.0.5', 80, version='2.4.50', confirmed=True),
        '10.0.0.5_443.json': _service('10.0.0.5', 443, version='2.4.50', confirmed=False),
    })

    diff = compare_runs(tmp_path, 'later', 'earlier')

    assert diff['earlier']['id'] == 'earlier'
    assert diff['later']['id'] == 'later'
    assert diff['ports_opened'] == [{'host': '10.0.0.5', 'port': 443, 'protocol': 'tcp'}]
    assert diff['ports_closed'] == [{'host': '10.0.0.5', 'port': 22, 'protocol': 'tcp'}]
    assert diff['versions_changed'] == [{
        'host': '10.0.0.5',
        'port': 80,
        'protocol': 'tcp',
        'earlier_product': 'Apache',
        'earlier_version': '2.4.49',
        'later_product': 'Apache',
        'later_version': '2.4.50',
    }]
    assert diff['advisories_appeared'] == [{
        'host': '10.0.0.5', 'source': 'nvd', 'id': 'CVE-2021-42013', 'port': 80,
    }]
    assert diff['advisories_disappeared'] == [{
        'host': '10.0.0.5', 'source': 'nvd', 'id': 'CVE-2021-41773', 'port': 80,
    }]
    assert diff['modules_confirmed'] == [{
        'host': '10.0.0.5', 'port': 80, 'protocol': 'tcp', 'path': 'unix/http/example',
    }]
    assert diff['modules_unconfirmed'] == [{
        'host': '10.0.0.5', 'port': 22, 'protocol': 'tcp', 'path': 'unix/ssh/example',
    }]


def test_tcp_and_udp_on_the_same_port_stay_separate(tmp_path):
    _write_run(tmp_path, 'earlier', '2026-01-01T00:00:00+00:00', {
        'coverage': [{
            'host': '10.0.0.5',
            'ports_open': [{'port': 53, 'protocol': 'tcp'}],
        }],
    }, {
        '10.0.0.5_53.json': _service('10.0.0.5', 53, protocol='tcp', product='dnsmasq', version='2.80'),
    })
    _write_run(tmp_path, 'later', '2026-06-01T00:00:00+00:00', {
        'coverage': [{
            'host': '10.0.0.5',
            'ports_open': [
                {'port': 53, 'protocol': 'tcp'},
                {'port': 53, 'protocol': 'udp'},
            ],
        }],
    }, {
        '10.0.0.5_53.json': _service('10.0.0.5', 53, protocol='tcp', product='dnsmasq', version='2.80'),
        '10.0.0.5_53_udp.json': _service('10.0.0.5', 53, protocol='udp', product='dnsmasq', version='2.80'),
    })

    diff = compare_runs(tmp_path, 'earlier', 'later')

    assert diff['ports_opened'] == [{'host': '10.0.0.5', 'port': 53, 'protocol': 'udp'}]
    assert diff['ports_closed'] == []
    assert diff['versions_changed'] == []


def test_coverage_counts_an_open_port_with_no_service_file(tmp_path):
    _write_run(tmp_path, 'earlier', '2026-01-01T00:00:00+00:00', {
        'coverage': [{'host': '10.0.0.5', 'ports_open': []}],
    }, {})
    _write_run(tmp_path, 'later', '2026-06-01T00:00:00+00:00', {
        'coverage': [{
            'host': '10.0.0.5',
            'ports_open': [{'port': 8443, 'protocol': 'tcp'}],
        }],
    }, {})

    diff = compare_runs(tmp_path, 'earlier', 'later')

    assert diff['ports_opened'] == [{'host': '10.0.0.5', 'port': 8443, 'protocol': 'tcp'}]
    assert diff['versions_changed'] == []


def test_legacy_reports_still_compare(tmp_path):
    _write_run(tmp_path, 'earlier', '2026-01-01T00:00:00+00:00', {}, {
        '10.0.0.1_80.json': {
            'title': 'legacy',
            'exploits': ['unix/http/x [version-confirmed]'],
            'evidence': [{
                'id': 'CVE-2021-41773', 'source': 'osv',
                'url': 'https://osv.dev/vulnerability/x',
            }],
            'full_discovery_result': {'host': '10.0.0.1', 'port': 80},
        },
    })
    _write_run(tmp_path, 'later', '2026-06-01T00:00:00+00:00', {}, {
        '10.0.0.1_80.json': {
            'title': 'legacy',
            'exploits': ['unix/http/x [service-only]'],
            'evidence': [],
            'full_discovery_result': {'host': '10.0.0.1', 'port': 80},
        },
        '10.0.0.1_443.json': {
            'title': 'legacy tls',
            'exploits': [],
            'full_discovery_result': {'host': '10.0.0.1', 'port': 443},
        },
    })

    diff = compare_runs(tmp_path, 'earlier', 'later')

    assert diff['ports_opened'] == [{'host': '10.0.0.1', 'port': 443, 'protocol': 'tcp'}]
    assert diff['ports_closed'] == []
    assert diff['versions_changed'] == []
    assert diff['advisories_disappeared'] == [{
        'host': '10.0.0.1', 'source': 'osv', 'id': 'CVE-2021-41773', 'port': 80,
    }]
    assert diff['modules_unconfirmed'] == [{
        'host': '10.0.0.1', 'port': 80, 'protocol': 'tcp', 'path': 'unix/http/x',
    }]


def test_a_running_scan_is_not_compared(tmp_path):
    _write_run(tmp_path, 'earlier', '2026-01-01T00:00:00+00:00', {
        'coverage': [{
            'host': '10.0.0.5',
            'ports_open': [{'port': 80, 'protocol': 'tcp'}],
        }],
        'advisories': {
            '10.0.0.5': [{'id': 'CVE-2021-41773', 'source': 'nvd', 'ports': [80]}],
        },
    }, {
        '10.0.0.5_80.json': _service('10.0.0.5', 80),
    })
    _write_run(tmp_path, 'running', '2026-06-01T00:00:00+00:00', {
        'status': 'running',
        'coverage': [],
        'advisories': {},
    }, {})

    try:
        compare_runs(tmp_path, 'earlier', 'running')
    except ValueError:
        return
    raise AssertionError('a running scan was compared')


def test_a_failed_scan_can_still_be_compared(tmp_path):
    _write_run(tmp_path, 'earlier', '2026-01-01T00:00:00+00:00', {
        'coverage': [{
            'host': '10.0.0.5',
            'ports_open': [{'port': 80, 'protocol': 'tcp'}],
        }],
    }, {})
    _write_run(tmp_path, 'failed', '2026-06-01T00:00:00+00:00', {
        'status': 'failed',
        'coverage': [{
            'host': '10.0.0.5',
            'ports_open': [{'port': 80, 'protocol': 'tcp'}, {'port': 443, 'protocol': 'tcp'}],
        }],
    }, {})

    diff = compare_runs(tmp_path, 'earlier', 'failed')

    assert diff['later']['status'] == 'failed'
    assert diff['ports_opened'] == [{'host': '10.0.0.5', 'port': 443, 'protocol': 'tcp'}]
