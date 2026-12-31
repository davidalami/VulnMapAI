import multiprocessing

import pytest

from constants import ScannerConstants
from recon.async_scanner import FollowupRefused, NetworkScanner, ScanFailed


# --- port distribution ----------------------------------------------------------------------------
# Interactive mode scans with small port counts, where the old floor-division arithmetic produced empty
# ranges per process and an off-by-one inclusive end, so the scanned count never matched the request.

@pytest.mark.parametrize('total_ports,chunks', [
    (5, 8), (8, 8), (16, 8), (24, 8), (300, 8), (1, 8), (7, 1), (100, 4), (9, 3),
])
def test_port_ranges_cover_every_requested_port_exactly_once(total_ports, chunks):
    ranges = NetworkScanner._port_ranges(total_ports, chunks)

    indexes = [index for start, end in ranges for index in range(start, end)]
    assert indexes == list(range(total_ports))


def test_port_ranges_never_emit_an_empty_range():
    # The old code created one process per CPU core even when there were fewer ports than cores.
    ranges = NetworkScanner._port_ranges(5, 8)
    assert len(ranges) == 5
    assert all(end > start for start, end in ranges)


def test_port_ranges_are_half_open_and_contiguous():
    ranges = NetworkScanner._port_ranges(10, 3)
    assert ranges == [(0, 4), (4, 7), (7, 10)]


@pytest.mark.parametrize('total_ports,chunks', [(0, 8), (-1, 8), (10, 0), (10, -2)])
def test_port_ranges_handle_degenerate_input(total_ports, chunks):
    assert NetworkScanner._port_ranges(total_ports, chunks) == []


def test_port_ranges_cap_the_process_count_at_the_port_count():
    assert len(NetworkScanner._port_ranges(2, 64)) == 2


# --- queue lifecycle ------------------------------------------------------------------------------
# A multiprocessing.Queue holds pipe and semaphore descriptors. Interactive mode builds a scanner per
# scan action, so a per-instance queue used to leak descriptors for the life of the process.

def test_scanner_does_not_create_a_queue_at_construction():
    scanner = NetworkScanner(['127.0.0.1'], 5)
    assert scanner.results_queue is None


def test_close_queue_releases_and_clears_the_queue():
    scanner = NetworkScanner(['127.0.0.1'], 5)
    scanner.results_queue = multiprocessing.Queue()

    scanner._close_queue()

    assert scanner.results_queue is None


def test_close_queue_is_safe_without_a_queue():
    NetworkScanner(['127.0.0.1'], 5)._close_queue()


class _NoopProcess:
    """Keeps execute_scan from spawning real scanners, so only the queue lifecycle is exercised."""

    def __init__(self, *args, **kwargs):
        self.exitcode = 0

    def start(self):
        pass

    def join(self, timeout=None):
        pass

    def is_alive(self):
        return False


class _FailingProcess(_NoopProcess):
    """A worker that has already exited with a failure, without running nmap."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.exitcode = 1


def open_descriptors():
    import os
    return len(os.listdir('/proc/self/fd'))


def test_repeated_scans_do_not_leak_file_descriptors():
    # _yield_results polls once per second per subnet, so keep the iteration count small; the leak this
    # guards against grew by two descriptors per scanner and was obvious within a handful of scans.
    scanner = NetworkScanner(['127.0.0.1'], 5)
    scanner.results_queue = multiprocessing.Queue()
    scanner._close_queue()
    baseline = open_descriptors()

    for _ in range(5):
        scanner = NetworkScanner(['127.0.0.1'], 5)
        scanner.results_queue = multiprocessing.Queue()
        scanner._close_queue()

    assert open_descriptors() - baseline <= 1


def test_the_leak_check_would_actually_catch_a_leak():
    # Guards against a vacuous test: an unclosed queue must visibly grow the descriptor count, which is
    # the failure mode test_repeated_scans_do_not_leak_file_descriptors exists to prevent.
    baseline = open_descriptors()
    leaked = [multiprocessing.Queue() for _ in range(5)]

    assert open_descriptors() - baseline >= 5

    for queue in leaked:
        queue.close()
        queue.join_thread()


def test_scan_yields_results_from_the_queue():
    scanner = NetworkScanner(['127.0.0.1'], 5)
    scanner.results_queue = multiprocessing.Queue()
    scanner.results_queue.put({'host': '127.0.0.1', 'port': 80})

    process = _NoopProcess()
    results = list(scanner._yield_results([process]))

    assert results == [{'host': '127.0.0.1', 'port': 80}]
    scanner._close_queue()


def test_a_failed_worker_is_not_an_empty_successful_scan():
    scanner = NetworkScanner(['127.0.0.1'], 5)
    scanner.results_queue = multiprocessing.Queue()
    scanner.results_queue.put({'host': '127.0.0.1', 'port': 22})
    worker = _NoopProcess()
    worker.exitcode = 1

    found = []
    with pytest.raises(ScanFailed, match='status 1'):
        for item in scanner._yield_results([worker]):
            found.append(item)

    assert found == [{'host': '127.0.0.1', 'port': 22}]
    scanner._close_queue()


def test_execute_scan_reports_a_worker_that_exits_nonzero(monkeypatch):
    monkeypatch.setattr('recon.async_scanner.multiprocessing.Process', _FailingProcess)
    scanner = NetworkScanner(['10.0.0.5'], 1)

    with pytest.raises(ScanFailed, match='status 1'):
        list(scanner.execute_scan())

    assert scanner.results_queue is None


# --- two-pass arguments ---------------------------------------------------------------------------
# Pass one must not version-scan or script closed ports. Pass two runs those only on ports pass one
# already found open. Timeouts and the retry cap are fixed on both passes.

class _Host(dict):
    def all_protocols(self):
        return list(self.keys())


class _FakeScan:
    """Stands in for one nmap run and records the arguments it was given."""

    def __init__(self, hosts, xml=b'<nmaprun></nmaprun>'):
        self._hosts = hosts
        self._xml = xml
        self.calls = []

    def scan(self, hosts, ports, arguments):
        self.calls.append((hosts, ports, arguments))

    def all_hosts(self):
        return list(self._hosts)

    def __getitem__(self, host):
        return self._hosts[host]

    def get_nmap_last_output(self):
        return self._xml


def _tcp_host(ports):
    return _Host({'tcp': ports})


def test_pass_one_arguments_skip_version_detection_and_scripts():
    scanner = NetworkScanner(['10.0.0.5'], 5)
    arguments = scanner._scan_arguments('tcp', version_detection=False, ipv6=False)

    assert '-sV' not in arguments
    assert '--script' not in arguments
    assert '-sT' in arguments
    assert '--host-timeout' in arguments
    assert '--max-retries' in arguments
    assert '-sU' not in arguments
    assert '-6' not in arguments


def test_pass_two_arguments_add_version_detection_and_a_script_timeout():
    scanner = NetworkScanner(['10.0.0.5'], 5)
    arguments = scanner._scan_arguments(
        'tcp', version_detection=True, ipv6=False, scripts='--script=discovery')

    assert '-sV' in arguments
    assert '--script=discovery' in arguments
    assert '--script-timeout' in arguments
    # No host timeout on pass two: version detection across several slow services
    # legitimately takes longer than the pass-one bound, and nmap then returns a
    # timed-out host with no port results at all.
    assert '--host-timeout' not in arguments
    assert '--max-retries' in arguments


def test_pass_two_arguments_add_os_detection_only_when_privileged(monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 5)
    monkeypatch.setattr(NetworkScanner, '_privileged', staticmethod(lambda: True))
    privileged = scanner._scan_arguments('tcp', version_detection=True, ipv6=False)
    assert '-O' in privileged.split()

    monkeypatch.setattr(NetworkScanner, '_privileged', staticmethod(lambda: False))
    unprivileged = scanner._scan_arguments('tcp', version_detection=True, ipv6=False)
    assert '-O' not in unprivileged.split()
    # nmap quits over an unprivileged -O, so the scan must not fail because of it; UDP
    # pass two never carries it either.
    assert '-O' not in scanner._scan_arguments('udp', version_detection=True, ipv6=False).split()
    assert '-O' not in scanner._scan_arguments('tcp', version_detection=False, ipv6=False).split()


def test_os_match_is_attached_to_pass_two_records():
    scanner = NetworkScanner(['10.0.0.5'], 5)
    xml = (b'<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>'
           b'<os><osmatch name="Linux 4.15 - 5.6" accuracy="95" line="70000"/></os></host></nmaprun>')
    scan = _FakeScan({'10.0.0.5': _tcp_host({22: {'state': 'open', 'name': 'ssh'}})}, xml=xml)

    records = scanner._open_ports_from_scan(scan, 'tcp')

    assert records[0]['os'] == {'name': 'Linux 4.15 - 5.6', 'accuracy': '95'}


def test_udp_and_ipv6_arguments_stay_off_until_requested():
    scanner = NetworkScanner(['10.0.0.5'], 5)
    assert scanner.udp is False
    assert scanner.ipv6 is False
    assert scanner._protocols() == ['tcp']

    scanner.udp = True
    assert scanner._protocols() == ['tcp', 'udp']
    udp = scanner._scan_arguments('udp', version_detection=False, ipv6=False)
    assert '-sU' in udp
    assert '-sT' not in udp

    ipv6 = scanner._scan_arguments('tcp', version_detection=False, ipv6=True)
    assert '-6' in ipv6


def test_ipv6_target_is_refused_until_the_flag_is_set():
    scanner = NetworkScanner(['fd00::1'], 1)
    with pytest.raises(ScanFailed, match='--ipv6'):
        list(scanner.execute_scan())


def test_pass_one_records_only_open_ports_and_writes_xml(tmp_path, monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 2, output_dir=tmp_path)
    scanner.results_queue = multiprocessing.Queue()
    scan = _FakeScan({
        '10.0.0.5': _tcp_host({
            80: {'state': 'open', 'name': 'http'},
            81: {'state': 'closed'},
        }),
    })
    def fake_scan(hosts, ports, arguments):
        scan.scan(hosts, ports, arguments)
        return scan

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    scanner.scan_range('10.0.0.5', 0, 2)

    found = scanner._drain_queue()
    scanner._close_queue()
    assert {'host': '10.0.0.5', 'observed': True} in found
    assert {'host': '10.0.0.5', 'protocol': 'tcp', 'port': 80, 'name': 'http'} in found
    assert [item for item in found if item.get('port')] == [
        {'host': '10.0.0.5', 'protocol': 'tcp', 'port': 80, 'name': 'http'},
    ]
    assert '-sV' not in scan.calls[0][2]
    written = list(tmp_path.glob('nmap-pass1-tcp-*.xml'))
    assert len(written) == 1
    assert written[0].read_bytes() == b'<nmaprun></nmaprun>'


def test_pass_two_scans_only_the_open_ports(tmp_path, monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 5, output_dir=tmp_path)
    scan = _FakeScan({
        '10.0.0.5': _tcp_host({
            22: {'state': 'open', 'name': 'ssh', 'product': 'OpenSSH', 'version': '8.9'},
            80: {'state': 'open', 'name': 'http', 'product': 'nginx', 'version': '1.18'},
        }),
    })
    def fake_scan(hosts, ports, arguments):
        scan.scan(hosts, ports, arguments)
        return scan

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    found = scanner._pass_two_host('10.0.0.5', [22, 80], 'tcp', ipv6=False)

    assert scan.calls == [('10.0.0.5', '22,80', scan.calls[0][2])]
    assert '-sV' in scan.calls[0][2]
    assert '--script=discovery' in scan.calls[0][2]
    assert {item['port'] for item in found} == {22, 80}
    assert (tmp_path / 'nmap-pass2-tcp-10.0.0.5.xml').is_file()


def test_pass_two_retries_once_when_every_port_is_tcpwrapped(monkeypatch):
    # A pass two where every port comes back tcpwrapped is a probe failure, not a fingerprint:
    # the same ports identified by a direct nmap run seconds later. Retry the version scan
    # once before believing it.
    scanner = NetworkScanner(['10.0.0.5'], 5)
    wrapped = _FakeScan({'10.0.0.5': _tcp_host({
        21: {'state': 'open', 'name': 'tcpwrapped'},
        80: {'state': 'open', 'name': 'tcpwrapped'},
    })})
    identified = _FakeScan({'10.0.0.5': _tcp_host({
        21: {'state': 'open', 'name': 'ftp', 'product': 'FileZilla ftpd'},
        80: {'state': 'open', 'name': 'http', 'product': 'Microsoft IIS httpd', 'version': '10.0'},
    })})
    scans = [wrapped, identified]
    calls = []

    def fake_scan(hosts, ports, arguments):
        calls.append((hosts, ports, arguments))
        return scans.pop(0)

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    found = scanner._pass_two_host('10.0.0.5', [21, 80], 'tcp', ipv6=False)

    assert len(calls) == 2
    assert {item['name'] for item in found} == {'ftp', 'http'}


def test_pass_two_tcpwrapped_port_keeps_the_pass_one_service_name(monkeypatch):
    # When the retry is also wrapped, tcpwrapped is no identity at all: the service name
    # pass one reported from the port table is more useful downstream than the probe failure.
    scanner = NetworkScanner(['10.0.0.5'], 5)
    scan = _FakeScan({'10.0.0.5': _tcp_host({21: {'state': 'open', 'name': 'tcpwrapped'}})})

    def fake_scan(hosts, ports, arguments):
        scan.scan(hosts, ports, arguments)
        return scan

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    found = scanner._pass_two_host(
        '10.0.0.5', [21], 'tcp', ipv6=False,
        pass_one_records=[{'host': '10.0.0.5', 'port': 21, 'protocol': 'tcp', 'name': 'ftp'}],
    )

    # Whole-batch retry, then the per-port recovery probe, then the pass-one fallback.
    assert len(scan.calls) == 3
    assert found[0]['name'] == 'ftp'
    assert found[0]['unverified'] is True


def test_pass_two_keeps_the_first_xml_when_the_retry_is_discarded(tmp_path, monkeypatch):
    # The saved pass-two XML is the raw evidence for the reported results. A discarded
    # retry must not overwrite it with a scan whose results were not used.
    scanner = NetworkScanner(['10.0.0.5'], 5, output_dir=tmp_path)
    wrapped = _FakeScan(
        {'10.0.0.5': _tcp_host({21: {'state': 'open', 'name': 'tcpwrapped'}})}, xml=b'<first/>')
    retry = _FakeScan(
        {'10.0.0.5': _tcp_host({21: {'state': 'open', 'name': 'tcpwrapped'}})}, xml=b'<second/>')
    per_port = _FakeScan(
        {'10.0.0.5': _tcp_host({21: {'state': 'open', 'name': 'tcpwrapped'}})}, xml=b'<third/>')
    scans = [wrapped, retry, per_port]

    def fake_scan(hosts, ports, arguments):
        return scans.pop(0)

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    scanner._pass_two_host('10.0.0.5', [21], 'tcp', ipv6=False)

    assert (tmp_path / 'nmap-pass2-tcp-10.0.0.5.xml').read_bytes() == b'<first/>'


def test_pass_two_recovers_per_port_when_the_batch_returns_nothing(monkeypatch):
    # nmap can give up on a host mid-scan and return no port elements at all. That is a
    # failed fingerprint, not an empty host: retry the ports one at a time before
    # backfilling bare records.
    scanner = NetworkScanner(['10.0.0.5'], 5)
    empty = _FakeScan({'10.0.0.5': _tcp_host({})})
    by_port = {
        '21': _FakeScan({'10.0.0.5': _tcp_host({
            21: {'state': 'open', 'name': 'ftp', 'product': 'FileZilla ftpd'}})}),
        '80': _FakeScan({'10.0.0.5': _tcp_host({
            80: {'state': 'open', 'name': 'http', 'product': 'Microsoft IIS httpd', 'version': '10.0'}})}),
    }
    calls = []

    def fake_scan(hosts, ports, arguments):
        calls.append(ports)
        return by_port.get(ports, empty)

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    found = scanner._pass_two_host('10.0.0.5', [21, 80], 'tcp', ipv6=False)

    assert calls == ['21,80', '21,80', '21', '80']
    assert {item['name'] for item in found} == {'ftp', 'http'}


def test_pass_two_keeps_a_port_the_version_scan_omitted(monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 5)
    scan = _FakeScan({'10.0.0.5': _tcp_host({})})

    def fake_scan(hosts, ports, arguments):
        scan.scan(hosts, ports, arguments)
        return scan

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    found = scanner._pass_two_host('10.0.0.5', [443], 'tcp', ipv6=False)

    assert found == [{'host': '10.0.0.5', 'protocol': 'tcp', 'port': 443, 'unverified': True}]


def test_xml_is_not_written_without_a_run_directory(tmp_path, monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 2)
    scanner.results_queue = multiprocessing.Queue()
    scan = _FakeScan({'10.0.0.5': _tcp_host({80: {'state': 'open', 'name': 'http'}})})

    def fake_scan(hosts, ports, arguments):
        scan.scan(hosts, ports, arguments)
        return scan

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    scanner.scan_range('10.0.0.5', 0, 1)
    scanner._close_queue()

    assert list(tmp_path.iterdir()) == []


def test_extract_port_info_keeps_the_cpe_nmap_reported():
    scanner = NetworkScanner(['10.0.0.5'], 1)
    host = _Host({'tcp': {80: {
        'state': 'open',
        'name': 'http',
        'product': 'Apache httpd',
        'version': '2.4.49',
        'cpe': 'cpe:/a:apache:http_server:2.4.49',
    }}})

    found = scanner.extract_port_info('10.0.0.5', 'tcp', 80, host)

    assert found['cpe'] == 'cpe:/a:apache:http_server:2.4.49'


def test_open_ports_prefer_the_application_cpe_over_the_os_cpe():
    # python-nmap keeps only the last <cpe> element, which is the OS one. The scanner must
    # recover the application CPE from the XML nmap wrote, or the advisory lookup queries
    # the operating system instead of the service.
    xml = (
        b'<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/>'
        b'<ports><port protocol="tcp" portid="22"><state state="open"/>'
        b'<service name="ssh" product="OpenSSH" version="8.2p1">'
        b'<cpe>cpe:/a:openbsd:openssh:8.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe>'
        b'</service></port></ports></host></nmaprun>'
    )
    scanner = NetworkScanner(['10.0.0.5'], 1)
    scan = _FakeScan(
        {'10.0.0.5': _tcp_host({22: {
            'state': 'open', 'name': 'ssh', 'product': 'OpenSSH', 'version': '8.2p1',
            'cpe': 'cpe:/o:linux:linux_kernel',
        }})},
        xml=xml,
    )

    found = scanner._open_ports_from_scan(scan, 'tcp')

    assert found[0]['cpe'] == 'cpe:/a:openbsd:openssh:8.2p1'


def test_udp_open_filtered_counts_as_open():
    scanner = NetworkScanner(['10.0.0.5'], 1, udp=True)
    host = _Host({'udp': {53: {'state': 'open|filtered', 'name': 'domain'}}})

    found = scanner.extract_port_info('10.0.0.5', 'udp', 53, host)

    assert found['port'] == 53
    assert found['protocol'] == 'udp'


# --- follow-up allowlist --------------------------------------------------------------------------
# A follow-up is a name from a fixed list, for a service nmap already named, on a host this scanner
# was given. A command string is not a check name.

def test_followup_rejects_a_command_string_and_an_unknown_name():
    scanner = NetworkScanner(['10.0.0.5'], 1)

    with pytest.raises(FollowupRefused, match='allowlisted'):
        scanner.run_followup('nmap -sV --script=vuln', '10.0.0.5', 80, 'http')
    with pytest.raises(FollowupRefused, match='allowlisted'):
        scanner.run_followup('vuln', '10.0.0.5', 80, 'http')


def test_followup_rejects_a_host_outside_the_scan_targets():
    scanner = NetworkScanner(['10.0.0.5'], 1)

    with pytest.raises(FollowupRefused, match='not one of the scan targets'):
        scanner.run_followup('http-title', '10.0.0.9', 80, 'http')


def test_followup_rejects_a_service_the_check_does_not_cover():
    scanner = NetworkScanner(['10.0.0.5'], 1)

    with pytest.raises(FollowupRefused, match='does not apply'):
        scanner.run_followup('ftp-anon', '10.0.0.5', 80, 'http')


def test_followup_runs_an_allowlisted_script_and_returns_its_output(tmp_path, monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 1, output_dir=tmp_path)
    scan = _FakeScan({
        '10.0.0.5': _tcp_host({
            80: {'state': 'open', 'name': 'http', 'script': {'http-title': 'Example'}},
        }),
    })
    def fake_scan(hosts, ports, arguments):
        scan.scan(hosts, ports, arguments)
        return scan

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    output = scanner.run_followup('http-title', '10.0.0.5', 80, 'http')

    assert output == {'http-title': 'Example'}
    assert scan.calls[0][0] == '10.0.0.5'
    assert scan.calls[0][1] == '80'
    assert '--script=http-title' in scan.calls[0][2]
    assert '-sV' not in scan.calls[0][2]
    assert (tmp_path / 'nmap-check-10.0.0.5-80-http-title.xml').is_file()


def test_brute_followup_runs_with_wordlist_args_and_longer_timeout(tmp_path, monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 1, output_dir=tmp_path)
    scan = _FakeScan({
        '10.0.0.5': _tcp_host({
            22: {'state': 'open', 'name': 'ssh', 'script': {'ssh-brute': 'Accounts: admin:admin'}},
        }),
    })

    def fake_scan(hosts, ports, arguments):
        scan.scan(hosts, ports, arguments)
        return scan

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    output = scanner.run_followup('ssh-brute', '10.0.0.5', 22, 'ssh')

    assert output == {'ssh-brute': 'Accounts: admin:admin'}
    arguments = scan.calls[0][2]
    assert '--script=ssh-brute' in arguments
    assert 'userdb=' in arguments
    assert 'passdb=' in arguments
    assert '180s' in arguments
    # The 180s script budget must not be undercut by the 120s pass-one host timeout.
    assert '--host-timeout' not in arguments


def test_brute_followup_rejects_a_service_it_does_not_cover():
    scanner = NetworkScanner(['10.0.0.5'], 1)

    with pytest.raises(FollowupRefused, match='does not apply'):
        scanner.run_followup('ssh-brute', '10.0.0.5', 80, 'http')


def test_brute_checks_are_never_selected_automatically():
    scanner = NetworkScanner(['10.0.0.5'], 1)

    for service, port in (('ftp', 21), ('ssh', 22), ('mysql', 3306)):
        selected = scanner.checks_for_service(service, port)
        assert not (set(selected) & ScannerConstants.BRUTE_CHECKS)
    auto = {name for names in ScannerConstants.SERVICE_CHECKS.values() for name in names}
    assert not (auto & ScannerConstants.BRUTE_CHECKS)


def test_named_http_service_selects_title_and_headers():
    scanner = NetworkScanner(['10.0.0.5'], 1)
    assert scanner.checks_for_service('http', 80) == ['http-title', 'http-headers']
    assert scanner.checks_for_service('https', 443) == ['http-title', 'http-headers', 'ssl-cert']
    assert scanner.checks_for_service('unknown', 1234) == []
    assert 'ssl-cert' in scanner.checks_for_service('http', 443)


def test_followup_output_is_merged_before_the_service_is_yielded(monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 1)
    monkeypatch.setattr(
        scanner, 'run_followup',
        lambda check, host, port, service, protocol='tcp': {check: 'seen'},
    )

    merged = scanner._apply_followups({
        'host': '10.0.0.5', 'port': 22, 'protocol': 'tcp', 'name': 'ssh',
        'script': {'banner': 'SSH-2.0'},
    })

    assert merged['script']['banner'] == 'SSH-2.0'
    assert merged['script']['ssh-hostkey'] == 'seen'
    assert merged['script']['ssh2-enum-algos'] == 'seen'


class _InlineProcess:
    """Runs the pass-one worker in this process so a fake nmap scan can stand in for the binary."""

    def __init__(self, target, args):
        self._target = target
        self._args = args
        self.exitcode = None

    def start(self):
        try:
            self._target(*self._args)
            self.exitcode = 0
        except Exception:
            self.exitcode = 1

    def join(self, timeout=None):
        pass

    def is_alive(self):
        return False


def test_execute_scan_versions_only_open_ports_and_then_runs_allowlisted_checks(monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 1)
    calls = []

    def fake_scan(hosts, ports, arguments):
        calls.append((hosts, ports, arguments))
        if '--script=discovery' in arguments:
            return _FakeScan({
                '10.0.0.5': _tcp_host({
                    80: {'state': 'open', 'name': 'http', 'product': 'nginx', 'version': '1.18'},
                }),
            })
        if '--script=' in arguments:
            script = arguments.split('--script=', 1)[1].split()[0]
            return _FakeScan({
                '10.0.0.5': _tcp_host({
                    80: {'state': 'open', 'script': {script: 'seen'}},
                }),
            })
        return _FakeScan({
            '10.0.0.5': _tcp_host({
                80: {'state': 'open'},
                81: {'state': 'closed'},
            }),
        })

    monkeypatch.setattr('recon.async_scanner.multiprocessing.Process', _InlineProcess)
    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    found = list(scanner.execute_scan())

    assert len(found) == 1
    assert found[0]['name'] == 'http'
    assert found[0]['script']['http-title'] == 'seen'
    assert found[0]['script']['http-headers'] == 'seen'
    pass_one = [call for call in calls if '-sV' not in call[2] and '--script=' not in call[2]]
    pass_two = [call for call in calls if '--script=discovery' in call[2]]
    followups = [call for call in calls if '--script=http-' in call[2]]
    assert pass_one and '-sV' not in pass_one[0][2]
    assert pass_two and pass_two[0][1] == '80'
    assert {call[2].split('--script=', 1)[1].split()[0] for call in followups} == {
        'http-title', 'http-headers',
    }
    assert scanner.results_queue is None
    assert scanner.observed_hosts == ['10.0.0.5']


def test_pass_one_open_ports_are_kept_when_version_detection_fails(monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 1)
    monkeypatch.setattr('recon.async_scanner.multiprocessing.Process', _InlineProcess)

    def fake_scan(hosts, ports, arguments):
        if '-sV' in arguments:
            raise RuntimeError('version scan failed')
        return _FakeScan({
            '10.0.0.5': _tcp_host({
                80: {'state': 'open'},
            }),
        })

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    with pytest.raises(ScanFailed, match='version detection failed'):
        list(scanner.execute_scan())

    assert scanner.observed_hosts == ['10.0.0.5']
    assert scanner.open_ports == [{'host': '10.0.0.5', 'port': 80, 'protocol': 'tcp'}]


def test_pass_one_reports_a_host_with_no_open_ports(monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 1)
    monkeypatch.setattr('recon.async_scanner.multiprocessing.Process', _InlineProcess)

    def fake_scan(hosts, ports, arguments):
        return _FakeScan({
            '10.0.0.5': _tcp_host({
                80: {'state': 'closed'},
            }),
        })

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    found = list(scanner.execute_scan())

    assert found == []
    assert scanner.observed_hosts == ['10.0.0.5']


def test_unnamed_service_gets_no_followup(monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 1)
    calls = []
    monkeypatch.setattr(scanner, 'run_followup', lambda *args, **kwargs: calls.append(args) or {})

    result = {'host': '10.0.0.5', 'port': 9999, 'protocol': 'tcp'}
    assert scanner._apply_followups(result) == result
    assert calls == []


def test_followups_recover_irc_version_from_a_registration_probe(monkeypatch):
    # nmap named the product (UnrealIRCd) but left the version empty; the probe reads the
    # registration numerics, which the re-refinement turns into a version.
    scanner = NetworkScanner(['10.0.0.5'], 1)
    monkeypatch.setattr(scanner, 'run_followup', lambda *a, **k: {})
    import recon.version_probe as version_probe
    monkeypatch.setattr(
        version_probe, 'irc_version_banner',
        lambda host, port, **kwargs: ':irc 004 vmscan irc Unreal3.2.8.1 a b',
    )

    result = scanner._apply_followups({
        'host': '10.0.0.5', 'port': 6667, 'protocol': 'tcp',
        'name': 'irc', 'product': 'UnrealIRCd',
    })

    assert result['version'] == '3.2.8.1'
    assert 'Unreal3.2.8.1' in result['script']['irc-version']


def test_followups_do_not_probe_irc_when_nmap_already_has_the_version(monkeypatch):
    scanner = NetworkScanner(['10.0.0.5'], 1)
    monkeypatch.setattr(scanner, 'run_followup', lambda *a, **k: {})
    import recon.version_probe as version_probe
    probed = []
    monkeypatch.setattr(
        version_probe, 'irc_version_banner',
        lambda host, port, **kwargs: probed.append((host, port)) or '',
    )

    scanner._apply_followups({
        'host': '10.0.0.5', 'port': 6667, 'protocol': 'tcp',
        'name': 'irc', 'product': 'UnrealIRCd', 'version': '3.2.8.1',
    })

    assert probed == []


def test_followup_refuses_an_http_probe_on_a_service_nmap_named():
    # ssh is a service nmap identified specifically, so an HTTP probe is still refused on it.
    scanner = NetworkScanner(['10.0.0.5'], 1)
    with pytest.raises(FollowupRefused, match='does not apply'):
        scanner.run_followup('http-title', '10.0.0.5', 22, 'ssh')


def test_followups_probe_an_unidentified_open_port_for_http(tmp_path, monkeypatch):
    # Nmap found port 3000 open but mislabeled it "ppp" with no product; a direct HTTP probe still
    # recovers the title so the fingerprint has something to read.
    scanner = NetworkScanner(['10.0.0.5'], 1, output_dir=tmp_path)
    scan = _FakeScan({
        '10.0.0.5': _tcp_host({
            3000: {'state': 'open', 'name': 'ppp', 'script': {'http-title': 'Cube Case Gitea'}},
        }),
    })

    def fake_scan(hosts, ports, arguments):
        scan.scan(hosts, ports, arguments)
        return scan

    monkeypatch.setattr(scanner, '_scan_nmap', fake_scan)

    result = scanner._apply_followups({'host': '10.0.0.5', 'port': 3000, 'protocol': 'tcp', 'name': 'ppp'})
    assert result['script'].get('http-title') == 'Cube Case Gitea'
    assert any('--script=http-title' in call[2] for call in scan.calls)


def test_followups_do_not_probe_a_port_nmap_already_identified(tmp_path, monkeypatch):
    # A port with a product is left alone: no speculative HTTP probe.
    scanner = NetworkScanner(['10.0.0.5'], 1, output_dir=tmp_path)
    calls = []
    monkeypatch.setattr(scanner, 'run_followup', lambda *a, **k: calls.append(a) or {})
    scanner._apply_followups({'host': '10.0.0.5', 'port': 3000, 'protocol': 'tcp',
                              'name': 'ppp', 'product': 'Some PPP daemon'})
    assert calls == []  # identified service, nothing probed
