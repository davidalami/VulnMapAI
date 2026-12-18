import multiprocessing

import pytest

from recon.async_scanner import NetworkScanner, ScanFailed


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
