import json
import multiprocessing
import queue
import time
from typing import List, Dict
from utils.logger import Logger
import nmap

from config import COMMON_PORTS


class ScanFailed(RuntimeError):
    """Raised when a scanner process exits without finishing its port range."""


class NetworkScanner:
    """
    Сlass for performing network scans using nmap.
    """

    def __init__(self, target_subnets: List[str], top_ports=300):
        self.target_subnets = target_subnets
        self.top_ports = top_ports
        self.ports = NetworkScanner._load_common_ports(COMMON_PORTS)
        # Created per scan rather than here: a multiprocessing.Queue holds pipe and semaphore handles, so
        # one per instance would leak descriptors across a long-lived process that builds a scanner per
        # scan (interactive mode does exactly that).
        self.results_queue = None
        self.logger = Logger(__name__).get_logger()

    @staticmethod
    def _load_common_ports(common_ports_file: str) -> List[str]:
        with open(common_ports_file) as f:
            return json.load(f)

    def extract_port_info(self, scanned_host: str, protocol_type: str, port_number: int, scan_data: Dict) -> Dict:
        """
        Extracts information for a scanned port.

        Args:
            scanned_host (str): IP address of the scanned host.
            protocol_type (str): Protocol type, e.g., 'tcp'.
            port_number (int): Port number being scanned.
            scan_data (dict): Scan data returned from nmap scan.

        Returns:
            dict: A dictionary containing port information.
        """
        self.logger.info(f"Extracting port info for {scanned_host}, {protocol_type}, {port_number}")
        protocol_data = scan_data[protocol_type][port_number]
        port_info = {'host': scanned_host, 'protocol': protocol_type, 'port': port_number}
        if protocol_data['state'] != 'open':
            return None
        for key in ['name', 'product', 'version', 'script']:
            if key in protocol_data:
                port_info[key] = protocol_data[key]

        return port_info

    def scan_range(self, subnet_address: str, start_port: int, end_port: int):
        """
        Scans a half-open range of port indexes on a subnet.

        Args:
            subnet_address (str): The address of the subnet to be scanned.
            start_port (int): The first port index, inclusive.
            end_port (int): The last port index, exclusive.
        """
        if end_port <= start_port:
            return

        self.logger.info(f"Scanning range {start_port}-{end_port} on subnet {subnet_address}")
        port_scanner = nmap.PortScanner()
        ports_enumeration = ",".join(self.ports[start_port:end_port])
        port_scanner.scan(hosts=subnet_address, arguments='-sV -T3 -sT --script=discovery -p' + ports_enumeration)

        for scanned_host in port_scanner.all_hosts():
            for protocol_type in port_scanner[scanned_host].all_protocols():
                if protocol_type != "tcp":
                    continue

                for port_number in port_scanner[scanned_host][protocol_type].keys():
                    port_info = self.extract_port_info(scanned_host, protocol_type, port_number,
                                                       port_scanner[scanned_host])
                    if port_info:
                        self.results_queue.put(port_info)

    @staticmethod
    def _port_ranges(total_ports: int, chunk_count: int) -> List[tuple]:
        """
        Splits the first `total_ports` port indexes into at most `chunk_count` half-open ranges.

        The split is exact: every index appears once, so the number of ports scanned matches what was
        asked for. The previous arithmetic used a floor division (which gave an empty range per process
        when total_ports < chunk_count) and an inclusive end (which scanned one extra port).

        Args:
            total_ports (int): How many of the most common ports to cover.
            chunk_count (int): How many processes to spread them over.

        Returns:
            list: (start, end) index pairs, end exclusive, with empty ranges dropped.
        """
        if total_ports <= 0 or chunk_count <= 0:
            return []

        chunk_count = min(chunk_count, total_ports)
        base, remainder = divmod(total_ports, chunk_count)

        ranges = []
        start = 0
        for i in range(chunk_count):
            size = base + (1 if i < remainder else 0)
            if size:
                ranges.append((start, start + size))
            start += size
        return ranges

    def _create_processes(self, subnet_address: str, port_ranges: List[tuple]) -> List:
        """
        Creates and starts one process per port range.

        Args:
            subnet_address (str): The address of the subnet to be scanned.
            port_ranges (list): (start, end) index pairs, end exclusive.

        Returns:
            list: List of created and started multiprocessing.Process objects.
        """
        processes = []
        for start_port, end_port in port_ranges:
            p = multiprocessing.Process(target=self.scan_range, args=(subnet_address, start_port, end_port))
            processes.append(p)
            p.start()
        return processes

    def _yield_results(self, processes: List) -> Dict:
        """
        Yields results from the results_queue as they become available.

        Queue.empty() is unreliable for multiprocessing queues: a child can have written a result that is
        still in the pipe when empty() reports True. Draining with a short timed get() instead means a
        result produced just before a process exits is still delivered rather than silently dropped.

        Args:
            processes (list): List of multiprocessing.Process objects.

        Yields:
            dict: Port information dictionary from the results_queue.

        Raises:
            ScanFailed: If a worker exits with a non-zero status. Results it already queued are
            yielded first, and the caller must not treat the scan as finished.
        """
        failed_exit = None
        while processes:
            for result in self._drain_queue():
                yield result

            for p in processes[:]:
                if not p.is_alive():
                    # join() publishes exitcode. Removing a dead worker without reading it used to
                    # turn an nmap crash into an empty, successful scan.
                    p.join()
                    processes.remove(p)
                    for result in self._drain_queue():
                        yield result
                    if p.exitcode != 0 and failed_exit is None:
                        failed_exit = p.exitcode

            if processes:
                time.sleep(1)

        # Final drain: children have exited, but their last writes may still be in flight.
        for result in self._drain_queue():
            yield result

        if failed_exit is not None:
            raise ScanFailed(
                f"The scan did not finish; a scanner process exited with status {failed_exit}."
            )

    def _drain_queue(self, timeout: float = 0.2) -> List[Dict]:
        """
        Collects everything currently readable from the results queue.

        Args:
            timeout (float): How long to wait for a first item before deciding the queue is quiet.

        Returns:
            list: The items read.
        """
        if self.results_queue is None:
            return []

        items = []
        try:
            while True:
                items.append(self.results_queue.get(timeout=timeout))
        except queue.Empty:
            pass

        # Keep reading without waiting while items are still arriving.
        while True:
            try:
                items.append(self.results_queue.get_nowait())
            except queue.Empty:
                break
        return items

    def execute_scan(self) -> Dict:
        """
        Executes the scanning, evenly distributing the ports to be scanned among CPU cores.

        Yields:
            dict: Port information dictionary from the results_queue.
        """
        cpu_count = multiprocessing.cpu_count()
        port_ranges = self._port_ranges(self.top_ports, cpu_count)

        self.logger.info(f"Starting the scanning process with {len(port_ranges)} processes "
                         f"for {self.top_ports} most common ports")

        for subnet_address in self.target_subnets:
            # A fresh queue per subnet, closed and joined afterwards so its descriptors and feeder thread
            # are released; otherwise every scan in a long session would leak them.
            self.results_queue = multiprocessing.Queue()
            try:
                processes = self._create_processes(subnet_address, port_ranges)
                yield from self._yield_results(processes)
            finally:
                self._close_queue()

    def _close_queue(self) -> None:
        """
        Releases the current results queue, if one exists.
        """
        if self.results_queue is None:
            return
        self.results_queue.close()
        self.results_queue.join_thread()
        self.results_queue = None
