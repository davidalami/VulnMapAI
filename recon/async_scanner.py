import ipaddress
import json
import multiprocessing
import xml.etree.ElementTree as ET
import os
import queue
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional

import nmap

from config import BRUTE_PASSWORDS_FILE, BRUTE_USERS_FILE, COMMON_PORTS
from constants import ScannerConstants
from utils.logger import Logger


class ScanFailed(RuntimeError):
    """Raised when a scanner process exits without finishing its port range."""


class FollowupRefused(ValueError):
    """Raised when a follow-up check is not an allowlisted name for a discovered in-target service."""


def _safe_filename(value: str) -> str:
    """
    Turns a host or subnet into one filename segment.

    Args:
        value (str): A host, CIDR, or other scan label.

    Returns:
        str: The label with path separators and colons replaced.
    """
    return ''.join(ch if ch.isalnum() or ch in '-._' else '_' for ch in str(value))


def _write_bytes_atomic(path: Path, payload: bytes) -> None:
    """
    Writes bytes to `path` by renaming a finished temporary file over it.

    Args:
        path (Path): Destination file.
        payload (bytes): The complete file contents.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, tmp_name = tempfile.mkstemp(prefix='.{}.'.format(path.name), dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(path))
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class NetworkScanner:
    """
    Finds open ports, then runs version detection and scripts only on those ports.

    Pass one is a port scan with a host timeout and a retry cap. Pass two adds version detection
    and the discovery scripts, with a script timeout. Both nmap XML documents are written into the
    scan's run directory when one is set. UDP and IPv6 stay off unless the operator enabled them.
    A follow-up check is an allowlisted name for a service nmap already named; the scanner builds
    the nmap arguments and never accepts a command string.
    """

    def __init__(self, target_subnets: List[str], top_ports=300, udp=False, ipv6=False, output_dir=None):
        self.target_subnets = target_subnets
        self.top_ports = top_ports
        self.udp = bool(udp)
        self.ipv6 = bool(ipv6)
        self.output_dir = Path(output_dir) if output_dir is not None else None
        # Hosts nmap reported during the latest scan, including hosts with no open ports.
        self.observed_hosts = []
        # Open ports from pass one. Kept even when version detection fails before a service is yielded.
        self.open_ports = []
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

    def _protocols(self) -> List[str]:
        """
        Returns:
            list: `tcp`, plus `udp` when the operator enabled UDP.
        """
        protocols = ['tcp']
        if self.udp:
            protocols.append('udp')
        return protocols

    def _target_network(self, subnet_address: str):
        """
        Parses one scan target.

        Args:
            subnet_address (str): An IP or CIDR already accepted as scope.

        Returns:
            ipaddress._BaseNetwork: The network.
        """
        return ipaddress.ip_network(subnet_address, strict=False)

    def _require_ipv6_flag(self, subnet_address: str) -> None:
        """
        Refuses an IPv6 target unless the operator passed --ipv6.

        Args:
            subnet_address (str): The target about to be scanned.

        Raises:
            ScanFailed: If the target is IPv6 and IPv6 scanning is off.
        """
        if self._target_network(subnet_address).version == 6 and not self.ipv6:
            raise ScanFailed(ScannerConstants.IPV6_REQUIRED)

    def _host_in_targets(self, host: str) -> bool:
        """
        Reports whether a discovered host sits inside one of this scanner's targets.

        Args:
            host (str): The host nmap reported.

        Returns:
            bool: True only for an IP address inside a target network.
        """
        try:
            address = ipaddress.ip_address(str(host))
        except ValueError:
            return False
        for subnet in self.target_subnets:
            network = self._target_network(subnet)
            if address.version == network.version and address in network:
                return True
        return False

    def _scan_arguments(self, protocol: str, version_detection: bool, ipv6: bool,
                        scripts: Optional[str] = None, script_timeout: Optional[str] = None,
                        host_timeout: bool = True) -> str:
        """
        Builds the nmap argument string for one pass or follow-up.

        The caller chooses a pass, not a command. Timeouts and the retry cap are fixed.

        Args:
            protocol (str): `tcp` or `udp`.
            version_detection (bool): True for pass two.
            ipv6 (bool): True when this target is IPv6 and IPv6 scanning is enabled.
            scripts (Optional[str]): A `--script=...` argument built by the scanner, or None.
            script_timeout (Optional[str]): Per-script timeout override (brute-force checks).
            host_timeout (bool): Whether pass-one style host timeout applies.

        Returns:
            str: Arguments for python-nmap. Ports are passed separately.
        """
        parts = []
        if ipv6:
            parts.append(ScannerConstants.IPV6_FLAG)
        parts.append(ScannerConstants.UDP_SCAN if protocol == 'udp' else ScannerConstants.TCP_SCAN)
        parts.append(ScannerConstants.TIMING)
        if host_timeout and not version_detection:
            # Pass one gets a host timeout so a dead range cannot stall the scan. Pass two
            # must not have one: version detection across several slow services legitimately
            # takes longer, and nmap then returns a timed-out host with no port results.
            # Bounded single-script follow-ups (brute checks) opt out too: their script
            # timeout legitimately exceeds the pass-one host bound.
            parts.append('--host-timeout')
            parts.append(ScannerConstants.HOST_TIMEOUT)
        parts.append('--max-retries')
        parts.append(str(ScannerConstants.MAX_RETRIES))
        if version_detection:
            parts.append('-sV')
            if protocol == 'tcp' and self._privileged():
                # OS fingerprinting needs privileges nmap refuses without them (it quits), so
                # an unprivileged run skips it instead of failing the whole pass.
                parts.append(ScannerConstants.OS_DETECTION)
        if scripts:
            parts.append(scripts)
            parts.append('--script-timeout')
            parts.append(script_timeout or ScannerConstants.SCRIPT_TIMEOUT)
        return ' '.join(parts)

    def _scan_nmap(self, hosts: str, ports: str, arguments: str):
        """
        Runs one nmap scan and returns the parsed result.

        Args:
            hosts (str): Host or subnet.
            ports (str): Port list in nmap form.
            arguments (str): Arguments from `_scan_arguments`.

        Returns:
            nmap.PortScanner: The finished scan.
        """
        port_scanner = nmap.PortScanner()
        port_scanner.scan(hosts=hosts, ports=ports, arguments=arguments)
        return port_scanner

    def _save_xml(self, filename: str, port_scanner) -> None:
        """
        Writes the last nmap XML into the run directory, when one was set.

        Args:
            filename (str): A single path segment.
            port_scanner: The scanner that just finished.
        """
        if self.output_dir is None:
            return
        payload = port_scanner.get_nmap_last_output()
        if payload is None:
            payload = b''
        if isinstance(payload, str):
            payload = payload.encode()
        _write_bytes_atomic(self.output_dir / filename, payload)

    def _port_is_open(self, protocol: str, state: str) -> bool:
        """
        Reports whether a port state counts as open for this protocol.

        UDP often reports `open|filtered`. TCP keeps the previous rule: only `open`.

        Args:
            protocol (str): `tcp` or `udp`.
            state (str): The state nmap reported.

        Returns:
            bool: True when the port should be kept.
        """
        if protocol == 'udp':
            return state in ('open', 'open|filtered')
        return state == 'open'

    def extract_port_info(self, scanned_host: str, protocol_type: str, port_number: int, scan_data: Dict) -> Dict:
        """
        Extracts information for a scanned port.

        Args:
            scanned_host (str): IP address of the scanned host.
            protocol_type (str): Protocol type, e.g., 'tcp'.
            port_number (int): Port number being scanned.
            scan_data (dict): Scan data returned from nmap scan.

        Returns:
            dict: A dictionary containing port information, or None when the port is not open.
        """
        self.logger.info(f"Extracting port info for {scanned_host}, {protocol_type}, {port_number}")
        protocol_data = scan_data[protocol_type][port_number]
        port_info = {'host': scanned_host, 'protocol': protocol_type, 'port': port_number}
        if not self._port_is_open(protocol_type, protocol_data['state']):
            return None
        for key in ['name', 'product', 'version', 'script', 'cpe']:
            if key in protocol_data and protocol_data[key]:
                port_info[key] = protocol_data[key]

        return port_info

    def _open_ports_from_scan(self, port_scanner, protocol: str) -> List[Dict]:
        """
        Collects open ports from one finished nmap scan.

        Args:
            port_scanner: The finished scan.
            protocol (str): The protocol this pass scanned.

        Returns:
            list: Port records for open ports of that protocol.
        """
        found = []
        for scanned_host in port_scanner.all_hosts():
            host_data = port_scanner[scanned_host]
            if protocol not in host_data.all_protocols():
                continue
            for port_number in host_data[protocol].keys():
                port_info = self.extract_port_info(scanned_host, protocol, port_number, host_data)
                if port_info:
                    found.append(port_info)
        preferred = self._preferred_cpes(port_scanner)
        for port_info in found:
            cpe = preferred.get((str(port_info.get('host')), port_info.get('protocol'), str(port_info.get('port'))))
            if cpe:
                port_info['cpe'] = cpe
        os_matches = self._os_matches(port_scanner)
        for port_info in found:
            os_info = os_matches.get(str(port_info.get('host')))
            if os_info:
                port_info['os'] = os_info
        return found

    @staticmethod
    def _privileged() -> bool:
        """Whether this process can ask nmap for OS fingerprinting (root on POSIX)."""
        geteuid = getattr(os, 'geteuid', None)
        return bool(geteuid and geteuid() == 0)

    def _os_matches(self, port_scanner) -> Dict[str, Dict]:
        """
        Reads the best OS fingerprint per host from the XML of a finished scan.

        Only present when pass two ran with OS detection (privileged runs). The first
        <osmatch> element is nmap's best guess, with its accuracy.

        Args:
            port_scanner: The finished scan, with its XML still available.

        Returns:
            dict: Host address to {'name': ..., 'accuracy': ...}. Empty when the XML is
            unavailable or carries no OS match.
        """
        try:
            output = port_scanner.get_nmap_last_output()
        except Exception:
            return {}
        if not output:
            return {}
        try:
            root = ET.fromstring(output)
        except ET.ParseError:
            return {}
        matches = {}
        for host_el in root.iter('host'):
            addr_el = host_el.find("address[@type='ipv4']")
            if addr_el is None:
                addr_el = host_el.find("address[@type='ipv6']")
            if addr_el is None:
                addr_el = host_el.find('address')
            if addr_el is None or not addr_el.get('addr'):
                continue
            os_el = host_el.find('os/osmatch')
            if os_el is None or not os_el.get('name'):
                continue
            matches[addr_el.get('addr')] = {
                'name': os_el.get('name'),
                'accuracy': os_el.get('accuracy') or '',
            }
        return matches

    def _preferred_cpes(self, port_scanner) -> Dict[tuple, str]:
        """
        Chooses one CPE per port from the XML nmap wrote for a finished scan.

        python-nmap keeps only the last <cpe> element of a service, which is the operating
        system one (cpe:/o:...), so the service CPE (cpe:/a:...) is lost before
        extract_port_info runs. The XML keeps every element, in order: prefer the first
        application CPE, otherwise the first CPE nmap reported.

        Args:
            port_scanner: The finished scan, with its XML still available.

        Returns:
            dict: (host, protocol, port) to the chosen CPE text. Empty when the XML is
            unavailable or unusable, leaving the extracted values untouched.
        """
        try:
            output = port_scanner.get_nmap_last_output()
        except Exception:
            return {}
        if not output:
            return {}
        try:
            root = ET.fromstring(output)
        except ET.ParseError:
            return {}
        chosen = {}
        for host_el in root.iter('host'):
            addr_el = host_el.find("address[@type='ipv4']")
            if addr_el is None:
                addr_el = host_el.find("address[@type='ipv6']")
            if addr_el is None:
                addr_el = host_el.find('address')
            if addr_el is None or not addr_el.get('addr'):
                continue
            for port_el in host_el.iter('port'):
                cpes = [c.text.strip() for c in port_el.iter('cpe') if c.text and c.text.strip()]
                if not cpes:
                    continue
                pick = next(
                    (c for c in cpes if c.startswith('cpe:/a:') or c.startswith('cpe:2.3:a:')),
                    cpes[0],
                )
                chosen[(addr_el.get('addr'), port_el.get('protocol'), port_el.get('portid'))] = pick
        return chosen

    def scan_range(self, subnet_address: str, start_port: int, end_port: int, protocol: str = 'tcp'):
        """
        Pass one: finds open ports in a half-open range of port indexes.

        Version detection and scripts are left for pass two, so they do not run against closed ports.

        Args:
            subnet_address (str): The address of the subnet to be scanned.
            start_port (int): The first port index, inclusive.
            end_port (int): The last port index, exclusive.
            protocol (str): `tcp` or `udp`.
        """
        if end_port <= start_port:
            return

        self.logger.info(f"Scanning range {start_port}-{end_port} on subnet {subnet_address}")
        ports_enumeration = ",".join(self.ports[start_port:end_port])
        ipv6 = self._target_network(subnet_address).version == 6
        arguments = self._scan_arguments(protocol, version_detection=False, ipv6=ipv6)
        port_scanner = self._scan_nmap(subnet_address, ports_enumeration, arguments)
        filename = ScannerConstants.PASS1_XML.format(
            protocol=protocol,
            target=_safe_filename(subnet_address),
            start=start_port,
            end=end_port,
        )
        self._save_xml(filename, port_scanner)

        # A host with every requested port closed is still a host this scan checked. The parent
        # only sees queue items, and pass one runs in child processes, so the observation has to
        # travel with the open ports.
        for scanned_host in port_scanner.all_hosts():
            if self._host_in_targets(scanned_host):
                self.results_queue.put({'host': scanned_host, 'observed': True})

        for port_info in self._open_ports_from_scan(port_scanner, protocol):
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

    def _create_processes(self, subnet_address: str, port_ranges: List[tuple], protocol: str) -> List:
        """
        Creates and starts one pass-one process per port range.

        Args:
            subnet_address (str): The address of the subnet to be scanned.
            port_ranges (list): (start, end) index pairs, end exclusive.
            protocol (str): `tcp` or `udp`.

        Returns:
            list: List of created and started multiprocessing.Process objects.
        """
        processes = []
        for start_port, end_port in port_ranges:
            p = multiprocessing.Process(
                target=self.scan_range,
                args=(subnet_address, start_port, end_port, protocol),
            )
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

    def _pass_one(self, subnet_address: str, protocol: str, port_ranges: List[tuple]):
        """
        Runs pass one for one subnet and protocol, and returns the open ports it found.

        A worker failure is reported after any ports already queued, so a crash is not an empty scan.
        Pass two still runs on those ports: the banner is useful even when another chunk failed.

        Args:
            subnet_address (str): The subnet to scan.
            protocol (str): `tcp` or `udp`.
            port_ranges (list): Port-index ranges for the workers.

        Returns:
            tuple: (open port records, ScanFailed or None, hosts nmap reported).
        """
        self.results_queue = multiprocessing.Queue()
        open_ports = []
        observed = []
        seen = set()
        failure = None
        try:
            processes = self._create_processes(subnet_address, port_ranges, protocol)
            try:
                # Collect as the generator yields. list() would drop those ports when a worker
                # failure raises after the results were already produced.
                for item in self._yield_results(processes):
                    if item.get('observed') and 'port' not in item:
                        host = item.get('host')
                        if host and host not in seen:
                            seen.add(host)
                            observed.append(host)
                        continue
                    open_ports.append(item)
            except ScanFailed as error:
                failure = error
        finally:
            self._close_queue()
        return open_ports, failure, observed

    def _ports_by_host(self, open_ports: List[Dict]) -> Dict[str, List[int]]:
        """
        Groups pass-one ports by host.

        Args:
            open_ports (list): Records from pass one.

        Returns:
            dict: Host to a sorted list of unique port numbers.
        """
        grouped = {}
        for record in open_ports:
            host = record.get('host')
            port = record.get('port')
            if host is None or port is None:
                continue
            grouped.setdefault(str(host), set()).add(int(port))
        return {host: sorted(ports) for host, ports in grouped.items()}

    @staticmethod
    def _is_unidentified(record: Dict) -> bool:
        """
        Reports whether a pass-two record carries no service identity.

        nmap names a port `tcpwrapped` when every version probe was answered with a reset.
        That is a probe failure, not a service: the same ports identify normally seconds
        later, so an all-tcpwrapped pass two is retried once and otherwise falls back to
        the service name pass one reported.

        Args:
            record (dict): One extracted port record.

        Returns:
            bool: True when the record is tcpwrapped with no product.
        """
        return record.get('name') == ScannerConstants.UNIDENTIFIED_SERVICE and not record.get('product')

    @staticmethod
    def _has_identity(record: Dict) -> bool:
        """
        Reports whether a pass-two record names a fingerprinted service.

        A product counts even when nmap left the service name at tcpwrapped; a bare
        open-port record (no name at all) and a product-less tcpwrapped record do not.

        Args:
            record (dict): One extracted port record.

        Returns:
            bool: True when the record carries a service identity.
        """
        if record.get('product'):
            return True
        name = record.get('name')
        return bool(name) and name != ScannerConstants.UNIDENTIFIED_SERVICE

    def _pass_two_host(self, host: str, ports: List[int], protocol: str, ipv6: bool,
                       pass_one_records=None) -> List[Dict]:
        """
        Pass two: version detection and discovery scripts on one host's open ports.

        Args:
            host (str): The host pass one found.
            ports (list): Open ports on that host.
            protocol (str): `tcp` or `udp`.
            ipv6 (bool): Whether to pass `-6`.
            pass_one_records (list): Pass-one records for this host, used only to name a
                port pass two still returns as tcpwrapped after its one retry.

        Returns:
            list: Service records from the version scan. A pass-one port that pass two omitted is
            kept as a bare open port so the discovery is not lost.
        """
        if not ports:
            return []
        port_list = ",".join(str(port) for port in ports)
        arguments = self._scan_arguments(
            protocol,
            version_detection=True,
            ipv6=ipv6,
            scripts=ScannerConstants.DISCOVERY_SCRIPTS,
        )
        port_scanner = self._scan_nmap(host, port_list, arguments)
        filename = ScannerConstants.PASS2_XML.format(protocol=protocol, host=_safe_filename(host))
        self._save_xml(filename, port_scanner)

        found = self._open_ports_from_scan(port_scanner, protocol)
        if not any(self._has_identity(item) for item in found):
            # Nothing fingerprinted: either every port came back tcpwrapped, or nmap gave
            # up on the host and returned no port elements at all. Both are probe failures,
            # not an empty host, so retry before believing them.
            self.logger.warning(
                f'Pass two for {host} identified no services; retrying version detection once.')
            retry_scanner = self._scan_nmap(host, port_list, arguments)
            retry_found = self._open_ports_from_scan(retry_scanner, protocol)
            if any(self._has_identity(item) for item in retry_found):
                # Only the selected attempt replaces the saved XML, so the raw artifact
                # always supports the results the report was built from.
                self._save_xml(filename, retry_scanner)
                found = retry_found
        if not any(self._has_identity(item) for item in found):
            self.logger.warning(
                f'Pass two for {host} still identified no services; retrying ports individually.')
            recovered = []
            for port in ports:
                single_scanner = self._scan_nmap(host, str(port), arguments)
                self._save_xml(
                    ScannerConstants.PASS2_PORT_XML.format(
                        protocol=protocol, host=_safe_filename(host), port=port),
                    single_scanner,
                )
                recovered.extend(self._open_ports_from_scan(single_scanner, protocol))
            if any(self._has_identity(item) for item in recovered):
                found = recovered
        seen = {(item['host'], item['port'], item['protocol']) for item in found}
        for port in ports:
            key = (host, port, protocol)
            if key not in seen:
                found.append({'host': host, 'protocol': protocol, 'port': port, 'unverified': True})
        if pass_one_records:
            prior = {
                (item.get('port'), item.get('protocol') or protocol): item
                for item in pass_one_records if item.get('host') == host
            }
            for item in found:
                if not self._is_unidentified(item):
                    continue
                prior_record = prior.get((item.get('port'), item.get('protocol')))
                prior_name = prior_record.get('name') if prior_record else None
                if prior_name and prior_name != ScannerConstants.UNIDENTIFIED_SERVICE:
                    # The name is inferred from the port table, not fingerprinted. Mark it
                    # so the operator-facing warning can still tell it apart from a
                    # version-detected identity.
                    item['name'] = prior_name
                    item['unverified'] = True
        return found

    def checks_for_service(self, service: str, port: int) -> List[str]:
        """
        Chooses allowlisted follow-up checks for a service nmap already named.

        Args:
            service (str): The nmap service name.
            port (int): The open port, used only to add a TLS certificate check on common TLS ports.

        Returns:
            list: Check names, in a stable order. Empty when the service has no entry.
        """
        names = list(ScannerConstants.SERVICE_CHECKS.get(service or '', ()))
        if port in ScannerConstants.TLS_PORTS and 'ssl-cert' not in names:
            if 'ssl-cert' in ScannerConstants.FOLLOWUP_CHECKS:
                names.append('ssl-cert')
        return names

    def run_followup(self, check: str, host: str, port: int, service: str, protocol: str = 'tcp') -> Dict:
        """
        Runs one allowlisted follow-up check against a service nmap already named.

        The check name selects a fixed script. The caller cannot supply nmap arguments, a script
        path, or a command. The host must be inside this scanner's targets, and the service name
        must be one the check applies to.

        Args:
            check (str): An allowlisted check name.
            host (str): The discovered host.
            port (int): The discovered port.
            service (str): The service name nmap reported.
            protocol (str): `tcp` or `udp`.

        Returns:
            dict: Script output keyed by script name. Empty when nmap returned none.

        Raises:
            FollowupRefused: If the name, host, port, or service is not allowed.
        """
        allowed_services = ScannerConstants.FOLLOWUP_CHECKS.get(check)
        if allowed_services is None:
            raise FollowupRefused(ScannerConstants.UNKNOWN_CHECK.format(check=check))
        if not self._host_in_targets(host):
            raise FollowupRefused(ScannerConstants.CHECK_HOST_OUTSIDE.format(host=host))
        try:
            port_number = int(port)
        except (TypeError, ValueError) as error:
            raise FollowupRefused(ScannerConstants.CHECK_SERVICE_MISMATCH.format(
                check=check, service=service, port=port)) from error
        if not 0 < port_number <= 65535:
            raise FollowupRefused(ScannerConstants.CHECK_SERVICE_MISMATCH.format(
                check=check, service=service, port=port))

        service_name = service or ''
        tls_port_ok = check == 'ssl-cert' and port_number in ScannerConstants.TLS_PORTS
        # An HTTP probe may run against a service nmap did not identify (a web app on a nonstandard
        # port is often mislabeled). It is refused for a service nmap did name specifically, so it
        # never, say, runs an HTTP check on SSH.
        http_probe_ok = (check in ScannerConstants.HTTP_PROBE_CHECKS
                         and service_name not in ScannerConstants.SERVICE_CHECKS)
        if service_name not in allowed_services and not tls_port_ok and not http_probe_ok:
            raise FollowupRefused(ScannerConstants.CHECK_SERVICE_MISMATCH.format(
                check=check, service=service_name, port=port_number))

        ipv6 = ipaddress.ip_address(str(host)).version == 6
        if ipv6 and not self.ipv6:
            raise FollowupRefused(ScannerConstants.IPV6_REQUIRED)

        scripts = '--script={}'.format(check)
        script_timeout = None
        host_timeout = True
        if check in ScannerConstants.BRUTE_CHECKS:
            # Request-only credential checks: the wordlists are fixed repo files, the caller
            # supplies neither paths nor arguments, and the longer timeout bounds the run.
            # The pass-one host timeout would kill the host before that script budget is
            # spent, so this bounded one-port run opts out of it.
            scripts += ' --script-args userdb={},passdb={}'.format(
                BRUTE_USERS_FILE, BRUTE_PASSWORDS_FILE)
            script_timeout = ScannerConstants.BRUTE_SCRIPT_TIMEOUT
            host_timeout = False
        arguments = self._scan_arguments(
            protocol,
            version_detection=False,
            ipv6=ipv6 and self.ipv6,
            scripts=scripts,
            script_timeout=script_timeout,
            host_timeout=host_timeout,
        )
        port_scanner = self._scan_nmap(str(host), str(port_number), arguments)
        filename = ScannerConstants.FOLLOWUP_XML.format(
            host=_safe_filename(host),
            port=port_number,
            check=_safe_filename(check),
        )
        self._save_xml(filename, port_scanner)

        scripts = {}
        for scanned_host in port_scanner.all_hosts():
            host_data = port_scanner[scanned_host]
            if protocol not in host_data.all_protocols():
                continue
            port_data = host_data[protocol].get(port_number) or {}
            reported = port_data.get('script')
            if isinstance(reported, dict):
                scripts.update(reported)
        return scripts

    def _apply_followups(self, result: Dict) -> Dict:
        """
        Runs the allowlisted checks for one pass-two service and merges their script output.

        A failed check leaves the banner in place. An unnamed service gets no follow-up.

        Args:
            result (dict): One pass-two discovery.

        Returns:
            dict: The same discovery, with follow-up script output merged when checks ran.
        """
        from recon.nmap_identity import refine_service_identity

        script = result.get('script')
        evidence = ''
        if isinstance(script, dict):
            evidence = '\n'.join(str(value) for value in script.values())
        name, product, version = refine_service_identity(
            result.get('name') or '',
            result.get('product'),
            result.get('version'),
            evidence,
        )
        if name != (result.get('name') or '') or product != result.get('product'):
            result = dict(result)
            result['name'] = name
            if product:
                result['product'] = product
            if version:
                result['version'] = version
        service = result.get('name') or ''
        host = result.get('host')
        port = result.get('port')
        protocol = result.get('protocol') or 'tcp'
        if not service or host is None or port is None:
            return result
        if not self._host_in_targets(host):
            return result

        script = result.get('script')
        merged = dict(script) if isinstance(script, dict) else {}
        checks = self.checks_for_service(service, int(port))
        if not checks and protocol == 'tcp' and not result.get('product'):
            # Nmap found this port open but could not identify it (no product, a default or generic
            # name). Many web apps on nonstandard ports land here, so probe for HTTP directly: it
            # recovers a title and headers the fingerprint can read, and returns nothing otherwise.
            checks = list(ScannerConstants.HTTP_PROBE_CHECKS)
        for check in checks:
            try:
                merged.update(self.run_followup(check, host, port, service, protocol))
            except (FollowupRefused, ScanFailed, OSError, nmap.PortScannerError) as error:
                self.logger.info(ScannerConstants.FOLLOWUP_FAILED.format(
                    check=check, host=host, port=port))
                self.logger.info(str(error))
        # nmap reads the product for some services but never the version, because that needs
        # a short application conversation nmap does not hold. Recover it with a read-only
        # probe when the product is known but the version is not; the reply joins the evidence
        # and is parsed by the re-refinement below.
        if not result.get('version') and service == 'irc':
            from recon.version_probe import irc_version_banner
            banner = irc_version_banner(host, port)
            if banner:
                merged['irc-version'] = banner
        if merged:
            result = dict(result)
            result['script'] = merged
            # Re-refine now that follow-up output and any version probe are in the evidence:
            # a version only visible there (UnrealIRCd's numerics, an NSE banner) is applied.
            evidence = '\n'.join(str(value) for value in merged.values())
            name, product, version = refine_service_identity(
                result.get('name') or '', result.get('product'), result.get('version'), evidence)
            result['name'] = name
            if product:
                result['product'] = product
            if version:
                result['version'] = version
        return result

    def execute_scan(self) -> Dict:
        """
        Executes the scanning, evenly distributing the ports to be scanned among CPU cores.

        Each subnet is scanned in two passes per enabled protocol. Results are yielded after pass
        two and any allowlisted follow-up, because ranking needs the service banner.

        Yields:
            dict: Port information dictionary from the results_queue.

        Raises:
            ScanFailed: If a pass-one worker failed, or an IPv6 target was scanned without --ipv6.
        """
        cpu_count = multiprocessing.cpu_count()
        port_ranges = self._port_ranges(self.top_ports, cpu_count)
        self.observed_hosts = []
        self.open_ports = []

        self.logger.info(f"Starting the scanning process with {len(port_ranges)} processes "
                         f"for {self.top_ports} most common ports")

        for subnet_address in self.target_subnets:
            self._require_ipv6_flag(subnet_address)
            ipv6 = self._target_network(subnet_address).version == 6
            failure = None
            for protocol in self._protocols():
                open_ports, pass_failure, observed = self._pass_one(subnet_address, protocol, port_ranges)
                for host in observed:
                    if host not in self.observed_hosts:
                        self.observed_hosts.append(host)
                # Record pass-one ports before version detection. A failure there must not
                # turn a host that had an open port into a coverage row with none.
                for item in open_ports:
                    host = item.get('host')
                    port = item.get('port')
                    if host is None or port is None or not self._host_in_targets(host):
                        continue
                    record = {
                        'host': str(host),
                        'port': port,
                        'protocol': item.get('protocol') or protocol,
                    }
                    if record not in self.open_ports:
                        self.open_ports.append(record)
                if pass_failure is not None and failure is None:
                    failure = pass_failure
                for host, ports in self._ports_by_host(open_ports).items():
                    try:
                        discovered = self._pass_two_host(
                            host, ports, protocol, ipv6, pass_one_records=open_ports)
                    except Exception as error:
                        raise ScanFailed(
                            'The scan did not finish; version detection failed for {}.'.format(host)
                        ) from error
                    for result in discovered:
                        yield self._apply_followups(result)
            if failure is not None:
                raise failure

    def _close_queue(self) -> None:
        """
        Releases the current results queue, if one exists.
        """
        if self.results_queue is None:
            return
        self.results_queue.close()
        self.results_queue.join_thread()
        self.results_queue = None
