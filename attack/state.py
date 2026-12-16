from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class Discovery:
    """One open port found on a host, with whatever service detail nmap reported."""

    host: str
    port: int
    name: str = ""
    product: str = ""
    version: str = ""

    @property
    def service(self) -> str:
        """
        The service label used for exploit matching.

        Returns:
            str: The product name when known, otherwise the nmap service name.
        """
        return self.product or self.name or "unknown"

    def describe(self) -> str:
        """
        Renders the discovery as one readable line.

        Returns:
            str: 'host:port service version'.
        """
        version = f" {self.version}" if self.version else ""
        return f"{self.host}:{self.port} {self.service}{version}"


@dataclass
class AssessmentState:
    """
    What has been learned so far, and what has been authorized.

    This is the model's only view of the assessment: the planner is given a rendering of this state, so
    it reasons over facts this tool recorded rather than over anything re-sent from a conversation.
    """

    scope_description: str
    discoveries: Dict[Tuple[str, int], Discovery] = field(default_factory=dict)
    exploit_candidates: Dict[Tuple[str, int], List[str]] = field(default_factory=dict)
    execution_results: Dict[Tuple[str, int], List[str]] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    def record_scan(self, host: str, results: List[dict]) -> List[Discovery]:
        """
        Records scan output, replacing any earlier view of that host.

        Args:
            host (str): The scanned host.
            results (List[dict]): Raw scanner dicts with port/name/product/version keys.

        Returns:
            List[Discovery]: The discoveries recorded for this host.
        """
        # Drop stale entries for this host so a re-scan cannot leave ghost ports behind.
        for key in [key for key in self.discoveries if key[0] == host]:
            del self.discoveries[key]

        recorded = []
        for result in results:
            discovery = Discovery(
                host=host,
                port=int(result["port"]),
                name=result.get("name") or "",
                product=result.get("product") or "",
                version=result.get("version") or "",
            )
            self.discoveries[(host, discovery.port)] = discovery
            recorded.append(discovery)
        return recorded

    def record_candidates(self, host: str, port: int, candidates: List[str]) -> None:
        """
        Records ranked exploit candidates for a host and port.

        Args:
            host (str): The host.
            port (int): The port.
            candidates (List[str]): Ranked candidate descriptions.
        """
        self.exploit_candidates[(host, port)] = list(candidates)

    def record_execution(self, host: str, port: int, outcomes: List[str]) -> None:
        """
        Records the outcome of an authorized module run.

        Args:
            host (str): The host.
            port (int): The port.
            outcomes (List[str]): One line per attempted module.
        """
        self.execution_results.setdefault((host, port), []).extend(outcomes)

    def add_note(self, note: str) -> None:
        """
        Records a short note about something that happened, for the planner's benefit.

        Args:
            note (str): The note to record.
        """
        self.notes.append(note)

    def find_discovery(self, host: str, port: Optional[int] = None) -> Optional[Discovery]:
        """
        Looks up a recorded discovery.

        Args:
            host (str): The host to look for.
            port (Optional[int]): The port; when omitted, the first recorded port on that host is used.

        Returns:
            Optional[Discovery]: The matching discovery, if any.
        """
        if port is not None:
            return self.discoveries.get((host, port))
        for (recorded_host, _port), discovery in self.discoveries.items():
            if recorded_host == host:
                return discovery
        return None

    def is_empty(self) -> bool:
        """
        Reports whether anything has been discovered yet.

        Returns:
            bool: True when there is no recorded discovery.
        """
        return not self.discoveries

    def render(self, max_lines: int = 40) -> str:
        """
        Renders the state as compact text for the planner prompt.

        Args:
            max_lines (int): Cap on discovery lines, so a large scan cannot flood the prompt.

        Returns:
            str: A plain-text summary of the assessment so far.
        """
        lines = [f"Authorized scope: {self.scope_description}"]

        if self.discoveries:
            lines.append("Discovered services:")
            discoveries = list(self.discoveries.values())[:max_lines]
            lines.extend(f"- {discovery.describe()}" for discovery in discoveries)
            if len(self.discoveries) > max_lines:
                lines.append(f"- ... and {len(self.discoveries) - max_lines} more")
        else:
            lines.append("Discovered services: none yet")

        if self.exploit_candidates:
            lines.append("Exploit candidates already listed:")
            for (host, port), candidates in list(self.exploit_candidates.items())[:max_lines]:
                top = candidates[0] if candidates else "none"
                lines.append(f"- {host}:{port}: {len(candidates)} candidate(s), best: {top}")

        if self.execution_results:
            lines.append("Module runs so far:")
            for (host, port), outcomes in list(self.execution_results.items())[:max_lines]:
                for outcome in outcomes:
                    lines.append(f"- {host}:{port} {outcome}")

        if self.notes:
            lines.append("Other notes:")
            lines.extend(f"- {note}" for note in self.notes[-max_lines:])

        return "\n".join(lines)
