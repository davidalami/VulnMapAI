from typing import Dict, List, Optional, Tuple

from advising.finding import Finding, identity_from_result


class AssessmentState:
    """
    What has been learned so far, and what has been authorized.

    This is the model's only view of the assessment: the planner is given a rendering of this state, so
    it reasons over facts this tool recorded rather than over anything re-sent from a conversation.

    Findings are the same shape the batch report writes, so a suggestion, a version match, and a
    confirmed run mean the same thing in both modes.
    """

    def __init__(self, scope_description: str, findings: Optional[Dict[Tuple[str, int], Finding]] = None,
                 notes: Optional[List[str]] = None):
        """
        Args:
            scope_description (str): The authorized scope, for display.
            findings (dict): Findings keyed by (host, port). Mostly for tests.
            notes (list): Short notes about what happened. Mostly for tests.
        """
        self.scope_description = scope_description
        self.findings = dict(findings or {})
        self.notes = list(notes or [])

    def record_scan(self, host: str, results: List[dict]) -> List[Finding]:
        """
        Records scan output, replacing any earlier view of that host.

        The nmap script output is kept as part of the finding identity, so a later advisory lookup
        reads the same CVE ids the batch report would.

        Args:
            host (str): The scanned host.
            results (List[dict]): Raw scanner dicts with port/name/product/version/script keys.

        Returns:
            List[Finding]: The findings recorded for this host.
        """
        # Drop stale entries for this host so a re-scan cannot leave ghost ports behind.
        for key in [key for key in self.findings if key[0] == host]:
            del self.findings[key]

        recorded = []
        for result in results:
            identity = identity_from_result({**result, "host": host})
            finding = Finding.from_identity(identity)
            self.findings[(host, finding.port)] = finding
            recorded.append(finding)
        return recorded

    def record_advisories(self, host: str, port: int, records: List[dict], reason: str = "") -> None:
        """
        Records the advisories retrieved for one finding, or why there are none.

        Args:
            host (str): The host.
            port (int): The port.
            records (List[dict]): Advisory records as produced by the retrieval module.
            reason (str): Why no record was retrieved, when the list is empty.
        """
        finding = self.findings.get((host, port))
        if finding is None:
            return
        finding.advisories = list(records or [])
        finding.advisory_reason = "" if finding.advisories else reason

    def record_candidates(self, host: str, port: int, candidates: List[dict]) -> None:
        """
        Records ranked exploit candidates for a finding.

        Args:
            host (str): The host.
            port (int): The port.
            candidates (List[dict]): Candidate dicts with path, version_confirmed, and relevance.
        """
        finding = self.findings.get((host, port))
        if finding is not None:
            finding.candidates = list(candidates)

    def record_proof_of_concept(self, host: str, port: int, proof: Optional[dict]) -> None:
        """
        Records that an authorized module returned a session.

        Args:
            host (str): The host.
            port (int): The port.
            proof (Optional[dict]): The module and detail, or None when no session opened.
        """
        finding = self.findings.get((host, port))
        if finding is not None:
            finding.proof_of_concept = proof

    def add_note(self, note: str) -> None:
        """
        Records a short note about something that happened, for the planner's benefit.

        Args:
            note (str): The note to record.
        """
        self.notes.append(note)

    def find_discovery(self, host: str, port: Optional[int] = None) -> Optional[Finding]:
        """
        Looks up a recorded finding.

        Args:
            host (str): The host to look for.
            port (Optional[int]): The port; when omitted, the first recorded port on that host is used.

        Returns:
            Optional[Finding]: The matching finding, if any.
        """
        if port is not None:
            return self.findings.get((host, port))
        for (recorded_host, _port), finding in self.findings.items():
            if recorded_host == host:
                return finding
        return None

    def is_empty(self) -> bool:
        """
        Reports whether anything has been discovered yet.

        Returns:
            bool: True when there is no recorded finding.
        """
        return not self.findings

    def render(self, max_lines: int = 40) -> str:
        """
        Renders the state as compact text for the planner prompt.

        Args:
            max_lines (int): Cap on finding lines, so a large scan cannot flood the prompt.

        Returns:
            str: A plain-text summary of the assessment so far.
        """
        lines = [f"Authorized scope: {self.scope_description}"]

        if self.findings:
            lines.append("Discovered services:")
            findings = list(self.findings.values())[:max_lines]
            lines.extend(f"- {_render_finding(finding)}" for finding in findings)
            if len(self.findings) > max_lines:
                lines.append(f"- ... and {len(self.findings) - max_lines} more")
        else:
            lines.append("Discovered services: none yet")

        if self.notes:
            lines.append("Other notes:")
            lines.extend(f"- {note}" for note in self.notes[-max_lines:])

        return "\n".join(lines)


def _render_finding(finding: Finding) -> str:
    """
    Renders one finding with its status, its best candidate, and any advisory.

    Args:
        finding (Finding): The finding to render.

    Returns:
        str: One line for the planner.
    """
    parts = [finding.describe(), f"status: {finding.status}"]
    if finding.candidates:
        parts.append(f"{len(finding.candidates)} candidate(s), best: {finding.candidates[0]['path']}")
    if finding.advisory_ids:
        parts.append("advisories: " + ", ".join(finding.advisory_ids))
    elif finding.advisory_reason:
        parts.append("no advisory: " + finding.advisory_reason)
    if finding.proof_of_concept:
        parts.append(f"session via {finding.proof_of_concept['module']}")
    return "; ".join(parts)
