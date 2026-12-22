"""
One finding shape, used by the batch report and the interactive session.

A finding is a service, not a module: its identity is the host, port, protocol, product, version,
and script output nmap reported. Candidates are ranked module paths kept as separate fields so an
authorized run cannot erase the ranking. A status records how far the finding got, and a proof of
concept exists only after an authorized module returned a session.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from constants import FindingConstants


def identity_from_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Builds the identity block from one nmap service result.

    The script output is kept here rather than flattened into the payload: it is part of what was
    observed about the service, and it is what an advisory lookup reads for CVE ids.

    Args:
        result (dict): One discovery dict from the scanner.

    Returns:
        dict: host, port, protocol, product, version, service, script, and cpe.
    """
    script = result.get("script")
    if not isinstance(script, dict):
        script = {"output": str(script)} if script else {}
    return {
        "host": str(result.get("host") or ""),
        "port": result.get("port"),
        "protocol": str(result.get("protocol") or "tcp"),
        "product": str(result.get("product") or ""),
        "version": str(result.get("version") or ""),
        "service": str(result.get("name") or result.get("service") or ""),
        "script": script,
        "cpe": _cpe_text(result.get("cpe")),
    }


def _cpe_text(raw) -> str:
    """
    Keeps the CPE nmap reported, including a list if a caller stored one.

    Args:
        raw: The discovery CPE, a string, a list of strings, or None.

    Returns:
        str: The first application CPE, otherwise the first non-empty CPE, otherwise ''.
    """
    if isinstance(raw, list):
        chosen = ""
        for item in raw:
            text = str(item or "").strip()
            if not text:
                continue
            if text.startswith("cpe:/a:") or text.startswith("cpe:2.3:a:"):
                return text
            if not chosen:
                chosen = text
        return chosen
    return str(raw or "").strip()


def candidate_record(path: str, version_confirmed: bool, relevance: float) -> Dict[str, Any]:
    """
    Builds one candidate entry.

    Args:
        path (str): Metasploit module path.
        version_confirmed (bool): Whether the discovered version text appears in the module.
        relevance (float): Ranking score, model probability or local heuristic.

    Returns:
        dict: path, version_confirmed, and relevance.
    """
    return {"path": path, "version_confirmed": bool(version_confirmed), "relevance": relevance}


def run_record(run) -> Dict[str, Any]:
    """
    Builds one executed-run entry from an ExploitRun.

    Every authorized launch is recorded, session or not: a scanner or login auxiliary
    that found credentials but opened no shell is still a result, and it must not vanish
    just because only sessions become proofs of concept.

    Args:
        run: An object with path, session, and detail attributes.

    Returns:
        dict: module, session, and detail.
    """
    return {"module": run.path, "session": bool(run.session), "detail": run.detail}


def status_for(candidates: List[Dict[str, Any]], proof_of_concept: Optional[Dict[str, Any]]) -> str:
    """
    Derives the finding status from its candidates and any confirmed run.

    Args:
        candidates (list): Candidate dicts, possibly empty.
        proof_of_concept (Optional[dict]): Set only when an authorized module returned a session.

    Returns:
        str: `executed`, `version-confirmed`, or `ranked`.
    """
    if proof_of_concept:
        return FindingConstants.STATUS_EXECUTED
    if any(candidate.get("version_confirmed") for candidate in candidates):
        return FindingConstants.STATUS_VERSION_CONFIRMED
    return FindingConstants.STATUS_RANKED


def candidate_lines(candidates) -> List[str]:
    """
    Renders candidates as display lines, accepting the legacy string shape too.

    Reports written before candidates became fields stored one string like
    `path [version-confirmed]`, or several joined with '<br>'. Both still render.

    Args:
        candidates: A list of candidate dicts, legacy strings, or None.

    Returns:
        list: One line per candidate, empty entries dropped.
    """
    if not candidates:
        return []
    if isinstance(candidates, str):
        candidates = candidates.split('<br>')

    lines = []
    for candidate in candidates:
        if isinstance(candidate, dict):
            path = str(candidate.get("path") or "").strip()
            if not path:
                continue
            lines.append(f"{path} [{_confidence_label(candidate)}] {_relevance_label(candidate)}".rstrip())
            continue
        text = str(candidate).strip()
        if text:
            lines.append(text)
    return lines


def _confidence_label(candidate: Dict[str, Any]) -> str:
    return "version-confirmed" if candidate.get("version_confirmed") else "service-only (unconfirmed)"


def _relevance_label(candidate: Dict[str, Any]) -> str:
    relevance = candidate.get("relevance")
    if isinstance(relevance, bool) or not isinstance(relevance, (int, float)):
        return ""
    return f"(relevance {relevance:g})"


@dataclass
class Finding:
    """
    One discovered service, its ranked candidates, and how far the assessment got.

    The interactive session keeps this object in memory and the batch scan serializes it, so both
    modes record the same fields. `advisories` is not serialized into the batch payload: those
    records are stored once per host in `run.json`, and a finding refers to them by id.
    """

    host: str
    port: int
    protocol: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    cpe: str = ""
    script: Dict[str, Any] = field(default_factory=dict)
    candidates: List[Dict[str, Any]] = field(default_factory=list)
    advisories: List[Dict[str, Any]] = field(default_factory=list)
    advisory_reason: str = ""
    advisory_match: str = ""
    proof_of_concept: Optional[Dict[str, Any]] = None
    runs: List[Dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_identity(cls, identity: Dict[str, Any]) -> "Finding":
        """
        Builds a finding from an identity block.

        Args:
            identity (dict): As produced by identity_from_result().

        Returns:
            Finding: The finding, with no candidates or advisories yet.
        """
        port = identity.get("port")
        return cls(
            host=str(identity.get("host") or ""),
            port=int(port) if isinstance(port, int) or (isinstance(port, str) and port.isdigit()) else 0,
            protocol=str(identity.get("protocol") or "tcp"),
            service=str(identity.get("service") or ""),
            product=str(identity.get("product") or ""),
            version=str(identity.get("version") or ""),
            cpe=_cpe_text(identity.get("cpe")),
            script=identity.get("script") if isinstance(identity.get("script"), dict) else {},
        )

    @property
    def label(self) -> str:
        """
        The service name used for exploit matching and display.

        Returns:
            str: The product name when known, otherwise the nmap service name.
        """
        return self.product or self.service or "unknown"

    @property
    def title(self) -> str:
        """
        Returns:
            str: Product and version, as shown at the top of a report.
        """
        return " ".join(part for part in (self.label, self.version) if part)

    @property
    def status(self) -> str:
        """
        Returns:
            str: `executed`, `version-confirmed`, or `ranked`.
        """
        return status_for(self.candidates, self.proof_of_concept)

    @property
    def advisory_ids(self) -> List[str]:
        """
        Returns:
            list: Ids of the advisories that matched this service.
        """
        ids = []
        for record in self.advisories:
            record_id = record.get("id")
            if record_id and record_id not in ids:
                ids.append(record_id)
        return ids

    def identity(self) -> Dict[str, Any]:
        """
        Returns:
            dict: The identity block for this finding.
        """
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "product": self.product,
            "version": self.version,
            "service": self.service,
            "script": self.script,
            "cpe": self.cpe,
        }

    def to_dict(self) -> Dict[str, Any]:
        """
        Serializes the finding as stored fields.

        Returns:
            dict: identity, candidates, advisory_ids, advisory_reason, advisory_match, status,
            proof_of_concept, and runs.
        """
        return {
            "identity": self.identity(),
            "candidates": list(self.candidates),
            "advisory_ids": self.advisory_ids,
            "advisory_reason": "" if self.advisories else self.advisory_reason,
            "advisory_match": self.advisory_match,
            "status": self.status,
            "proof_of_concept": self.proof_of_concept,
            "runs": list(self.runs),
        }

    def describe(self) -> str:
        """
        Returns:
            str: 'host:port service version' on one line.
        """
        version = f" {self.version}" if self.version else ""
        where = f"{self.host}:{self.port}"
        if self.protocol and self.protocol != "tcp":
            where = f"{where}/{self.protocol}"
        return f"{where} {self.label}{version}"


class HostAdvisories:
    """
    The advisories retrieved for one host, each with the ports where it matched.

    An advisory is a fact about a host, not about one service, so the same CVE seen on ports 80
    and 443 is stored once and lists both ports. This is what stops the batch report from writing
    an identical record into every matching service file.
    """

    def __init__(self, host: str):
        self.host = str(host)
        self._records: Dict[str, Dict[str, Any]] = {}

    def add(self, port: int, records) -> None:
        """
        Merges one service's advisory records into this host's list.

        Args:
            port (int): The port the records matched.
            records (list): Evidence records as produced by the retrieval module.
        """
        for record in records or []:
            if not isinstance(record, dict) or not record.get("id"):
                continue
            # One record per advisory id, whichever source returned it. Prefer the copy
            # that carries a score so an unscored duplicate never shadows the scored one.
            key = str(record["id"])
            stored = self._records.get(key)
            if stored is None:
                stored = dict(record)
                stored["ports"] = []
                self._records[key] = stored
            elif not stored.get("score") and record.get("score"):
                ports = stored["ports"]
                stored = dict(record)
                stored["ports"] = ports
                self._records[key] = stored
            if port not in stored["ports"]:
                stored["ports"].append(port)

    def records(self) -> List[Dict[str, Any]]:
        """
        Returns:
            list: Each advisory once, with its ports sorted.
        """
        merged = []
        for record in self._records.values():
            entry = dict(record)
            entry["ports"] = sorted(entry["ports"])
            merged.append(entry)
        return merged

    def is_empty(self) -> bool:
        """
        Returns:
            bool: True when this host has no advisory.
        """
        return not self._records
