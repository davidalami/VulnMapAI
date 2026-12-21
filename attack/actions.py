import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from constants import AttackModeConstants


class ActionError(ValueError):
    """Raised when model output cannot be understood as a supported action."""


# The closed vocabulary. Anything the model names outside this set is refused, so a prompt-injected or
# hallucinated action can never reach the executor.
ACTION_SCAN = "scan"
ACTION_SUGGEST_EXPLOITS = "suggest_exploits"
ACTION_RUN_EXPLOIT = "run_exploit"
ACTION_SUMMARIZE = "summarize"
ACTION_FINISH = "finish"

SUPPORTED_ACTIONS = (
    ACTION_SCAN,
    ACTION_SUGGEST_EXPLOITS,
    ACTION_RUN_EXPLOIT,
    ACTION_SUMMARIZE,
    ACTION_FINISH,
)

# Actions that touch the network, and therefore require a host inside the scope.
NETWORK_ACTIONS = (ACTION_SCAN, ACTION_SUGGEST_EXPLOITS, ACTION_RUN_EXPLOIT)


@dataclass(frozen=True)
class Action:
    """
    One step the model asked for, after parsing but before policy checks.

    Fields are deliberately flat and small: the planner may only choose a verb and a few facts about a
    target, never a free-form command, so there is nothing here that could be interpreted as a shell
    invocation.
    """

    kind: str
    host: Optional[str] = None
    port: Optional[int] = None
    module: Optional[str] = None
    protocol: Optional[str] = None
    top_ports: Optional[int] = None
    message: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, compare=False)

    def describe(self, top_ports: Optional[int] = None) -> str:
        """
        Renders the action as a short human-readable line for the operator to confirm.

        Args:
            top_ports (int): Count to show for a scan instead of the requested one, so the
                operator confirms the clamped count that will actually run.

        Returns:
            str: A one-line description of what would happen.
        """
        if self.kind == ACTION_SCAN:
            shown = top_ports if top_ports is not None else self.top_ports
            ports = f"{shown} most common ports" if shown else "default ports"
            return f"Scan {self.host} ({ports})"
        if self.kind == ACTION_SUGGEST_EXPLOITS:
            return f"List ranked exploit candidates for {self._service_label()}"
        if self.kind == ACTION_RUN_EXPLOIT:
            return f"Run module '{self.module}' against {self._service_label()}"
        if self.kind == ACTION_SUMMARIZE:
            return "Summarize findings so far"
        if self.kind == ACTION_FINISH:
            return "Finish the assessment"
        return self.kind

    def _service_label(self) -> str:
        """
        Returns:
            str: host:port, with /udp when the action named UDP.
        """
        label = f"{self.host}:{self.port}"
        if self.protocol and self.protocol != "tcp":
            label = f"{label}/{self.protocol}"
        return label


_JSON_OBJECT = re.compile(r"\{.*\}", re.DOTALL)


def extract_json_object(text: str) -> Dict[str, Any]:
    """
    Pulls the first JSON object out of a model reply.

    Models routinely wrap JSON in prose or fenced code blocks, so the reply is not required to be pure
    JSON; but only a single object is accepted, and anything unparseable is an error rather than a guess.

    Args:
        text (str): The raw model reply.

    Returns:
        dict: The decoded object.

    Raises:
        ActionError: If no JSON object can be decoded.
    """
    if not text or not text.strip():
        raise ActionError(AttackModeConstants.EMPTY_MODEL_REPLY)

    candidate = text.strip()
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", candidate, re.DOTALL)
    if fenced:
        candidate = fenced.group(1)
    else:
        match = _JSON_OBJECT.search(candidate)
        if match:
            candidate = match.group(0)

    try:
        decoded = json.loads(candidate)
    except (TypeError, ValueError) as error:
        raise ActionError(AttackModeConstants.UNPARSEABLE_MODEL_REPLY) from error

    if not isinstance(decoded, dict):
        raise ActionError(AttackModeConstants.UNPARSEABLE_MODEL_REPLY)
    return decoded


def _optional_port(value: Any) -> Optional[int]:
    """
    Coerces a port field to an int in range, treating anything unusable as absent.

    Args:
        value: The raw field value.

    Returns:
        Optional[int]: A valid port number, or None.
    """
    if value is None or value == "":
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port <= 65535 else None


def parse_action(payload: Dict[str, Any]) -> Action:
    """
    Converts a decoded model reply into an Action, rejecting unsupported or malformed ones.

    Args:
        payload (dict): The decoded JSON object from the model.

    Returns:
        Action: The parsed action.

    Raises:
        ActionError: If the action name is unsupported or required target fields are missing.
    """
    if not isinstance(payload, dict):
        raise ActionError(AttackModeConstants.UNPARSEABLE_MODEL_REPLY)

    kind = str(payload.get("action") or "").strip().lower()
    if kind not in SUPPORTED_ACTIONS:
        raise ActionError(AttackModeConstants.UNSUPPORTED_ACTION.format(action=kind or "(none)"))

    host = payload.get("host")
    host = str(host).strip() if host is not None else None
    module = payload.get("module")
    module = str(module).strip() if module is not None else None
    message = payload.get("message")
    message = str(message).strip() if message is not None else None
    protocol = payload.get("protocol")
    protocol = str(protocol).strip().lower() if protocol is not None else None
    if protocol not in (None, "", "tcp", "udp"):
        protocol = None

    action = Action(
        kind=kind,
        host=host or None,
        port=_optional_port(payload.get("port")),
        module=module or None,
        protocol=protocol or None,
        top_ports=_optional_port(payload.get("top_ports")),
        message=message,
        raw=dict(payload),
    )

    if kind in NETWORK_ACTIONS and not action.host:
        raise ActionError(AttackModeConstants.MISSING_TARGET.format(action=kind))
    if kind in (ACTION_SUGGEST_EXPLOITS, ACTION_RUN_EXPLOIT) and action.port is None:
        raise ActionError(AttackModeConstants.MISSING_PORT.format(action=kind))
    if kind == ACTION_RUN_EXPLOIT and not action.module:
        raise ActionError(AttackModeConstants.MISSING_MODULE)

    return action
