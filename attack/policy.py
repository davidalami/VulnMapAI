from dataclasses import dataclass
from typing import Iterable, List, Optional

from attack.actions import (
    ACTION_FINISH,
    ACTION_RUN_EXPLOIT,
    ACTION_SCAN,
    ACTION_SUGGEST_EXPLOITS,
    ACTION_SUMMARIZE,
    Action,
    NETWORK_ACTIONS,
)
from attack.scope import ScopeError, TargetScope
from constants import AttackModeConstants


@dataclass(frozen=True)
class Decision:
    """
    The policy verdict for one proposed action.

    allowed=False means the action must not run at all. allowed=True with needs_confirmation=True means it
    may run, but only after the operator agrees: the model can propose, an operator still disposes.
    """

    allowed: bool
    needs_confirmation: bool
    reason: Optional[str] = None


class ActionPolicy:
    """
    Decides whether a proposed action is permitted under scope and authorization rules.

    Kept deliberately free of network access and of any model influence: every check here is a pure
    function of the operator-supplied scope, the authorized module allowlist, and the action itself.
    """

    # Recon is cheap and harmless, but still touches the network, so it is capped rather than unbounded.
    MAX_TOP_PORTS = 300

    def __init__(self, scope: TargetScope, authorized_modules: Optional[Iterable[str]] = None,
                 auto_approve: bool = False, authorize_all_modules: bool = False):
        """
        Args:
            scope (TargetScope): The immutable authorized scope.
            authorized_modules (Iterable[str]): Module paths the operator pre-authorized, if any.
            auto_approve (bool): Whether in-scope actions run without a per-action confirmation. This
                removes the prompt only; the scope and the module allowlist are still enforced, because
                those are authorization decisions the operator made up front rather than per-step consent.
            authorize_all_modules (bool): Whether any eligible ranked candidate may run without naming
                each path on the command line.
        """
        self.scope = scope
        self.authorized_modules = tuple(authorized_modules or ())
        self.auto_approve = auto_approve
        self.authorize_all_modules = authorize_all_modules

    def evaluate(self, action: Action) -> Decision:
        """
        Evaluates one action against the scope and authorization rules.

        Args:
            action (Action): The parsed action.

        Returns:
            Decision: Whether it may run, and whether it needs operator confirmation first.
        """
        if action.kind in (ACTION_SUMMARIZE, ACTION_FINISH):
            return Decision(allowed=True, needs_confirmation=False)

        if action.kind in NETWORK_ACTIONS and not self.in_scope(action.host):
            # Out-of-scope work is refused outright rather than offered for confirmation: confirming it
            # would turn a scope boundary into a prompt, and the operator already stated the scope.
            return Decision(allowed=False, needs_confirmation=False,
                            reason=AttackModeConstants.OUT_OF_SCOPE.format(host=action.host,
                                                                           scope=self.scope.describe()))

        if action.kind == ACTION_SCAN:
            return Decision(allowed=True, needs_confirmation=not self.auto_approve)

        if action.kind == ACTION_SUGGEST_EXPLOITS:
            return Decision(allowed=True, needs_confirmation=not self.auto_approve)

        if action.kind == ACTION_RUN_EXPLOIT:
            return self._evaluate_module_run(action)

        # parse_action only produces the supported set, so this is unreachable defensive code.
        return Decision(allowed=False, needs_confirmation=False,
                        reason=AttackModeConstants.UNSUPPORTED_ACTION.format(action=action.kind))

    def in_scope(self, host: Optional[str]) -> bool:
        """
        Checks a host against the scope, treating an unusable host as out of scope.

        Public because the executor re-checks independently of this policy; both gates must agree.

        Args:
            host (Optional[str]): The proposed host.

        Returns:
            bool: True only for an in-scope IP address.
        """
        if not host:
            return False
        try:
            return self.scope.contains(host)
        except ScopeError:
            return False

    def _evaluate_module_run(self, action: Action) -> Decision:
        """
        Applies the strictest rule set to module execution.

        Active exploitation requires an explicit per-module authorization from the operator. The model
        never has the ability to authorize a module, so a module named only by the model is refused and
        explained rather than escalated for approval.

        Args:
            action (Action): A run_exploit action.

        Returns:
            Decision: The verdict for the module run.
        """
        if not self.authorized_modules and not self.authorize_all_modules:
            return Decision(allowed=False, needs_confirmation=False,
                            reason=AttackModeConstants.NO_MODULES_AUTHORIZED)

        if not self.authorize_all_modules and action.module not in self.authorized_modules:
            return Decision(allowed=False, needs_confirmation=False,
                            reason=AttackModeConstants.MODULE_NOT_AUTHORIZED.format(module=action.module))

        # Authorized module, in scope: confirmed per run unless the operator opted out of prompts.
        return Decision(allowed=True, needs_confirmation=not self.auto_approve)

    def clamp_top_ports(self, requested: Optional[int], default: int) -> int:
        """
        Bounds a model-requested port count so a planner cannot ask for an unbounded scan.

        Args:
            requested (Optional[int]): The count the model asked for, if any.
            default (int): The count to use when none was requested.

        Returns:
            int: A count within [1, MAX_TOP_PORTS].
        """
        if not requested:
            return min(default, self.MAX_TOP_PORTS)
        return max(1, min(int(requested), self.MAX_TOP_PORTS))

    def describe_authorization(self) -> List[str]:
        """
        Describes what the operator has authorized, for display in the prompt and to the user.

        Returns:
            list: Human-readable lines describing the current authorization state.
        """
        lines = [AttackModeConstants.SCOPE_LINE.format(scope=self.scope.describe())]
        if self.authorize_all_modules:
            lines.append(AttackModeConstants.AUTHORIZE_ALL_MODULES)
        elif self.authorized_modules:
            lines.append(AttackModeConstants.AUTHORIZED_MODULES.format(
                modules=", ".join(self.authorized_modules)))
        else:
            lines.append(AttackModeConstants.NO_AUTHORIZED_MODULES)
        lines.append(AttackModeConstants.AUTO_APPROVE_ON if self.auto_approve
                     else AttackModeConstants.AUTO_APPROVE_OFF)
        return lines
