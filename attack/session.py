from typing import Callable, List

from attack.actions import ACTION_FINISH, ACTION_SCAN, ACTION_SUMMARIZE
from attack.executor import ActionExecutor
from attack.planner import Planner, PlannerError, PlannerProtocolError, describe_action
from attack.policy import ActionPolicy
from attack.state import AssessmentState
from constants import AttackModeConstants


def ask_yes_no(prompt: str, input_func: Callable[[str], str]) -> bool:
    """
    Asks a yes/no question, defaulting to no.

    Anything other than an explicit 'y'/'yes' is treated as a refusal, so an accidental newline can never
    authorize a network action.

    Args:
        prompt (str): The question to show.
        input_func (Callable): Reads a line, injectable for tests.

    Returns:
        bool: True only for an explicit affirmative answer.

    Raises:
        EOFError: If input is exhausted, which the caller treats as cancellation.
    """
    answer = input_func(prompt)
    return answer.strip().lower() in ('y', 'yes')


class InteractiveSession:
    """
    The natural-language assessment loop.

    Per operator turn the flow is fixed: the planner proposes one action, the policy rules on it, the
    operator confirms anything that touches the network, and only then does the executor run it. No step
    can be skipped, and the model has no way to reach the executor directly.
    """

    def __init__(self, policy: ActionPolicy, executor: ActionExecutor, planner: Planner,
                 state: AssessmentState,
                 input_func: Callable[[str], str] = input,
                 output_func: Callable[[str], None] = print):
        """
        Args:
            policy (ActionPolicy): Screens every proposed action.
            executor (ActionExecutor): Runs allowed actions.
            planner (Planner): Turns operator text into actions and summaries.
            state (AssessmentState): The assessment state shared with planner and executor.
            input_func (Callable): Reads a line of operator input.
            output_func (Callable): Writes a line of output.
        """
        self.policy = policy
        self.executor = executor
        self.planner = planner
        self.state = state
        self.input_func = input_func
        self.output_func = output_func

    def run(self) -> None:
        """
        Runs the loop until the operator exits or the assessment finishes.

        End of input (Ctrl-D) is treated as an exit, so a closed stdin cannot spin the loop.
        """
        for line in self.startup_lines():
            self.output_func(line)

        while True:
            try:
                instruction = self.input_func("\nattack> ")
            except EOFError:
                self.output_func("")
                return

            if self.handle(instruction):
                return

    def startup_lines(self) -> List[str]:
        """
        Describes the session's authorization state before the first prompt.

        Returns:
            list: Banner and authorization lines.
        """
        lines = [AttackModeConstants.INTERACTIVE_BANNER]
        lines.extend(self.policy.describe_authorization())
        if self.policy.scope.is_unbounded():
            lines.append(AttackModeConstants.UNBOUNDED_SCOPE.format(scope=self.policy.scope.describe()))
        lines.append(AttackModeConstants.EXIT_HINT)
        return lines

    def handle(self, instruction: str) -> bool:
        """
        Processes one operator turn.

        Args:
            instruction (str): The operator's input.

        Returns:
            bool: True when the session should end.
        """
        instruction = (instruction or "").strip()
        if not instruction:
            return False
        if instruction.lower() in ('exit', 'quit'):
            return True
        if instruction.lower() in ('scope', 'authorization', 'auth'):
            for line in self.policy.describe_authorization():
                self.output_func(line)
            return False

        try:
            action = self.planner.propose(instruction)
        except PlannerProtocolError as protocol_error:
            # The model replied but not with an action, which usually means it answered the question in
            # prose. Rather than surface a protocol complaint, try to show that answer as a summary.
            try:
                self.output_func(self.planner.summarize(instruction))
            except PlannerError:
                self.output_func(str(protocol_error))
            return False
        except PlannerError as error:
            self.output_func(str(error))
            return False

        decision = self.policy.evaluate(action)
        if not decision.allowed:
            self.output_func(f"Refused: {decision.reason}")
            self.state.add_note(f"Refused proposed action: {action.describe()} ({decision.reason})")
            return False

        if action.kind == ACTION_FINISH:
            self.output_func(AttackModeConstants.FINISHED)
            return True

        if action.kind == ACTION_SUMMARIZE:
            self._summarize(instruction)
            return False

        shown_top_ports = None
        if action.kind == ACTION_SCAN:
            # Show the count that will actually run; the executor clamps again on its way.
            default_ports = getattr(self.executor, 'default_top_ports', self.policy.MAX_TOP_PORTS)
            shown_top_ports = self.policy.clamp_top_ports(action.top_ports, default_ports)

        for line in describe_action(action, top_ports=shown_top_ports):
            self.output_func(line)

        if decision.needs_confirmation:
            try:
                confirmed = ask_yes_no(AttackModeConstants.CONFIRM_PROMPT, self.input_func)
            except EOFError:
                self.output_func("")
                return True
            if not confirmed:
                self.output_func(AttackModeConstants.DECLINED)
                self.state.add_note(f"Operator declined: {action.describe()}")
                return False

        try:
            result = self.executor.execute(action)
        except PermissionError as error:
            # The executor re-checks the policy independently; if the two gates ever disagree, the
            # executor wins and the operator sees why.
            self.output_func(f"Refused: {error}")
            return False
        for line in result.lines:
            self.output_func(line)
        return result.finished

    def _summarize(self, instruction: str) -> None:
        """
        Prints a natural-language answer about the current assessment state.

        Args:
            instruction (str): The operator's request.
        """
        try:
            self.output_func(self.planner.summarize(instruction))
        except PlannerError as error:
            self.output_func(str(error))
