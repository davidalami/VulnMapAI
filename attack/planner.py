from typing import List, Optional

from attack.actions import Action, ActionError, extract_json_object, parse_action
from attack.policy import ActionPolicy
from attack.state import AssessmentState
from advising.llm import LLMClient, LLMConfigurationError, LLMRequestError, load_prompts
from constants import AttackModeConstants
from utils.logger import Logger


class PlannerError(RuntimeError):
    """Raised when no usable action can be planned, with a message safe to show the operator."""


class PlannerProtocolError(PlannerError):
    """
    Raised when the planner replied but not with a usable action, e.g. it answered in prose.

    Kept distinct from the connectivity case so the session can fall back to a summary: a model that
    described its findings instead of naming an action has produced something useful to show.
    """


class Planner:
    """
    Turns an operator sentence into exactly one validated Action.

    The planner only ever *proposes*. Everything it returns passes through parse_action (a closed
    vocabulary) and is then re-checked by the ActionPolicy before the executor sees it, so a malformed or
    manipulated reply can at most produce a refusal, never an unexpected effect.
    """

    MAX_INSTRUCTION_CHARS = 1000

    def __init__(self, policy: ActionPolicy, state: AssessmentState, client: Optional[LLMClient] = None):
        """
        Args:
            policy (ActionPolicy): Supplies the authorization text shown to the model.
            state (AssessmentState): Supplies the current findings shown to the model.
            client (Optional[LLMClient]): An existing client, mainly for tests.
        """
        self.policy = policy
        self.state = state
        self.logger = Logger(__name__).get_logger()
        self._client = client

    @property
    def client(self) -> LLMClient:
        """
        Lazily builds the LLM client so an unconfigured endpoint only breaks planning, not the CLI.

        Returns:
            LLMClient: A non-interactive client.
        """
        if self._client is None:
            self._client = LLMClient(interactive=False)
        return self._client

    def propose(self, instruction: str) -> Action:
        """
        Asks the model for the next action and returns it only if it parses.

        Args:
            instruction (str): The operator's natural-language request.

        Returns:
            Action: The proposed action, still unvalidated by the policy.

        Raises:
            PlannerError: If the instruction is empty, the model is unreachable, or the reply is not an action.
        """
        instruction = (instruction or "").strip()
        if not instruction:
            raise PlannerError(AttackModeConstants.EMPTY_MODEL_REPLY)
        if len(instruction) > self.MAX_INSTRUCTION_CHARS:
            raise PlannerError(AttackModeConstants.UNSUPPORTED_ACTION.format(action="(oversized request)"))

        prompts = load_prompts('interactive_planner_prompt')
        messages = [
            {'role': 'system', 'content': prompts['system']},
            {
                'role': 'user',
                'content': prompts['user'].format(
                    authorization="\n".join(self.policy.describe_authorization()),
                    state=self.state.render(),
                    instruction=instruction,
                ),
            },
        ]

        self.logger.info(f"Planning next action for: {instruction[:80]}")
        try:
            reply = self.client.complete(messages)
        except LLMConfigurationError as error:
            raise PlannerError(AttackModeConstants.LLM_FAILED) from error
        except LLMRequestError as error:
            self.logger.error(f"Planner request failed: {error!r}")
            raise PlannerError(AttackModeConstants.LLM_FAILED) from error

        try:
            return parse_action(extract_json_object(reply))
        except ActionError as error:
            self.logger.error(f"Planner reply was unusable: {error}")
            raise PlannerProtocolError(str(error)) from error

    def summarize(self, instruction: str) -> str:
        """
        Produces a natural-language answer about the assessment state.

        Args:
            instruction (str): The operator's request.

        Returns:
            str: The model's summary.

        Raises:
            PlannerError: If the model is unreachable.
        """
        prompts = load_prompts('interactive_summary_prompt')
        messages = [
            {'role': 'system', 'content': prompts['system']},
            {
                'role': 'user',
                'content': prompts['user'].format(
                    state=self.state.render(),
                    instruction=(instruction or "").strip(),
                ),
            },
        ]
        try:
            return self.client.complete(messages)
        except (LLMConfigurationError, LLMRequestError) as error:
            self.logger.error(f"Summary request failed: {error!r}")
            raise PlannerError(AttackModeConstants.LLM_FAILED) from error


def describe_action(action: Action, top_ports: int = None) -> List[str]:
    """
    Renders an action and the planner's justification for operator display.

    Args:
        action (Action): The proposed action.
        top_ports (int): Effective (clamped) scan size to show instead of the requested one.

    Returns:
        list: Lines to print before asking for confirmation.
    """
    return [
        AttackModeConstants.PLAN_HEADER.format(description=action.describe(top_ports=top_ports)),
        AttackModeConstants.PLAN_REASONING.format(message=action.message or AttackModeConstants.NO_MESSAGE),
    ]
