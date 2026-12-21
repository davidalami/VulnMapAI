import pytest

from attack.actions import ACTION_FINISH, ACTION_RUN_EXPLOIT, ACTION_SCAN, ACTION_SUMMARIZE, Action
from attack.planner import PlannerError, PlannerProtocolError
from attack.policy import ActionPolicy
from attack.scope import TargetScope
from attack.state import AssessmentState
from attack.session import InteractiveSession, ask_yes_no

SCOPE = TargetScope.parse(['10.10.10.0/24'])
HOST = '10.10.10.5'
OUT_OF_SCOPE = '192.168.1.5'
MODULE = 'unix/ftp/proftpd_modcopy_exec'


class ScriptedPlanner:
    """Returns canned actions/summaries so the loop can be driven without an LLM."""

    def __init__(self, actions=None, summary="A summary.", error=None):
        self.actions = list(actions or [])
        self.summary = summary
        self.error = error
        self.proposed = []

    def propose(self, instruction):
        self.proposed.append(instruction)
        if self.error:
            raise self.error
        if not self.actions:
            raise PlannerError("no more scripted actions")
        return self.actions.pop(0)

    def summarize(self, instruction):
        return self.summary


class RecordingExecutor:
    """Records executed actions instead of touching the network."""

    def __init__(self, finished=False):
        self.executed = []
        self.finished = finished

    def execute(self, action):
        from attack.executor import ExecutionResult
        self.executed.append(action)
        return ExecutionResult([f"ran {action.kind}"], finished=self.finished)


def build(actions=None, inputs=None, authorized_modules=(), auto_approve=False,
          planner_error=None, summary="A summary.", executor_finished=False):
    policy = ActionPolicy(SCOPE, authorized_modules, auto_approve=auto_approve)
    state = AssessmentState(scope_description=SCOPE.describe())
    planner = ScriptedPlanner(actions=actions, summary=summary, error=planner_error)
    executor = RecordingExecutor(finished=executor_finished)

    inputs = list(inputs or [])
    output = []

    def input_func(prompt=""):
        if not inputs:
            raise EOFError
        return inputs.pop(0)

    session = InteractiveSession(policy=policy, executor=executor, planner=planner, state=state,
                                 input_func=input_func, output_func=output.append)
    return session, executor, planner, output


# --- confirmation primitive -----------------------------------------------------------------------

@pytest.mark.parametrize('answer,expected', [
    ('y', True), ('Y', True), ('yes', True), ('YES', True), (' y ', True),
    ('n', False), ('', False), ('\n', False), ('yeah', False), ('no', False), ('y; rm -rf /', False),
])
def test_yes_no_defaults_to_no(answer, expected):
    assert ask_yes_no("?", lambda _: answer) is expected


def test_yes_no_propagates_end_of_input():
    def exhausted(_):
        raise EOFError
    with pytest.raises(EOFError):
        ask_yes_no("?", exhausted)


# --- the loop -------------------------------------------------------------------------------------

def test_confirmed_scan_executes():
    session, executor, _, output = build(actions=[Action(kind=ACTION_SCAN, host=HOST)], inputs=['y'])

    session.handle("scan the target")

    assert [a.kind for a in executor.executed] == [ACTION_SCAN]
    assert any('Proposed action' in line for line in output)


def test_scan_description_shows_the_clamped_port_count():
    # The planner asked for 1000 ports; policy caps at 300. The operator must be shown the
    # count that will actually run, not the requested one.
    session, executor, _, output = build(
        actions=[Action(kind=ACTION_SCAN, host=HOST, top_ports=1000)], inputs=['y'])

    session.handle("scan the target")

    assert any('300 most common ports' in line for line in output)
    assert not any('1000 most common ports' in line for line in output)


def test_declined_scan_does_not_execute():
    session, executor, _, output = build(actions=[Action(kind=ACTION_SCAN, host=HOST)], inputs=['n'])

    session.handle("scan the target")

    assert executor.executed == []
    assert any('Declined' in line for line in output)


def test_empty_confirmation_counts_as_declined_so_a_stray_enter_is_safe():
    session, executor, _, _ = build(actions=[Action(kind=ACTION_SCAN, host=HOST)], inputs=[''])

    session.handle("scan")

    assert executor.executed == []


def test_out_of_scope_action_is_refused_without_any_prompt_or_execution():
    session, executor, _, output = build(actions=[Action(kind=ACTION_SCAN, host=OUT_OF_SCOPE)], inputs=[])

    session.handle("scan 192.168.1.5")

    assert executor.executed == []
    assert any('Refused' in line and 'outside the authorized scope' in line for line in output)
    # Nothing should have been recorded as an approved action either.
    assert any('Refused proposed action' in note for note in session.state.notes)


def test_unauthorized_module_is_refused_without_a_confirmation_prompt():
    session, executor, _, output = build(
        actions=[Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE)], inputs=[])

    session.handle("exploit it")

    assert executor.executed == []
    assert any('not authorized' in line for line in output)


def test_authorized_module_runs_only_after_confirmation():
    session, executor, _, _ = build(
        actions=[Action(kind=ACTION_RUN_EXPLOIT, host=HOST, port=21, module=MODULE)],
        inputs=['y'], authorized_modules=[MODULE])

    session.handle("exploit it")

    assert [a.kind for a in executor.executed] == [ACTION_RUN_EXPLOIT]


def test_auto_approved_actions_do_not_read_a_confirmation():
    session, executor, _, _ = build(actions=[Action(kind=ACTION_SCAN, host=HOST)],
                                    auto_approve=True, inputs=[])

    session.handle("scan")

    assert [a.kind for a in executor.executed] == [ACTION_SCAN]


def test_summarize_prints_the_models_answer_and_executes_nothing():
    session, executor, _, output = build(actions=[Action(kind=ACTION_SUMMARIZE)], summary="Two hosts open.")

    session.handle("what did you find?")

    assert executor.executed == []
    assert "Two hosts open." in output


def test_finish_action_ends_the_session():
    session, executor, _, _ = build(actions=[Action(kind=ACTION_FINISH)])

    assert session.handle("we are done") is True
    assert executor.executed == []


def test_executor_can_end_the_session():
    session, executor, _, _ = build(actions=[Action(kind=ACTION_SCAN, host=HOST)], inputs=['y'],
                                    auto_approve=True, executor_finished=True)

    assert session.handle("scan") is True
    assert len(executor.executed) == 1


def test_planner_error_is_shown_and_nothing_executes():
    session, executor, _, output = build(planner_error=PlannerError("planner could not be reached"))

    session.handle("scan")

    assert executor.executed == []
    assert any('could not be reached' in line for line in output)


def test_prose_reply_falls_back_to_showing_the_summary():
    # A model that answers the question in prose instead of naming an action should still be useful.
    session, executor, _, output = build(planner_error=PlannerProtocolError("not an action"),
                                         summary="CUPS 2.3.3 is the only service open.")

    session.handle("what did you find?")

    assert executor.executed == []
    assert any('CUPS 2.3.3' in line for line in output)


def test_fallback_failure_reports_the_protocol_problem():
    class BrokenSummarizer(ScriptedPlanner):
        def summarize(self, instruction):
            raise PlannerError("summarizer down")

    output = []
    policy = ActionPolicy(SCOPE, authorized_modules=())
    session = InteractiveSession(policy=policy, executor=RecordingExecutor(),
                                 planner=BrokenSummarizer(error=PlannerProtocolError("not an action")),
                                 state=AssessmentState(scope_description=SCOPE.describe()),
                                 input_func=lambda _: 'y', output_func=output.append)

    session.handle("what did you find?")

    assert any('not an action' in line for line in output)


@pytest.mark.parametrize('word', ['exit', 'quit', 'EXIT'])
def test_exit_words_end_the_session_without_calling_the_planner(word):
    session, executor, planner, _ = build()

    assert session.handle(word) is True
    assert planner.proposed == []


def test_scope_command_shows_authorization_without_planning():
    session, executor, planner, output = build()

    session.handle("scope")

    assert planner.proposed == []
    assert executor.executed == []
    assert any('10.10.10.0/24' in line for line in output)


def test_blank_input_is_ignored():
    session, executor, planner, _ = build()

    assert session.handle("   ") is False
    assert planner.proposed == []


def test_run_stops_at_end_of_input_instead_of_spinning():
    session, executor, _, _ = build(actions=[Action(kind=ACTION_SUMMARIZE)])

    # No scripted input at all: the very first read raises EOFError and the loop must return.
    session.run()

    assert executor.executed == []


def test_run_stops_when_confirmation_read_hits_end_of_input():
    session, executor, _, _ = build(actions=[Action(kind=ACTION_SCAN, host=HOST)], inputs=['scan', ])

    session.run()

    # 'scan' is consumed as the instruction, then the confirmation read raises EOFError.
    assert executor.executed == []


def test_startup_lines_describe_scope_and_authorization():
    session, _, _, _ = build()
    lines = session.startup_lines()
    assert any('Interactive attack mode' in line for line in lines)
    assert any('10.10.10.0/24' in line for line in lines)
    assert any('exit' in line for line in lines)
