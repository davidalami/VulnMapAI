import pytest

from constants import DecisionRankConstants, ExploitManagerConstants
from exploit.decision import DecisionRankError, accepted_ranking
from exploit.metasploit import (
    ExploitCandidate,
    ExploitManager,
    _derive_lhost,
    _preferred_payloads,
    rank_modules,
    rank_modules_with_method,
)


INDEX = [
    {
        "path": "unix/ftp/proftpd_modcopy_exec",
        "name": "ProFTPD 1.3.3c ModCopy Command Execution",
        "description": "This module exploits ProFTPD before 1.3.3c via mod_copy.",
    },
    {
        "path": "unix/ftp/vsftpd_234_backdoor",
        "name": "VSFTPD 2.3.4 Backdoor",
        "description": "This module exploits a backdoor in VSFTPD 2.3.4 only.",
    },
    {
        "path": "unix/http/apache_normalize_path",
        "name": "Apache Path Traversal",
        "description": "   This module exploits   HTTP Server 2.4.49.  ",
    },
    {
        "path": "multi/http/nginx_description_only",
        "name": "Web server bug",
        "description": "Affects the nginx daemon",
    },
]

PROFTPD = "unix/ftp/proftpd_modcopy_exec"
VSFTPD = "unix/ftp/vsftpd_234_backdoor"
APACHE = "unix/http/apache_normalize_path"


@pytest.fixture(autouse=True)
def no_live_decision_call(monkeypatch):
    """A key in the environment must not turn a unit test into a billed request."""
    monkeypatch.delenv("BASETEN_API_KEY", raising=False)
    monkeypatch.delenv("BASETEN_MODEL", raising=False)

    def explode(*_args, **_kwargs):
        raise AssertionError("decision ranking tried to call SystemOne")

    monkeypatch.setattr("exploit.decision.httpx.post", explode)


def answers_for(body, score):
    return {"answers": {path: {"type": "noul", "noul": score} for path in body["questions"]}}


def ranking_post(scores):
    """A SystemOne stand-in. scores maps a module path to a yes-probability."""
    calls = []

    def post(body):
        calls.append(body)
        return {"answers": {path: {"type": "noul", "noul": scores[path]} for path in body["questions"]}}

    return calls, post


# --- shortlist and heuristic fallback -------------------------------------------------------------

def test_a_generic_label_shortlists_on_the_cpe_product():
    index = INDEX + [{
        "path": "unix/http/generic_http_only",
        "name": "Generic HTTP module",
        "description": "Affects an HTTP service",
    }]

    narrowed = rank_modules(index, "http", "2.4.49", cpe="cpe:/a:apache:http_server:2.4.49")
    broad = rank_modules(index, "http", "2.4.49")

    assert [candidate.path for candidate in narrowed] == [APACHE]
    assert "unix/http/generic_http_only" in [candidate.path for candidate in broad]
    assert "unix/http/generic_http_only" not in [candidate.path for candidate in narrowed]


def test_empty_service_matches_nothing():
    assert rank_modules(INDEX, "", "1.3.3c") == []
    assert rank_modules(INDEX, None, "1.3.3c") == []


def test_service_match_is_required_and_version_confirmation_is_a_text_match():
    found = rank_modules(INDEX, "ProFTPD", "1.3.3c")

    assert [candidate.path for candidate in found] == [PROFTPD]
    assert found[0].version_confirmed
    assert found[0].relevance == 7  # name +3, version in name +3, version in description +1


def test_description_only_match_scores_lower_and_is_unconfirmed_without_a_version():
    found = rank_modules(INDEX, "nginx", "")

    assert [candidate.path for candidate in found] == ["multi/http/nginx_description_only"]
    assert not found[0].version_confirmed
    assert found[0].relevance == 1


def test_version_in_the_description_confirms_the_module():
    found = rank_modules(INDEX, "Apache", "2.4.49")

    assert found[0].path == APACHE
    assert found[0].version_confirmed
    assert found[0].relevance == 4  # name +3, version in description +1


def test_missing_version_does_not_confirm_a_module_that_contains_the_word_none():
    index = [{"path": "unix/ftp/x", "name": "ProFTPD", "description": "None"}]
    found = rank_modules(index, "ProFTPD", None)

    assert len(found) == 1
    assert not found[0].version_confirmed


def test_regex_metacharacters_in_the_service_are_literal():
    assert rank_modules(INDEX, "ProFTPD+", "1.0") == []


def test_duplicate_paths_are_listed_once():
    index = [
        {"path": PROFTPD, "name": "ProFTPD first", "description": "ProFTPD"},
        {"path": PROFTPD, "name": "ProFTPD second", "description": "ProFTPD"},
    ]
    found = rank_modules(index, "ProFTPD", "")

    assert [candidate.name for candidate in found] == ["ProFTPD first"]


def test_equal_heuristic_scores_keep_index_order():
    found = rank_modules(INDEX, "ftp", "")

    assert [candidate.path for candidate in found] == [PROFTPD, VSFTPD]
    assert all(candidate.relevance == 3 for candidate in found)
    assert all(not candidate.version_confirmed for candidate in found)


def test_unconfigured_model_keeps_the_heuristic_order(monkeypatch):
    monkeypatch.delenv("BASETEN_API_KEY", raising=False)
    found = rank_modules(INDEX, "ProFTPD", "1.3.3c")

    assert [candidate.relevance for candidate in found] == [7]


# --- request shape --------------------------------------------------------------------------------

def test_request_is_a_systemone_yes_no_question_per_module():
    calls, post = ranking_post({PROFTPD: 0.9, VSFTPD: 0.1})
    rank_modules(INDEX, "ftp", "unknown", post=post)

    body = calls[0]
    assert set(body) == {"model", "state", "questions"}
    assert body["model"] == "decision-models/baseten-mammoth-27b-latest"
    assert "messages" not in body
    assert body["state"] == "Discovered service: ftp\nDiscovered version: unknown"
    assert set(body["questions"]) == {PROFTPD, VSFTPD}

    question = body["questions"][PROFTPD]
    assert question["type"] == "noul"
    assert set(question["criteria"]) == {"true", "false"}
    assert PROFTPD in question["instructions"]
    assert "Does this Metasploit module apply" in question["instructions"]
    assert "chat/completions" not in DecisionRankConstants.API_URL


def test_unknown_versions_are_sent_as_unknown():
    for version in (None, "", "-", "?", "unknown", "null", "none", "n/a", "N/A"):
        calls, post = ranking_post({PROFTPD: 0.9})
        accepted_ranking("ProFTPD", version, [{"path": PROFTPD, "name": "ProFTPD", "description": "x"}], post=post)
        assert calls[0]["state"].endswith("Discovered version: unknown")


def test_known_version_is_sent_unchanged():
    calls, post = ranking_post({PROFTPD: 0.9})
    accepted_ranking("ProFTPD", "1.3.3a", [{"path": PROFTPD, "name": "ProFTPD", "description": "x"}], post=post)
    assert calls[0]["state"] == "Discovered service: ProFTPD\nDiscovered version: 1.3.3a"


def test_description_whitespace_is_collapsed_and_long_text_is_capped():
    description = "  leading   " + ("word " * 3000)
    calls, post = ranking_post({PROFTPD: 0.9})
    accepted_ranking(
        "ProFTPD", "1.3.3a",
        [{"path": PROFTPD, "name": "ProFTPD", "description": description}],
        post=post,
    )
    instructions = calls[0]["questions"][PROFTPD]["instructions"]
    description_line = next(line for line in instructions.splitlines() if line.startswith("Description: "))
    assert "  " not in description_line
    assert description_line.endswith("...")
    assert len(description_line) <= len("Description: ") + DecisionRankConstants.MAX_DESCRIPTION_CHARS


def test_model_id_can_be_overridden(monkeypatch):
    monkeypatch.setenv("BASETEN_MODEL", "decision-models/custom")
    calls, post = ranking_post({PROFTPD: 0.9})
    accepted_ranking("ProFTPD", "1", [{"path": PROFTPD, "name": "n", "description": "d"}], post=post)
    assert calls[0]["model"] == "decision-models/custom"


def test_questions_are_split_at_the_request_limit():
    count = DecisionRankConstants.MAX_QUESTIONS + 1
    modules = [
        {"path": f"unix/ftp/mod_{i:03d}", "name": "ProFTPD", "description": "ProFTPD"}
        for i in range(count)
    ]
    calls = []

    def post(body):
        calls.append(body)
        return answers_for(body, 0.8)

    ranking = accepted_ranking("ProFTPD", "1.3.3a", modules, post=post)

    assert [len(call["questions"]) for call in calls] == [128, 1]
    assert len(ranking) == count
    assert ranking[0][0] == "unix/ftp/mod_000"
    assert ranking[-1][0] == "unix/ftp/mod_128"


# --- probabilities --------------------------------------------------------------------------------

def test_cutoff_keeps_one_half_and_drops_anything_lower():
    calls, post = ranking_post({PROFTPD: 0.5, VSFTPD: 0.499})
    found = rank_modules(INDEX, "ftp", "", post=post)

    assert calls
    assert [(candidate.path, candidate.relevance) for candidate in found] == [(PROFTPD, 0.5)]


def test_results_sort_by_probability_then_path():
    modules = [
        {"path": "unix/ftp/b", "name": "ftp b", "description": "ftp"},
        {"path": "unix/ftp/a", "name": "ftp a", "description": "ftp"},
        {"path": "unix/ftp/c", "name": "ftp c", "description": "ftp"},
    ]
    _, post = ranking_post({"unix/ftp/b": 0.8, "unix/ftp/a": 0.8, "unix/ftp/c": 0.9})
    found = rank_modules(modules, "ftp", "", post=post)

    assert [candidate.path for candidate in found] == ["unix/ftp/c", "unix/ftp/a", "unix/ftp/b"]


def test_a_high_score_does_not_confirm_the_version_or_invent_a_path():
    def post(body):
        answers = {path: {"type": "noul", "noul": 0.99} for path in body["questions"]}
        answers["exploit/not_in_the_index"] = {"type": "noul", "noul": 0.99}
        return {"answers": answers}

    found = rank_modules(INDEX, "ftp", "", post=post)

    assert [candidate.path for candidate in found] == [PROFTPD, VSFTPD]
    assert all(not candidate.version_confirmed for candidate in found)
    assert all(candidate.relevance == 0.99 for candidate in found)


def test_model_rejection_of_every_module_does_not_fall_back_to_the_heuristic():
    _, post = ranking_post({PROFTPD: 0.2, VSFTPD: 0.1})
    assert rank_modules(INDEX, "ftp", "", post=post) == []


def test_ranking_method_is_the_one_that_actually_ran():
    _, post = ranking_post({PROFTPD: 0.86})
    kept, method = rank_modules_with_method(INDEX, "ProFTPD", "1.3.3a", post=post)
    assert [candidate.path for candidate in kept] == [PROFTPD]
    assert method == DecisionRankConstants.METHOD_BASETEN

    rejected, rejected_method = rank_modules_with_method(
        INDEX, "ftp", "", post=ranking_post({PROFTPD: 0.2, VSFTPD: 0.1})[1])
    assert rejected == []
    assert rejected_method == DecisionRankConstants.METHOD_BASETEN

    fallback, fallback_method = rank_modules_with_method(INDEX, "ProFTPD", "1.3.3c")
    assert fallback
    assert fallback_method == DecisionRankConstants.METHOD_HEURISTIC

    empty, empty_method = rank_modules_with_method(INDEX, "no-such-service", "1.0")
    assert empty == []
    assert empty_method == DecisionRankConstants.METHOD_NONE


def test_version_confirmed_stays_a_text_match_when_the_model_keeps_the_module():
    _, post = ranking_post({PROFTPD: 0.86})
    found = rank_modules(INDEX, "ProFTPD", "1.3.3a", post=post)

    assert len(found) == 1
    assert found[0].path == PROFTPD
    assert found[0].relevance == 0.86
    assert not found[0].version_confirmed  # "1.3.3a" does not appear in the module text


# --- failed responses fall back -------------------------------------------------------------------

def test_missing_answer_uses_the_heuristic():
    def post(body):
        return {"answers": {PROFTPD: {"type": "noul", "noul": 0.99}}}

    found = rank_modules(INDEX, "ftp", "", post=post)

    assert [candidate.path for candidate in found] == [PROFTPD, VSFTPD]
    assert [candidate.relevance for candidate in found] == [3, 3]


def test_malformed_probabilities_use_the_heuristic():
    bad_values = (True, False, "0.9", None, 1.2, -0.01, float("nan"))

    def post_for(value):
        def post(body):
            return {"answers": {path: {"type": "noul", "noul": value} for path in body["questions"]}}
        return post

    for value in bad_values:
        found = rank_modules(INDEX, "ProFTPD", "1.3.3c", post=post_for(value))
        assert [candidate.relevance for candidate in found] == [7]


def test_wrong_answer_type_and_missing_body_use_the_heuristic():
    bodies = (
        {"answers": {PROFTPD: {"type": "choice", "choice": "none", "noul": 0.99}}},
        {"error": "nope"},
        [],
        {"answers": "nope"},
    )

    def post_for(payload):
        def post(_body):
            return payload
        return post

    for payload in bodies:
        found = rank_modules(INDEX, "ProFTPD", "1.3.3c", post=post_for(payload))
        assert [candidate.relevance for candidate in found] == [7]


def test_request_error_uses_the_heuristic():
    def post(_body):
        raise DecisionRankError("HTTP 503: unavailable")

    found = rank_modules(INDEX, "ProFTPD", "1.3.3c", post=post)
    assert [candidate.relevance for candidate in found] == [7]


def test_exploit_target_records_the_ranking_method():
    manager = ExploitManager()
    manager.msf_index = INDEX

    ranked = manager.exploit_target({'host': '10.0.0.5', 'port': 21}, 'ProFTPD', '1.3.3c')
    unnamed = manager.exploit_target({'host': '10.0.0.5', 'port': 21}, '', '')

    assert ranked.ranking == DecisionRankConstants.METHOD_HEURISTIC
    assert unnamed.candidates == []
    assert unnamed.ranking == DecisionRankConstants.METHOD_NONE


def test_unknown_service_is_not_ranked(monkeypatch):
    # Finding.label falls back to 'unknown' when nothing was fingerprinted. Ranking that
    # literal name still ran the decision model and recorded coverage as baseten-ranked,
    # which claims a ranking no service ever received. No ranker may run at all.
    import exploit.metasploit as metasploit

    def boom(*_args, **_kwargs):
        raise AssertionError('ranker called for an unidentified service')

    monkeypatch.setattr(metasploit, 'rank_modules_with_method', boom)
    monkeypatch.setattr(metasploit, 'rank_modules', boom)
    manager = ExploitManager()
    manager.msf_index = INDEX

    outcome = manager.exploit_target({'host': '10.0.0.5', 'port': 80}, 'unknown', '')

    assert outcome.candidates == []
    assert outcome.ranking == DecisionRankConstants.METHOD_NONE
    assert manager.find_candidate_modules('unknown', '') == []
    assert manager.find_candidate_modules('tcpwrapped', '') == []


class _FakeModule:
    def __init__(self, options):
        self.options = options
        self.values = {}
        self.executed = False

    def __setitem__(self, key, value):
        self.values[key] = value

    def execute(self, **_kwargs):
        self.executed = True
        return {'job_id': 7}


class _FakePayload:
    """Payload module stand-in with the real client's strict option setter."""

    def __init__(self, name):
        self.modulename = name
        self.options = ['LHOST', 'LPORT']
        self.values = {}
        self.runoptions = self.values

    def __setitem__(self, key, value):
        if key not in self.options:
            raise KeyError(f"Invalid option '{key}'.")
        self.values[key] = value


class _FakeModules:
    def __init__(self, module):
        self.module = module
        self.used = None

    def use(self, kind, name):
        self.used = (kind, name)
        if kind == 'payload':
            return _FakePayload(name)
        return self.module


class _FakeClient:
    def __init__(self, module):
        self.modules = _FakeModules(module)


def _auxiliary_manager(monkeypatch, session_opens):
    manager = ExploitManager()
    manager.msf_index = [{
        'path': 'auxiliary/scanner/ssh/ssh_login',
        'name': 'SSH Login Module',
        'description': 'This module will attempt to login to an SSH server.',
    }]
    module = _FakeModule({'RHOSTS': None, 'RPORT': None, 'USER_FILE': None, 'PASS_FILE': None})
    manager._client = _FakeClient(module)
    monkeypatch.setattr(manager, '_wait_for_auxiliary',
                        lambda *_args, **_kwargs: session_opens)
    return manager, module


def test_authorize_all_modules_runs_every_eligible_candidate(monkeypatch):
    manager = ExploitManager()
    candidates = [
        ExploitCandidate(path='unix/ftp/confirmed', name='FTP', version_confirmed=True, relevance=0.9),
        ExploitCandidate(path='unix/ftp/unconfirmed', name='FTP', version_confirmed=False,
                         relevance=0.8),
        ExploitCandidate(path='auxiliary/scanner/ssh/ssh_login', name='SSH login',
                         version_confirmed=False, relevance=0.7),
    ]
    monkeypatch.setattr(manager, '_rank_service', lambda *args, **kwargs: (candidates, 'none'))
    launched = []
    monkeypatch.setattr(manager, 'apply_exploits',
                        lambda modules, _target: launched.extend(modules) or [])

    manager.exploit_target({'host': '10.0.0.5', 'port': 21}, 'FTP', '1.0',
                           authorize_all_modules=True)

    assert set(launched) == {'unix/ftp/confirmed', 'auxiliary/scanner/ssh/ssh_login'}


def test_authorized_auxiliary_module_runs_without_version_confirmation(monkeypatch):
    # Auxiliary candidacy needs no version text: the ranked candidate is enough, and the
    # repo wordlists are supplied for login modules. A session is the proof of concept.
    manager, module = _auxiliary_manager(monkeypatch, session_opens=True)

    outcome = manager.exploit_target(
        {'host': '10.0.0.5', 'port': 22}, 'SSH', '',
        ['auxiliary/scanner/ssh/ssh_login'])

    assert [run.path for run in outcome.runs] == ['auxiliary/scanner/ssh/ssh_login']
    assert outcome.runs[0].session is True
    assert outcome.proof_of_concept() is not None
    assert manager._client.modules.used == ('auxiliary', 'scanner/ssh/ssh_login')
    assert module.values['RHOSTS'] == '10.0.0.5'
    assert module.values['RPORT'] == 22
    assert module.values['USER_FILE'].endswith('unix_users.txt')
    assert module.values['PASS_FILE'].endswith('unix_passwords.txt')
    assert module.executed


def test_authorized_auxiliary_module_without_a_session_is_recorded_not_proven(monkeypatch):
    manager, _module = _auxiliary_manager(monkeypatch, session_opens=False)

    outcome = manager.exploit_target(
        {'host': '10.0.0.5', 'port': 22}, 'SSH', '',
        ['auxiliary/scanner/ssh/ssh_login'])

    assert outcome.runs[0].session is False
    assert outcome.proof_of_concept() is None


def test_wait_for_success_ignores_sessions_opened_before_the_run():
    # A pre-existing session must never become a later module's proof of concept.
    manager = ExploitManager()

    class _Sessions:
        # The real RPC client returns a mapping keyed by session id, not a list.
        list = {'1': {'id': 1, 'type': 'shell'}}

    class _Client:
        sessions = _Sessions()

    manager._client = _Client()

    assert manager._wait_for_success(retries=1, delay=0, known_sessions={'1'}) is False
    assert manager._wait_for_success(retries=1, delay=0, known_sessions=set()) is True


def test_wait_for_auxiliary_stops_when_the_job_finishes_without_a_session():
    # A scanner module opens no session: the wait ends when its job leaves the list,
    # not after a fixed timeout, and a session appearing mid-job ends it successfully.
    manager = ExploitManager()
    manager._client = _FakeClient(_FakeModule({}))
    polls = {'count': 0}

    def job_running(_job_id):
        polls['count'] += 1
        return polls['count'] < 2

    manager._job_running = job_running
    manager._session_ids = lambda: set()
    assert manager._wait_for_auxiliary(7, set(), timeout=30, delay=0) is False
    assert polls['count'] >= 2

    manager._session_ids = lambda: {'3'}
    assert manager._wait_for_auxiliary(7, set(), timeout=30, delay=0) is True
    # A session that predates the run still does not count.
    assert manager._wait_for_auxiliary(7, {'3'}, timeout=0, delay=0) is False


def test_preferred_payloads_prefer_self_contained_commands_and_skip_unusable_ones():
    offered = [
        'cmd/linux/ftp/aarch64/exec',
        'cmd/unix/adduser',
        'cmd/unix/bind_netcat',
        'cmd/linux/ftp/x86/meterpreter/reverse_tcp',
        'cmd/linux/ftp/x64/meterpreter/reverse_tcp',
        'linux/x86_64/meterpreter/reverse_tcp',
        'cmd/unix/reverse_ruby',
    ]

    preferred = _preferred_payloads(offered)

    # Self-contained cmd/unix payloads first (they need nothing configured), then native
    # x64. Dropped entirely: sessionless (adduser), other-arch (aarch64), and Fetch
    # payloads (cmd/<os>/ftp/...) whose FETCH_SRVHOST this path never sets.
    assert preferred == [
        'cmd/unix/bind_netcat',
        'cmd/unix/reverse_ruby',
        'linux/x86_64/meterpreter/reverse_tcp',
    ]


def test_preferred_payloads_order_command_tier_by_reliable_interpreter():
    # Metasploit offers these alphabetically, which puts exotic interpreters first; the
    # bounded budget should reach perl/python/a shell before awk or busybox telnetd.
    offered = [
        'cmd/unix/bind_awk',
        'cmd/unix/bind_aws_instance_connect',
        'cmd/unix/bind_busybox_telnetd',
        'cmd/unix/bind_perl',
        'cmd/unix/reverse_python',
        'cmd/unix/reverse_bash',
    ]

    preferred = _preferred_payloads(offered)

    # perl, python, bash lead; the unreliable ones trail in their offered order.
    assert preferred[:3] == [
        'cmd/unix/bind_perl',
        'cmd/unix/reverse_python',
        'cmd/unix/reverse_bash',
    ]
    assert preferred[3:] == [
        'cmd/unix/bind_awk',
        'cmd/unix/bind_aws_instance_connect',
        'cmd/unix/bind_busybox_telnetd',
    ]


def test_preferred_payloads_fall_back_to_native_arch_when_no_command_payload():
    # A memory-corruption exploit offers only native payloads; x64 still leads, x86 trails.
    offered = [
        'linux/x86/meterpreter/reverse_tcp',
        'linux/x64/meterpreter/reverse_tcp',
    ]

    assert _preferred_payloads(offered) == [
        'linux/x64/meterpreter/reverse_tcp',
        'linux/x86/meterpreter/reverse_tcp',
    ]


def test_derive_lhost_uses_the_route_to_the_target():
    assert _derive_lhost('127.0.0.1') == '127.0.0.1'


class _ScriptedConsole:
    """Replays canned read() answers; is_busy() falls back to the last answer's flag."""

    def __init__(self, answers):
        self._answers = list(answers)
        self._last_busy = False

    def read(self):
        answer = self._answers.pop(0) if self._answers else {'data': '', 'busy': False}
        self._last_busy = bool(answer.get('busy'))
        return answer

    def is_busy(self):
        return self._last_busy


def test_read_console_keeps_reading_through_a_busy_quiet_pause():
    # The module prints, then sleeps (busy but silent) longer than three reads, then opens the
    # session. The old idle-only stop tore the console down during the sleep; now a busy
    # console is never treated as finished.
    manager = ExploitManager()
    console = _ScriptedConsole([
        {'data': '[*] Trying to register a new IRC user\n', 'busy': True},
        {'data': '', 'busy': True},
        {'data': '', 'busy': True},
        {'data': '', 'busy': True},
        {'data': '', 'busy': True},
        {'data': '[*] Command shell session 1 opened\n', 'busy': True},
        {'data': '', 'busy': False},
        {'data': '', 'busy': False},
        {'data': '', 'busy': False},
    ])

    out = manager._read_console(console, settle=0, until_idle=True)

    assert 'session 1 opened' in out


def test_read_console_stops_once_idle_and_not_busy():
    manager = ExploitManager()
    console = _ScriptedConsole([
        {'data': '[*] Exploit completed\n', 'busy': False},
        {'data': '', 'busy': False},
        {'data': '', 'busy': False},
        {'data': '', 'busy': False},
        {'data': 'should not be read', 'busy': False},
    ])

    out = manager._read_console(console, settle=0, until_idle=True)

    assert 'Exploit completed' in out
    assert 'should not be read' not in out


def test_read_console_uses_is_busy_when_the_read_omits_the_flag():
    # Some RPC builds return no 'busy' key on read(); the console's is_busy() stands in.
    manager = ExploitManager()

    class _NoBusyKeyConsole:
        def __init__(self):
            self._reads = 0

        def read(self):
            self._reads += 1
            if self._reads == 1:
                return {'data': '[*] working\n'}
            return {'data': ''}

        def is_busy(self):
            # Busy for the first few silent reads, then done.
            return self._reads < 4

    out = manager._read_console(_NoBusyKeyConsole(), settle=0, until_idle=True)
    assert 'working' in out


class _RecordingModule(_FakeModule):
    def __init__(self, options):
        super().__init__(options)
        self.payloads_tried = []

    def execute(self, payload=None, **_kwargs):
        self.payloads_tried.append(payload)
        return {'job_id': 9, 'uuid': 'job-uuid'}


class _ExploitClient:
    """Stands in for the RPC client. `results` is what module.results answers."""

    def __init__(self, module, payloads, results=None):
        self.modules = _FakeModules(module)
        self._payloads = payloads
        self._results = results

        class _Sessions:
            list = {}

        self.sessions = _Sessions()

    def call(self, method, args=None):
        if method == 'module.results':
            return self._results if self._results is not None else {'status': 'running'}
        assert method == 'module.compatible_payloads', method
        return {'payloads': list(self._payloads)}


def _transcript_manager(monkeypatch, log, opens=False):
    """A manager whose console path is used, with a fixed transcript."""
    manager = ExploitManager()
    manager._client = _ExploitClient(_RecordingModule({'RHOSTS': None, 'RPORT': None}),
                                     ['cmd/unix/reverse_perl'])
    manager.capture_transcript = True
    monkeypatch.setattr(manager, '_console_transcript',
                        lambda *_a, **_k: (['use unix/ftp/proftpd_modcopy_exec',
                                            'set RHOSTS 172.18.0.2', 'run'], log))
    monkeypatch.setattr(manager, '_wait_for_success', lambda *_a, **_k: opens)
    monkeypatch.setattr('time.sleep', lambda *_a: None)
    return manager


def test_a_console_run_records_the_commands_and_the_output(monkeypatch):
    """The evidence has to say what was executed, not only that something was."""
    log = ('[*] Started reverse TCP handler on 172.18.0.1:4444\n'
           '[*] 172.18.0.2:21 - Connected to FTP server\n'
           '[-] 172.18.0.2:21 - Exploit aborted due to failure: unknown: '
           'Failure copying PHP payload to website path, directory not writable?\n')
    manager = _transcript_manager(monkeypatch, log)

    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})

    assert runs[0].commands[:2] == ['use unix/ftp/proftpd_modcopy_exec', 'set RHOSTS 172.18.0.2']
    assert 'Connected to FTP server' in runs[0].log
    assert 'directory not writable' in runs[0].detail
    transcript = runs[0].transcript()
    assert 'Commands' in transcript and 'Metasploit output' in transcript
    assert 'set RHOSTS 172.18.0.2' in transcript


def test_the_console_path_runs_the_module_only_once(monkeypatch):
    """The console run is the run; calling execute() too would hit the target twice."""
    manager = _transcript_manager(monkeypatch, '[-] it failed\n')
    module = manager._client.modules.module
    assert not module.executed

    manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                           {'host': '172.18.0.2', 'port': 21})
    assert not module.executed, 'execute() must not also fire when the console ran the module'


def test_a_console_failure_line_becomes_the_detail(monkeypatch):
    manager = _transcript_manager(
        monkeypatch, '[-] 172.18.0.2:21 - Failure executing payload\n')
    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})
    assert 'Failure executing payload' in runs[0].detail
    assert runs[0].session is False


def test_a_transcript_without_a_failure_line_keeps_the_generic_detail(monkeypatch):
    manager = _transcript_manager(monkeypatch, '[*] Exploit completed, but no session.\n')
    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})
    assert runs[0].detail == ExploitManagerConstants.NO_SESSION


def test_a_session_from_the_console_is_recorded_with_its_transcript(monkeypatch):
    manager = _transcript_manager(monkeypatch, '[*] Command shell session 1 opened\n', opens=True)
    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})
    assert runs[0].session is True
    assert 'Command shell session 1 opened' in runs[0].log
    assert runs[0].commands


def test_a_failed_run_reports_the_reason_metasploit_gave(monkeypatch):
    """Without this, every failure reads "opened no session" and the cause is lost."""
    manager = ExploitManager()
    manager.capture_transcript = False  # exercise the RPC path, which reads module.results
    manager._client = _ExploitClient(
        _RecordingModule({'RHOSTS': None, 'RPORT': None}),
        ['cmd/unix/reverse_perl'],
        results={'status': 'errored',
                 'error': 'Exploit aborted due to failure: unknown: 172.18.0.2:21 - '
                          'Failure copying PHP payload to website path, directory not writable?'})
    monkeypatch.setattr(manager, '_wait_for_success', lambda *_a, **_k: False)
    monkeypatch.setattr('time.sleep', lambda *_a: None)

    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})

    assert runs[0].session is False
    assert 'directory not writable' in runs[0].detail
    assert runs[0].detail != ExploitManagerConstants.NO_SESSION


def test_a_run_that_reported_no_reason_keeps_the_generic_detail(monkeypatch):
    manager = ExploitManager()
    manager.capture_transcript = False
    manager._client = _ExploitClient(_RecordingModule({'RHOSTS': None, 'RPORT': None}),
                                     ['cmd/unix/reverse_perl'])
    monkeypatch.setattr(manager, '_wait_for_success', lambda *_a, **_k: False)
    monkeypatch.setattr('time.sleep', lambda *_a: None)

    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})

    assert runs[0].detail == ExploitManagerConstants.NO_SESSION


def test_an_unreadable_result_does_not_break_the_run(monkeypatch):
    """module.results is best-effort: a refused call must not fail the whole launch."""
    manager = ExploitManager()
    manager.capture_transcript = False
    client = _ExploitClient(_RecordingModule({'RHOSTS': None, 'RPORT': None}),
                            ['cmd/unix/reverse_perl'])

    def explode(method, args=None):
        if method == 'module.results':
            raise RuntimeError('RPC is unhappy')
        return {'payloads': ['cmd/unix/reverse_perl']}

    client.call = explode
    manager._client = client
    monkeypatch.setattr(manager, '_wait_for_success', lambda *_a, **_k: False)
    monkeypatch.setattr('time.sleep', lambda *_a: None)

    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})
    assert runs[0].session is False
    assert runs[0].detail == ExploitManagerConstants.NO_SESSION


def test_an_rpc_level_refusal_is_not_mistaken_for_a_module_reason(monkeypatch):
    """A refused module.results carries error:true and no status; it is not a failure reason."""
    manager = ExploitManager()
    manager.capture_transcript = False
    manager._client = _ExploitClient(
        _RecordingModule({'RHOSTS': None, 'RPORT': None}), ['cmd/unix/reverse_perl'],
        results={'error': True, 'error_string': 'Results not found for module instance',
                 'error_message': 'Results not found for module instance'})
    monkeypatch.setattr(manager, '_wait_for_success', lambda *_a, **_k: False)
    monkeypatch.setattr('time.sleep', lambda *_a: None)

    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})
    assert runs[0].detail == ExploitManagerConstants.NO_SESSION


def test_a_session_still_wins_over_a_later_failure(monkeypatch):
    """A payload that opened a session ends the loop, so its reason is never read."""
    manager = ExploitManager()
    manager.capture_transcript = False
    manager._client = _ExploitClient(
        _RecordingModule({'RHOSTS': None, 'RPORT': None}),
        ['cmd/unix/reverse_perl'],
        results={'status': 'errored', 'error': 'should not be reached'})
    monkeypatch.setattr(manager, '_wait_for_success', lambda *_a, **_k: True)

    runs = manager.apply_exploits(['unix/ftp/proftpd_modcopy_exec'],
                                  {'host': '172.18.0.2', 'port': 21})
    assert runs[0].session is True
    assert 'should not be reached' not in runs[0].detail


def test_apply_exploits_prefers_self_contained_command_payload_and_sets_derived_lhost(monkeypatch):
    manager = ExploitManager()
    manager.capture_transcript = False
    module = _RecordingModule({'RHOSTS': None, 'RPORT': None})
    manager._client = _ExploitClient(module, [
        'cmd/linux/ftp/aarch64/exec',
        'cmd/unix/adduser',
        'cmd/linux/ftp/x64/meterpreter/reverse_tcp',
        'cmd/unix/bind_netcat',
    ])
    monkeypatch.setattr(manager, '_wait_for_success', lambda *_a, **_k: True)

    runs = manager.apply_exploits(['unix/irc/unreal_ircd_3281_backdoor'],
                                  {'host': '127.0.0.1', 'port': 6667})

    assert runs[0].session is True
    tried = module.payloads_tried[0]
    # The Fetch payload (cmd/linux/ftp/...) is dropped; the self-contained cmd/unix payload
    # that a command backdoor can actually run is tried instead.
    assert tried.modulename == 'cmd/unix/bind_netcat'
    # LHOST is a payload option: it is configured on the payload object (whose options
    # execute() merges), never on the exploit module, whose setter would reject it.
    assert tried.values['LHOST'] == '127.0.0.1'
    assert 'LHOST' not in module.values
    assert module.values['RHOSTS'] == '127.0.0.1'


def test_manager_ranks_through_the_decision_model(monkeypatch):
    manager = ExploitManager()
    manager.msf_index = INDEX

    def fake_ranking(_service, _version, modules, post=None):
        assert post is None
        return [(VSFTPD, 0.91)] if any(module["path"] == VSFTPD for module in modules) else []

    monkeypatch.setattr("exploit.metasploit.accepted_ranking", fake_ranking)
    found = manager.find_candidate_modules("ftp", "")

    assert [candidate.path for candidate in found] == [VSFTPD]
    assert found[0].relevance == 0.91
    assert found[0].describe() == f"{VSFTPD} [service-only (unconfirmed)]"


# --- HTTP -----------------------------------------------------------------------------------------

class _Response:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def test_post_sends_a_bearer_token_to_systemone(monkeypatch):
    captured = {}

    def fake_post(url, json, headers, timeout):
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers
        captured["timeout"] = timeout
        return _Response(200, {"answers": {PROFTPD: {"type": "noul", "noul": 0.75}}, "usage": {}})

    monkeypatch.setenv("BASETEN_API_KEY", "test-key")
    monkeypatch.setattr("exploit.decision.httpx.post", fake_post)

    ranking = accepted_ranking(
        "ProFTPD", "1.3.3a",
        [{"path": PROFTPD, "name": "ProFTPD", "description": "ProFTPD"}],
    )

    assert captured["url"] == "https://inference.baseten.co/v1/systemone"
    assert captured["headers"]["Authorization"] == "Bearer test-key"
    assert captured["headers"]["Content-Type"] == "application/json"
    assert captured["timeout"] == DecisionRankConstants.REQUEST_TIMEOUT
    assert captured["json"]["model"] == DecisionRankConstants.MODEL
    assert "messages" not in captured["json"]
    assert ranking == [(PROFTPD, 0.75)]


def test_http_error_and_rejected_status_fall_back(monkeypatch):
    import httpx

    def refuse(*_args, **_kwargs):
        raise httpx.ConnectError("down")

    monkeypatch.setenv("BASETEN_API_KEY", "test-key")
    monkeypatch.setattr("exploit.decision.httpx.post", refuse)
    assert accepted_ranking("ProFTPD", "1", [{"path": PROFTPD, "name": "n", "description": "d"}]) is None

    def rejected(*_args, **_kwargs):
        return _Response(422, {"error": "Question type must be choice, noul or score"})

    monkeypatch.setattr("exploit.decision.httpx.post", rejected)
    assert accepted_ranking("ProFTPD", "1", [{"path": PROFTPD, "name": "n", "description": "d"}]) is None

    def not_json(*_args, **_kwargs):
        return _Response(200, ValueError("not json"))

    monkeypatch.setattr("exploit.decision.httpx.post", not_json)
    assert accepted_ranking("ProFTPD", "1", [{"path": PROFTPD, "name": "n", "description": "d"}]) is None
