import pytest

from attack.actions import (
    ACTION_FINISH,
    ACTION_RUN_EXPLOIT,
    ACTION_SCAN,
    ACTION_SUGGEST_EXPLOITS,
    ACTION_SUMMARIZE,
    Action,
)
from attack.policy import ActionPolicy, Decision
from attack.scope import TargetScope
from constants import AttackModeConstants

SCOPE = TargetScope.parse(['10.10.10.0/24'])
IN_SCOPE = '10.10.10.5'
OUT_OF_SCOPE = '192.168.1.5'
MODULE = 'unix/ftp/proftpd_modcopy_exec'


def policy(**kwargs):
    return ActionPolicy(SCOPE, **kwargs)


def scan(host):
    return Action(kind=ACTION_SCAN, host=host)


def suggest(host, port=80):
    return Action(kind=ACTION_SUGGEST_EXPLOITS, host=host, port=port)


def run(host, module=MODULE, port=80):
    return Action(kind=ACTION_RUN_EXPLOIT, host=host, port=port, module=module)


# --- scope boundary -------------------------------------------------------------------------------

def test_in_scope_scan_is_allowed_but_needs_confirmation():
    decision = policy().evaluate(scan(IN_SCOPE))
    assert decision.allowed
    assert decision.needs_confirmation


def test_out_of_scope_scan_is_refused_not_offered_for_confirmation():
    decision = policy().evaluate(scan(OUT_OF_SCOPE))
    assert not decision.allowed
    # Refusing outright keeps the scope a hard boundary rather than something a 'y' can cross.
    assert not decision.needs_confirmation
    assert 'outside the authorized scope' in decision.reason


@pytest.mark.parametrize('action', [scan(OUT_OF_SCOPE), suggest(OUT_OF_SCOPE), run(OUT_OF_SCOPE)])
def test_every_network_action_is_refused_out_of_scope(action):
    assert not policy(authorized_modules=[MODULE]).evaluate(action).allowed


def test_a_hostname_is_refused_rather_than_resolved():
    decision = policy().evaluate(scan('localhost'))
    assert not decision.allowed
    assert 'outside the authorized scope' in decision.reason


def test_encoded_or_odd_host_text_cannot_slip_through():
    # None of these are a plain address inside the scope, so each must be refused rather than throw.
    for host in ['10.10.10.5/24', '10.010.10.5', '::1', '10.10.10.5:80:90', '10.10.10.5x']:
        assert not policy().evaluate(scan(host)).allowed


def test_scope_cannot_be_widened_between_calls():
    p = policy()
    assert p.evaluate(scan(IN_SCOPE)).allowed
    assert not p.evaluate(scan(OUT_OF_SCOPE)).allowed
    # The out-of-scope refusal does not leave any permissive state behind.
    assert p.evaluate(scan(IN_SCOPE)).allowed


# --- auto approval --------------------------------------------------------------------------------

def test_auto_approve_skips_confirmation_for_in_scope_actions():
    p = policy(auto_approve=True, authorized_modules=[MODULE])
    assert p.evaluate(scan(IN_SCOPE)) == Decision(allowed=True, needs_confirmation=False)
    assert not p.evaluate(suggest(IN_SCOPE)).needs_confirmation
    assert not p.evaluate(run(IN_SCOPE)).needs_confirmation


def test_auto_approve_still_enforces_scope():
    p = policy(auto_approve=True, authorized_modules=[MODULE])
    for action in (scan(OUT_OF_SCOPE), suggest(OUT_OF_SCOPE), run(OUT_OF_SCOPE)):
        decision = p.evaluate(action)
        assert not decision.allowed


def test_auto_approve_still_enforces_module_authorization():
    p = policy(auto_approve=True)
    decision = p.evaluate(run(IN_SCOPE))
    assert not decision.allowed
    assert 'not authorized' in decision.reason


# --- active exploitation --------------------------------------------------------------------------

def test_module_run_without_authorization_is_refused_with_a_hint():
    decision = policy().evaluate(run(IN_SCOPE))
    assert not decision.allowed
    assert 'not authorized' in decision.reason
    assert '--authorize-module' in decision.reason


def test_module_named_only_by_the_model_is_refused():
    p = policy(authorized_modules=['unix/http/other_module'])
    decision = p.evaluate(run(IN_SCOPE, module=MODULE))
    assert not decision.allowed
    assert "not authorized" in decision.reason


def test_authorize_all_modules_allows_any_named_module():
    decision = policy(authorize_all_modules=True).evaluate(
        run(IN_SCOPE, module='auxiliary/scanner/ssh/ssh_login'))
    assert decision.allowed
    assert decision.needs_confirmation


def test_authorize_all_modules_describe_authorization():
    lines = policy(authorize_all_modules=True).describe_authorization()
    assert AttackModeConstants.AUTHORIZE_ALL_MODULES in lines


def test_authorized_module_still_requires_per_run_confirmation():
    decision = policy(authorized_modules=[MODULE]).evaluate(run(IN_SCOPE))
    assert decision.allowed
    assert decision.needs_confirmation


def test_authorized_module_is_still_blocked_out_of_scope():
    decision = policy(authorized_modules=[MODULE]).evaluate(run(OUT_OF_SCOPE))
    assert not decision.allowed


def test_module_path_matching_is_exact():
    p = policy(authorized_modules=[MODULE])
    for variant in [MODULE + ' ', MODULE.upper(), 'msf/' + MODULE, MODULE + '; whoami']:
        assert not p.evaluate(run(IN_SCOPE, module=variant)).allowed


# --- non-network actions --------------------------------------------------------------------------

@pytest.mark.parametrize('kind', [ACTION_SUMMARIZE, ACTION_FINISH])
def test_summarize_and_finish_never_need_confirmation(kind):
    decision = policy().evaluate(Action(kind=kind))
    assert decision.allowed
    assert not decision.needs_confirmation


# --- bounds ---------------------------------------------------------------------------------------

@pytest.mark.parametrize('requested,expected', [
    (None, 100), (0, 100), (5, 5), (300, 300), (301, 300), (10 ** 9, 300), (-5, 1),
])
def test_top_ports_are_clamped(requested, expected):
    assert policy().clamp_top_ports(requested, 100) == expected


def test_default_top_ports_is_also_capped():
    assert policy().clamp_top_ports(None, 5000) == ActionPolicy.MAX_TOP_PORTS


def test_authorization_description_is_explicit_about_the_default():
    lines = policy().describe_authorization()
    assert any('10.10.10.0/24' in line for line in lines)
    assert any('none' in line and 'recon and suggestions only' in line for line in lines)

    with_modules = policy(authorized_modules=[MODULE]).describe_authorization()
    assert any(MODULE in line for line in with_modules)
