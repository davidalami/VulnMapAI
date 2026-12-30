"""Unit tests for LLM-assisted service fingerprint refinement (advising/fingerprint.py)."""

from advising.fingerprint import gather_evidence, refine_identity


def test_gather_evidence_joins_fingerprint_and_script_output():
    result = {
        'servicefp': 'SF-Port3000-TCP:...',
        'script': {'http-title': 'Gitea: Git with a cup of tea',
                   'http-set-cookie': 'i_like_gitea=abc; Path=/', 'blank': '   '},
    }
    evidence = gather_evidence(result)
    assert 'SF-Port3000-TCP' in evidence
    assert 'http-title: Gitea: Git with a cup of tea' in evidence
    assert 'i_like_gitea' in evidence
    assert 'blank' not in evidence  # empty values are dropped


def test_gather_evidence_is_empty_without_banner_or_scripts():
    assert gather_evidence({'product': 'Apache', 'version': '2.4.49'}) == ''


def _identity():
    return {'service': 'http', 'product': 'Golang net/http server', 'version': '', 'cpe': '', 'port': 3000}


def test_refine_identity_parses_a_json_reply_even_with_prose_and_fences():
    reply = ('Here is the fingerprint:\n```json\n'
             '{"service": "http", "product": "Gitea", "version": "1.21.3", "cpe": "",'
             ' "confidence": "High", "reason": "http-title says Gitea"}\n```\n')
    refined = refine_identity(_identity(), 'evidence', lambda messages: reply)
    assert refined['product'] == 'Gitea'
    assert refined['version'] == '1.21.3'
    assert refined['confidence'] == 'high'  # normalized to lower case
    assert refined['reason'] == 'http-title says Gitea'


def test_refine_identity_returns_none_on_unparseable_or_failing_replies():
    assert refine_identity(_identity(), 'evidence', lambda messages: 'no json here') is None

    def boom(messages):
        raise RuntimeError('endpoint down')

    assert refine_identity(_identity(), 'evidence', boom) is None


def test_refine_identity_clips_overlong_fields():
    reply = '{"service": "http", "product": "%s", "confidence": "low", "reason": "r"}' % ('x' * 400)
    refined = refine_identity(_identity(), 'evidence', lambda messages: reply)
    assert len(refined['product']) == 120


def test_high_signal_scripts_survive_the_clip_ahead_of_verbose_ones():
    # A huge low-signal script runs first; the identifying title/headers must still be included.
    result = {'script': {
        'http-sitemap-generator': 'x' * 50000,
        'http-title': 'Cube Case Gitea',
        'http-headers': 'Set-Cookie: i_like_gitea=abc; Path=/; HttpOnly',
    }}
    evidence = gather_evidence(result)
    assert 'Cube Case Gitea' in evidence
    assert 'i_like_gitea' in evidence
