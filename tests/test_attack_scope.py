import pytest

from attack.scope import ScopeError, TargetScope, normalize_host, parse_scope


def test_parse_accepts_cidr_and_single_addresses():
    scope = TargetScope.parse(['10.10.10.0/24', '192.168.1.5'])
    assert scope.contains('10.10.10.7')
    assert scope.contains('192.168.1.5')
    assert not scope.contains('192.168.1.6')
    assert not scope.contains('10.10.11.7')


def test_parse_normalizes_host_bits_so_a_wider_range_is_not_silently_authorized():
    scope = TargetScope.parse(['10.10.10.5/24'])
    assert str(scope.networks[0]) == '10.10.10.0/24'


def test_parse_rejects_empty_scope():
    with pytest.raises(ScopeError, match="at least one in-scope"):
        TargetScope.parse([])
    with pytest.raises(ScopeError):
        TargetScope.parse(['   ', ''])


@pytest.mark.parametrize('entry', ['not-an-ip', '10.0.0.0/33', '300.0.0.1', 'http://10.0.0.1'])
def test_parse_rejects_invalid_entries(entry):
    with pytest.raises(ScopeError, match="not a valid CIDR"):
        TargetScope.parse([entry])


def test_hosts_are_not_resolved_so_dns_cannot_move_a_target():
    scope = TargetScope.parse(['10.0.0.0/24'])
    with pytest.raises(ScopeError, match="not an IP address"):
        scope.contains('localhost')
    with pytest.raises(ScopeError, match="not an IP address"):
        scope.contains('example.com')


def test_ipv6_scope_only_matches_ipv6():
    scope = TargetScope.parse(['fd00::/64'])
    assert scope.contains('fd00::1')
    assert not scope.contains('10.0.0.1')


def test_ip_port_form_is_accepted_for_convenience():
    scope = TargetScope.parse(['10.0.0.0/24'])
    assert scope.contains('10.0.0.9:8080')
    assert normalize_host('10.0.0.9:8080') == '10.0.0.9'


@pytest.mark.parametrize('value', ['10.0.0.9:abc', '10.0.0.9:0', '10.0.0.9:99999'])
def test_ip_port_form_with_bad_port_is_rejected(value):
    with pytest.raises(ScopeError):
        normalize_host(value)


def test_unbounded_scope_is_flagged():
    assert TargetScope.parse(['0.0.0.0/0']).is_unbounded()
    assert not TargetScope.parse(['10.0.0.0/8']).is_unbounded()


def test_scope_is_immutable():
    scope = parse_scope(['10.0.0.0/24'])
    with pytest.raises(Exception):
        scope.networks.append('0.0.0.0/0')
    assert not scope.contains('192.168.0.1')


def test_describe_lists_networks():
    assert TargetScope.parse(['10.0.0.0/24', '10.0.1.5']).describe() == '10.0.0.0/24, 10.0.1.5/32'
