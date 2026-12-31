"""Tests for nmap service identity refinement."""

from engage.importers.builtin import NMAP_IMPORTER
from recon.nmap_identity import refine_service_identity

GITEA_PORT_SNIPPET = '''<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94" xmloutputversion="1.05" start="1798457829">
<host><status state="up"/><address addr="10.129.230.148" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="3000"><state state="open"/>
<service name="ppp" servicefp="SF-Port3000-TCP%r(GetRequest,1FF6,&quot;HTTP/1\\.0\\x20200\\x20OK\\r\\nSet-Cookie:\\x20i_like_gitea=abc;\\x20Path=/&quot;)" method="table" conf="3"/>
<script id="fingerprint-strings" output="&#xa;  GetRequest: &#xa;    HTTP/1.0 200 OK&#xa;    Set-Cookie: i_like_gitea=34b4e1925fcb27ca&#xa;    &lt;title&gt; Cube Case Gitea &lt;/title&gt;&#xa;"/>
</port>
</ports></host>
</nmaprun>'''


def test_refine_http_and_gitea_from_fingerprint_evidence():
    evidence = (
        'HTTP/1.0 200 OK\nSet-Cookie: i_like_gitea=deadbee\n'
        '<title> Cube Case Gitea </title>'
    )
    name, product, version = refine_service_identity('ppp', None, None, evidence)
    assert name == 'http'
    assert product == 'Gitea'
    assert version is None


def test_refine_recovers_unrealircd_version_from_registration_numerics():
    # nmap names the product but leaves the version empty; the version is only in the
    # IRC welcome numerics, which land in the evidence.
    evidence = (
        ':irc.TestIRC.net 002 vmscan :Your host is irc.TestIRC.net, '
        'running version Unreal3.2.8.1\n'
        ':irc.TestIRC.net 004 vmscan irc.TestIRC.net Unreal3.2.8.1 iowghraAs'
    )
    name, product, version = refine_service_identity('irc', 'UnrealIRCd', None, evidence)
    assert name == 'irc'
    assert product == 'UnrealIRCd'
    assert version == '3.2.8.1'


def test_refine_names_unrealircd_when_nmap_gave_no_product():
    name, product, version = refine_service_identity(
        'irc', None, None, 'running version Unreal3.2.8.1.')
    assert product == 'UnrealIRCd'
    assert version == '3.2.8.1'


def test_refine_recovers_mysql_version_from_evidence():
    name, product, version = refine_service_identity(
        'mysql', 'MySQL', None, 'Version: 5.5.62-0ubuntu0.14.04.1')
    assert version == '5.5.62-0ubuntu0.14.04.1'


def test_refine_does_not_invent_a_version_without_evidence():
    # A MySQL that refuses the connection (host-not-allowed) exposes no version; none is
    # fabricated from an unrelated number in the error.
    name, product, version = refine_service_identity(
        'mysql', 'MySQL', None, "Host 'pop-os' is not allowed to connect")
    assert version is None


def test_refine_does_not_read_a_client_ip_as_the_mysql_version():
    # The host-not-allowed error carries the client's IPv4 address; its dotted number must
    # not be stored as the server version.
    name, product, version = refine_service_identity(
        'mysql', 'MySQL', None,
        "Host '192.0.2.10' is not allowed to connect to this MySQL server")
    assert version is None


def test_refine_recovers_mysql_version_from_a_greeting_build_string():
    # A protocol greeting carries the version with a distro build suffix and no label; the
    # "-" build tag distinguishes it from a bare IPv4.
    name, product, version = refine_service_identity(
        'mysql', 'MySQL', None, 'J\x00\x00\x005.5.62-0ubuntu0.14.04.1\x00')
    assert version == '5.5.62-0ubuntu0.14.04.1'


def test_refine_keeps_an_nmap_reported_version():
    name, product, version = refine_service_identity(
        'ftp', 'ProFTPD', '1.3.5', 'running version Unreal3.2.8.1')
    assert version == '1.3.5'


def test_nmap_importer_applies_refinement_on_mislabeled_http_port():
    out = NMAP_IMPORTER['parse'](GITEA_PORT_SNIPPET, '2026-12-28T00:00:00Z')
    service = next(record for record in out['records'] if record['type'] == 'service')
    assert service['name'] == 'http'
    assert service['product'] == 'Gitea'
    technology = next(record for record in out['records'] if record['type'] == 'technology')
    assert technology['name'] == 'Gitea'