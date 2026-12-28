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


def test_nmap_importer_applies_refinement_on_mislabeled_http_port():
    out = NMAP_IMPORTER['parse'](GITEA_PORT_SNIPPET, '2026-12-28T00:00:00Z')
    service = next(record for record in out['records'] if record['type'] == 'service')
    assert service['name'] == 'http'
    assert service['product'] == 'Gitea'
    technology = next(record for record in out['records'] if record['type'] == 'technology')
    assert technology['name'] == 'Gitea'