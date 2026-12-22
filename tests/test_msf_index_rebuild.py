import json

from rebuild_msf_index import build_index


def _module(root, relative, name):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "info 'Name' => '{}',\n'Description' => %q{{About {}}},\n".format(name, name))


def test_build_index_indexes_exploits_and_auxiliary_with_stable_paths(tmp_path):
    root = tmp_path / 'modules'
    _module(root, 'exploits/unix/ftp/proftpd_modcopy_exec.rb', 'ProFTPD Mod_Copy')
    _module(root, 'auxiliary/scanner/ssh/ssh_login.rb', 'SSH Login Module')
    _module(root, 'post/multi/ignored.rb', 'Ignored Post Module')
    output = tmp_path / 'index.json'

    build_index(root, output)

    entries = {entry['path']: entry['type'] for entry in json.loads(output.read_text())}
    # Exploit paths keep the historical prefix-free shape; auxiliary paths keep theirs.
    assert entries == {
        'unix/ftp/proftpd_modcopy_exec': 'exploit',
        'auxiliary/scanner/ssh/ssh_login': 'auxiliary',
    }
