"""
This module provides functionality to build the module index from a Metasploit install.

It walks the exploit and auxiliary module trees, parses each module's name and description,
and saves them to the JSON index. Exploit paths keep the historical shape without the
`exploit/` prefix (`unix/ftp/proftpd_modcopy_exec`); auxiliary paths keep theirs
(`auxiliary/scanner/ssh/ssh_login`), and every entry records its module `type`.
"""

import os
import re
import json
from pathlib import Path

from config import EXPLOITS_DIR, MSF_INDEX_FILE

# Where a Metasploit install keeps its module trees, newest package layout first.
_MODULE_ROOT_CANDIDATES = (
    Path('/opt/metasploit-framework/embedded/framework/modules'),
    Path('/usr/share/metasploit-framework/modules'),
    Path(EXPLOITS_DIR).parent,
)


def find_modules_root() -> Path:
    """
    Locates the Metasploit modules directory.

    Returns:
        Path: The first candidate holding both the exploit and auxiliary trees.
    """
    override = os.environ.get('MSF_MODULES_DIR')
    candidates = [Path(override)] if override else list(_MODULE_ROOT_CANDIDATES)
    for candidate in candidates:
        if (candidate / 'exploits').is_dir() and (candidate / 'auxiliary').is_dir():
            return candidate
    raise FileNotFoundError(
        'No Metasploit modules directory found; set MSF_MODULES_DIR to the framework modules root.')


def build_index(modules_dir=None, output_path=MSF_INDEX_FILE) -> None:
    """
    Parses and indexes the name and description of exploit and auxiliary modules.

    Args:
        modules_dir (str or Path): Framework modules root holding exploits/ and
            auxiliary/. Detected when omitted.
        output_path: Where the JSON index is written.
    """
    root = Path(modules_dir) if modules_dir else find_modules_root()
    index = []
    name_pattern = re.compile(r"'Name'\s*=>\s*'([^']*)'", re.IGNORECASE)
    description_pattern = re.compile(r"'Description'\s*=>\s*%q\{([^\}]*)\}", re.IGNORECASE | re.DOTALL)

    for module_type in ('exploit', 'auxiliary'):
        tree = root / ('exploits' if module_type == 'exploit' else 'auxiliary')
        for foldername, _, filenames in os.walk(tree):
            for filename in filenames:
                if not filename.endswith('.rb'):
                    continue
                filepath = Path(foldername) / filename
                try:
                    content = filepath.read_text(encoding='utf-8', errors='ignore')
                except Exception as error:
                    print(f"Error reading {filepath}: {error}")
                    continue
                name_match = name_pattern.search(content)
                description_match = description_pattern.search(content)
                if not (name_match and description_match):
                    continue
                relative = filepath.relative_to(root).as_posix()[:-3]  # remove extension
                if module_type == 'exploit':
                    relative = relative[len('exploits/'):]
                index.append({
                    'name': name_match.group(1),
                    'description': description_match.group(1),
                    'path': relative,
                    'type': module_type,
                })

    with open(output_path, 'w') as f:
        json.dump(index, f)

    # Record when the index was built, so the health check can flag a stale one.
    from datetime import datetime, timezone
    meta_path = Path(output_path).parent / 'msf_index_meta.json'
    with open(meta_path, 'w') as handle:
        json.dump({'builtAt': datetime.now(timezone.utc).isoformat(), 'modules': len(index)}, handle)


if __name__ == '__main__':
    build_index()
