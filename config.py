# configuration file for storing constants
import os
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_LLM_MODEL = "deepseek-ai/DeepSeek-V4-Flash-0731"

PROJECT_ROOT = Path(__file__).resolve().parent

# Read LLM_* and other credentials from the checkout's own .env, whatever directory the server was
# started from. An explicit path is used because find_dotenv() searches the current working
# directory, so a launcher that starts the server elsewhere would otherwise miss it. Values already
# in the real environment win (override=False), so a container's own configuration is never shadowed.
load_dotenv(PROJECT_ROOT / '.env')

EXPLOITS_DIR = "/usr/share/metasploit-framework/modules/exploits"
MSF_INDEX_FILE = PROJECT_ROOT / 'resources' / 'msf_index.json'
COMMON_PORTS = PROJECT_ROOT / 'resources' / 'ports.json'
BRUTE_USERS_FILE = PROJECT_ROOT / 'resources' / 'wordlists' / 'unix_users.txt'
BRUTE_PASSWORDS_FILE = PROJECT_ROOT / 'resources' / 'wordlists' / 'unix_passwords.txt'
# All mutable state (scan runs, the workspace database, settings) lives under one directory, so a
# container can mount a single volume. It defaults to the checkout, which keeps a dev run unchanged.
DATA_DIR = Path(os.getenv('VULNMAPAI_DATA_DIR') or PROJECT_ROOT).resolve()
REPORT_DIR = DATA_DIR / 'report'
PROMPTS_FILE = PROJECT_ROOT / 'advising' / 'prompts.yaml'

SERVER_PORT = 1337


def server_host():
    """
    Returns the address the web server listens on.

    The workspace has no login and can launch modules, so it is reachable only from this machine
    unless VULNMAPAI_HOST says otherwise. The Docker image sets it to 0.0.0.0, because a published
    container port cannot reach a loopback address inside the container.

    Returns:
        str: The configured address, or 127.0.0.1.
    """
    return (os.getenv('VULNMAPAI_HOST') or '').strip() or '127.0.0.1'
