"""VulnMapAI entry point: start the web server that hosts the workspace.

Scanning, exploitation and reporting all happen in the browser now. There is no command-line scan or
viewer; this process only serves the application. The listen address and port come from the
environment (`VULNMAPAI_HOST`, loopback by default) so a container or launcher can place it, and the
workspace's access protection (`VULNMAPAI_AUTH`) decides who may drive it.
"""

from config import SERVER_PORT, server_host
from webapp.app import app


def run():
    """
    Starts the web server and blocks until it stops.

    Returns:
        int: 0 on a clean shutdown, 130 on Ctrl-C.
    """
    try:
        app.run(debug=False, host=server_host(), port=SERVER_PORT, threaded=True)
    except KeyboardInterrupt:
        print('\nStopped.')
        return 130
    return 0


if __name__ == '__main__':
    raise SystemExit(run())
