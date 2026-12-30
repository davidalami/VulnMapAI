"""Access control for the workspace server.

The workspace can launch exploits, so reaching the port must not be enough to drive it. Three modes:

* ``off`` — no gate. This is the default when the app is embedded directly (the whole test suite,
  and an existing deployment that has not opted in). Nothing changes.
* ``local`` — the launcher opens a one-time link, ``/auth?token=…``, which sets a signed session
  cookie. Every other request without that cookie is refused. No password, because the token never
  leaves the machine. This is what the desktop launcher and the loopback-only container use.
* ``network`` — a password is required (``VULNMAPAI_PASSWORD``); the operator logs in once. Use this
  only when the server is deliberately exposed beyond loopback.

Independently of the mode, every request's ``Host`` header is checked against an allowlist so a
DNS-rebinding page cannot reach a loopback server, and every state-changing request's ``Origin`` is
checked, so a foreign page cannot ride an existing session.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from urllib.parse import urlparse

SESSION_COOKIE = 'engage_session'
SESSION_MAX_AGE = 30 * 24 * 3600  # seconds; a local session is long-lived, re-auth is one click

# Methods that change state must carry a same-origin Origin (when the browser sends one).
_UNSAFE_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})


class Auth:
    """Holds the mode, the signing secret, and the local token or network password."""

    def __init__(self, mode=None, host='127.0.0.1', port=1337, single_user=True):
        self.mode = (mode or os.getenv('VULNMAPAI_AUTH') or 'off').strip().lower()
        if self.mode not in ('off', 'local', 'network'):
            self.mode = 'off'
        self.host = host
        self.port = int(port)
        self.single_user = single_user
        self._secret = (os.getenv('VULNMAPAI_SECRET') or secrets.token_hex(32)).encode('utf-8')
        # The local one-time token the launcher embeds in its link.
        self.token = secrets.token_urlsafe(24) if self.mode == 'local' else ''
        self.password = (os.getenv('VULNMAPAI_PASSWORD') or '').strip()
        if self.mode == 'network' and not self.password:
            # Refuse to expose the server with no password: fall back to local-only, which is safe.
            self.mode = 'local'
            self.token = secrets.token_urlsafe(24)

    # -- allowed hosts (DNS-rebinding defence) -----------------------------------------------

    def allowed_hosts(self):
        """Returns the set of Host header values this server answers to."""
        names = {'127.0.0.1', 'localhost', '[::1]', '::1'}
        configured = (os.getenv('VULNMAPAI_PUBLIC_HOST') or '').strip()
        if configured:
            names.add(configured)
        hosts = set()
        for name in names:
            hosts.add(name)
            hosts.add('{}:{}'.format(name, self.port))
        return hosts

    def host_allowed(self, host_header):
        """Returns True when the request's Host is one this server recognizes."""
        if not host_header:
            return False
        return host_header.strip().lower() in {h.lower() for h in self.allowed_hosts()}

    def origin_ok(self, method, origin, host_header):
        """Returns True when a state-changing request's Origin matches its Host (or none was sent)."""
        if method not in _UNSAFE_METHODS or not origin:
            return True
        try:
            netloc = urlparse(origin).netloc
        except ValueError:
            return False
        return bool(netloc) and netloc.lower() == (host_header or '').lower()

    # -- sessions ----------------------------------------------------------------------------

    def issue(self, user_id):
        """Mints a signed session value for a user id."""
        issued = str(int(time.time()))
        body = '{}.{}'.format(user_id, issued)
        return '{}.{}'.format(body, self._sign(body))

    def _sign(self, body):
        return hmac.new(self._secret, body.encode('utf-8'), hashlib.sha256).hexdigest()

    def verify(self, cookie):
        """Returns the user id a session cookie proves, or None when it is missing or invalid."""
        if not cookie or cookie.count('.') != 2:
            return None
        user_id, issued, signature = cookie.split('.')
        body = '{}.{}'.format(user_id, issued)
        if not hmac.compare_digest(signature, self._sign(body)):
            return None
        try:
            if time.time() - int(issued) > SESSION_MAX_AGE:
                return None
        except ValueError:
            return None
        return user_id

    def check_token(self, token):
        """Constant-time comparison of a presented local token against this server's."""
        return bool(self.token) and hmac.compare_digest(token or '', self.token)

    def check_password(self, password):
        """Constant-time comparison of a presented password against the configured one."""
        # Encode to bytes: compare_digest rejects str with non-ASCII, so a correct non-ASCII
        # password (e.g. "café-password") would otherwise raise TypeError and 500 the login.
        return bool(self.password) and hmac.compare_digest(
            (password or '').encode('utf-8'), self.password.encode('utf-8'))

    def access_url(self):
        """The URL the launcher opens to establish a session (local mode), or the plain page."""
        base = 'http://{}:{}'.format(self.host if self.host not in ('0.0.0.0', '::') else '127.0.0.1',
                                     self.port)
        if self.mode == 'local':
            return '{}/auth?token={}'.format(base, self.token)
        return '{}/engage'.format(base)
