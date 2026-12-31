"""Application-level version probes for services whose version nmap's ``-sV`` cannot read.

nmap identifies the product on some services but never the version, because reading it
needs a short application conversation nmap does not hold. UnrealIRCd is the clear case:
``-sV`` reports the product and the admin email, but the version ("Unreal3.2.8.1") is only
sent in the IRC registration numerics (002/004/351). Each probe here is read-only: it
registers or greets, reads the reply, and returns the text for
``recon.nmap_identity.refine_service_identity`` to parse. It is never a login, an exploit
or a command, and every failure returns an empty string, so a probe can only add evidence,
never break a scan.
"""

from __future__ import annotations

import socket
import time

# Bound the reply we read so a chatty or hostile server cannot stream without end.
_MAX_BANNER_BYTES = 8192
# The welcome numerics that carry the version; any one means the probe succeeded.
_VERSION_NUMERICS = (' 002 ', ' 004 ', ' 351 ')


def _has_version_numerics(text: str) -> bool:
    return any(code in text for code in _VERSION_NUMERICS)


def _is_throttled(text: str) -> bool:
    """True when the ircd refused the connection for reconnecting too fast."""
    low = text.lower()
    return 'throttl' in low or 'reconnecting too fast' in low


def irc_version_banner(host, port, timeout: float = 6.0, opener=socket.create_connection,
                       retries: int = 2, backoff: float = 6.0, sleeper=time.sleep,
                       clock=time.monotonic) -> str:
    """
    Registers a throwaway IRC user and returns the server's welcome numerics as text.

    UnrealIRCd and other ircds announce the running version in the 002/004/351 replies that
    follow registration, e.g. "... running version Unreal3.2.8.1". The returned text is
    handed to ``refine_service_identity``, which extracts the version.

    An ircd commonly rate-limits reconnects ("Throttled: Reconnecting too fast"), and a host
    running the same server on several ports (6667/6697/8067) can trip that limit while its
    ports are probed in turn. A probe that lands in the throttle window gets no numerics, so
    it waits out the throttle with a growing backoff and tries again, up to ``retries`` times.

    Args:
        host: Target address.
        port (int): IRC port.
        timeout (float): Per-operation socket timeout and the overall read budget.
        opener: Connection factory, injected by tests in place of a real socket.
        retries (int): Extra attempts after a throttle or an empty reply.
        backoff (float): Base seconds to wait before a retry; it grows each attempt.
        sleeper: Sleep function, injected by tests so backoff costs no real time.
        clock: Monotonic clock, injected by tests to drive the overall read deadline.

    Returns:
        str: The decoded server reply, or '' when nothing could be read.
    """
    text = ''
    for attempt in range(retries + 1):
        text = _irc_probe_once(host, port, timeout, opener, clock)
        if _has_version_numerics(text):
            return text
        # Retry only when waiting could help: the server throttled us, or said nothing at
        # all. A non-throttled, non-empty reply is some other service, so stop and let the
        # caller see it.
        if attempt < retries and (_is_throttled(text) or not text):
            sleeper(backoff * (attempt + 1))
            continue
        break
    return text


def _irc_probe_once(host, port, timeout: float, opener, clock=time.monotonic) -> str:
    """One registration attempt; returns the decoded reply or '' on any error."""
    nick = 'vmscan'
    greeting = f"NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n".encode('ascii', 'ignore')
    try:
        sock = opener((str(host), int(port)), timeout=timeout)
    except (OSError, ValueError, OverflowError):
        return ''
    # Setting the timeout or sending the greeting can fail when the peer resets a connection
    # it just accepted. Contain it here so an optional probe failure adds no evidence rather
    # than escaping into the scan loop and discarding the host's other results.
    try:
        sock.settimeout(timeout)
        sock.sendall(greeting)
    except OSError:
        _quit_and_close(sock)
        return ''
    # A server that drips bytes just inside the per-recv timeout would otherwise reset the
    # deadline on every chunk and hold the synchronous scan for as long as it liked, so bound
    # the whole read by one budget, not just each recv.
    deadline = clock() + timeout if timeout and timeout > 0 else None
    data = b''
    try:
        while len(data) < _MAX_BANNER_BYTES:
            if deadline is not None:
                remaining = deadline - clock()
                if remaining <= 0:
                    break
                try:
                    sock.settimeout(min(timeout, remaining))
                except OSError:
                    break
            try:
                chunk = sock.recv(4096)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
            if b'PING' in chunk:
                _answer_ping(sock, chunk)
            # 002 and 004 carry the version and arrive right after registration; stop as
            # soon as one is in hand so the probe does not wait out the full timeout.
            if b' 004 ' in data or b' 002 ' in data or b' 351 ' in data:
                break
    finally:
        _quit_and_close(sock)
    return data.decode('utf-8', 'replace')


def _quit_and_close(sock) -> None:
    """Best-effort QUIT and close; never raises, so cleanup cannot break a probe."""
    try:
        sock.sendall(b'QUIT\r\n')
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _answer_ping(sock, chunk: bytes) -> None:
    """Replies PONG to any PING line in ``chunk`` so registration can complete."""
    for line in chunk.split(b'\n'):
        if line.upper().startswith(b'PING'):
            token = line.split(b':', 1)[1].strip() if b':' in line else b''
            try:
                sock.sendall(b'PONG :' + token + b'\r\n')
            except OSError:
                return
