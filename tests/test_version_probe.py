"""Tests for application-level version probes."""

from recon.version_probe import irc_version_banner


class _FakeSocket:
    """A socket stand-in that replays canned chunks and records what was sent."""

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.sent = []
        self.closed = False

    def settimeout(self, _timeout):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, _size):
        return self._chunks.pop(0) if self._chunks else b''

    def close(self):
        self.closed = True


def _opener_for(sock):
    def opener(_address, timeout=None):
        return sock
    return opener


def test_irc_version_banner_registers_and_returns_numerics():
    sock = _FakeSocket([
        b':irc 002 vmscan :Your host is irc, running version Unreal3.2.8.1\r\n'
        b':irc 004 vmscan irc Unreal3.2.8.1 abc def\r\n',
    ])
    out = irc_version_banner('10.0.0.5', 6667, opener=_opener_for(sock))
    assert 'Unreal3.2.8.1' in out
    assert any(b'NICK' in sent for sent in sock.sent)
    assert sock.closed is True


def test_irc_version_banner_answers_ping_before_reading_numerics():
    sock = _FakeSocket([
        b'PING :tok123\r\n',
        b':irc 004 vmscan irc Unreal3.2.8.1 x y\r\n',
    ])
    out = irc_version_banner('10.0.0.5', 6667, opener=_opener_for(sock))
    assert any(b'PONG :tok123' in sent for sent in sock.sent)
    assert 'Unreal3.2.8.1' in out


def test_irc_version_banner_swallows_connection_errors():
    def opener(_address, timeout=None):
        raise OSError('connection refused')
    assert irc_version_banner('10.0.0.5', 6667, opener=opener, sleeper=lambda _s: None) == ''


def test_irc_version_banner_returns_empty_when_server_says_nothing():
    sock = _FakeSocket([])
    assert irc_version_banner('10.0.0.5', 6667, opener=_opener_for(sock),
                              sleeper=lambda _s: None) == ''


def test_irc_version_banner_retries_after_a_throttle_and_then_succeeds():
    throttled = _FakeSocket([
        b'ERROR :Closing Link: [x] (Throttled: Reconnecting too fast)\r\n',
    ])
    answered = _FakeSocket([b':irc 004 vmscan irc Unreal3.2.8.1 a b\r\n'])
    sockets = iter([throttled, answered])

    def opener(_address, timeout=None):
        return next(sockets)

    slept = []
    out = irc_version_banner('10.0.0.5', 6667, opener=opener, sleeper=slept.append)

    assert 'Unreal3.2.8.1' in out
    assert slept  # it waited out the throttle before retrying


def test_irc_version_banner_gives_up_after_persistent_throttle():
    def opener(_address, timeout=None):
        return _FakeSocket([b'ERROR :Closing Link (Throttled: Reconnecting too fast)\r\n'])

    slept = []
    out = irc_version_banner('10.0.0.5', 6667, opener=opener, retries=2, sleeper=slept.append)

    # Fails closed: the throttle text has no version numerics, and it stops after the retries.
    assert 'Unreal' not in out
    assert len(slept) == 2


def test_irc_version_banner_does_not_retry_a_non_throttled_other_service():
    # A plain reply that is not throttled and not IRC numerics (some other service) is
    # returned as-is without burning retries.
    calls = []

    def opener(_address, timeout=None):
        calls.append(1)
        return _FakeSocket([b'220 some-ftp-server ready\r\n'])

    out = irc_version_banner('10.0.0.5', 6667, opener=opener, sleeper=lambda _s: None)

    assert '220 some-ftp-server ready' in out
    assert len(calls) == 1  # one attempt only


def test_irc_version_banner_contains_a_send_failure():
    # A peer that resets the connection after accepting it makes sendall raise; the probe must
    # fail closed to '' and close the socket, never letting the error escape into the scan.
    class ResetOnSend:
        def __init__(self):
            self.closed = False

        def settimeout(self, _timeout):
            pass

        def sendall(self, _data):
            raise ConnectionResetError('peer reset')

        def recv(self, _size):
            return b''

        def close(self):
            self.closed = True

    sock = ResetOnSend()
    out = irc_version_banner('10.0.0.5', 6667, opener=_opener_for(sock),
                             retries=0, sleeper=lambda _s: None)
    assert out == ''
    assert sock.closed is True


def test_irc_version_banner_stops_at_the_overall_read_deadline():
    # A server that keeps dribbling a byte at a time (never the numerics) must not hold the
    # probe past its budget just because each individual recv succeeds inside the timeout.
    class DripSocket:
        def __init__(self):
            self.recv_calls = 0
            self.closed = False

        def settimeout(self, _timeout):
            pass

        def sendall(self, _data):
            pass

        def recv(self, _size):
            self.recv_calls += 1
            return b'x'

        def close(self):
            self.closed = True

    sock = DripSocket()
    ticks = {'t': 0.0}

    def clock():  # advances 2s per call; with timeout=6 the deadline falls after a few reads
        ticks['t'] += 2.0
        return ticks['t']

    out = irc_version_banner('10.0.0.5', 6667, opener=_opener_for(sock), timeout=6.0,
                             retries=0, clock=clock, sleeper=lambda _s: None)
    assert sock.recv_calls < 10  # stopped well short of the 8 KiB byte cap (~thousands of reads)
    assert 'Unreal' not in out
