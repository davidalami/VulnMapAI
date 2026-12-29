"""Engagement state, atomic commits, access control, audit history and the event bus.

One authoritative document per engagement. Every durable change runs through `commit`, which
works on a private deep copy: if the mutator raises, the committed document is untouched. That
is what makes a refused or failed operation leave no partial state behind.

This is a development-grade store: it keeps the database in one JSON file and serializes it on
a short debounce. It is not a substitute for a database, and the file is not written by more
than one process.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
from datetime import datetime, timezone

from engage.contracts import ROLE_PERMISSIONS, USERS

# --------------------------------------------------------------------------- errors


class ApiError(Exception):
    """An error with an HTTP status and a stable code, rendered as `{'error': {...}}`."""

    def __init__(self, status, code, message, details=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details

    def body(self):
        """
        Returns:
            dict: The error envelope the client parses.
        """
        payload = {'code': self.code, 'message': self.message}
        if self.details is not None:
            payload['details'] = self.details
        return {'error': payload}


def not_found():
    """
    Returns:
        ApiError: The non-disclosing 404 used for both missing and inaccessible records.
    """
    return ApiError(404, 'not_found', 'The requested resource was not found.')


def invalid(message, details=None):
    """
    Args:
        message (str): Field-level explanation shown to the operator.
        details (dict): Extra machine-readable detail, usually `{'field': ...}`.

    Returns:
        ApiError: A 422.
    """
    return ApiError(422, 'invalid_request', message, details)


def conflict(message, details=None):
    """
    Args:
        message (str): Explanation of the stale-state conflict.
        details (dict): Revision numbers, when known.

    Returns:
        ApiError: A 409.
    """
    return ApiError(409, 'conflict', message, details)


def forbidden(message, details=None):
    """
    Args:
        message (str): Why the role may not do this.
        details (dict): Usually the missing permission.

    Returns:
        ApiError: A 403.
    """
    return ApiError(403, 'forbidden', message, details)


# --------------------------------------------------------------------------- helpers

_SAFE_ID_RE = re.compile(r'[^a-z0-9]')


def new_id(prefix):
    """
    Mints an opaque identifier.

    Args:
        prefix (str): Short kind prefix, e.g. `fnd`.

    Returns:
        str: A stable, URL-safe identifier such as `fnd_3xq9...`.
    """
    raw = secrets.token_urlsafe(8).replace('-', 'x').replace('_', 'x').lower()
    return '{}_{}'.format(prefix, _SAFE_ID_RE.sub('', raw))


def sha256(data):
    """
    Args:
        data: Bytes, or text that is encoded as UTF-8.

    Returns:
        str: Lowercase hex digest.
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def canonical_json(value):
    """
    Serializes a value with sorted keys so equal documents hash equally.

    Args:
        value: Any JSON-compatible value.

    Returns:
        str: Stable JSON text.
    """
    return json.dumps(_canonicalize(value), sort_keys=True, separators=(',', ':'))


def _canonicalize(value):
    """Recursively normalizes a value for `canonical_json`."""
    if isinstance(value, dict):
        return {key: _canonicalize(item) for key, item in value.items() if item is not None}
    if isinstance(value, (list, tuple)):
        return [_canonicalize(item) for item in value]
    return value


def now_iso():
    """
    Returns:
        str: The current time in UTC, ISO-8601 with an explicit offset.
    """
    return datetime.now(timezone.utc).isoformat()


def parse_time(value):
    """
    Args:
        value: A timestamp string or number.

    Returns:
        float: Milliseconds since the epoch, or None when unparseable.
    """
    if value is None or value == '':
        return None
    try:
        if isinstance(value, (int, float)):
            return float(value) * 1000.0
        return datetime.fromisoformat(str(value).replace('Z', '+00:00')).timestamp() * 1000.0
    except (TypeError, ValueError):
        return None


def to_iso(value, fallback):
    """
    Converts a timestamp to ISO-8601, falling back when it cannot be read.

    Args:
        value: Candidate timestamp.
        fallback (str): Value to use when conversion fails.

    Returns:
        str: An ISO-8601 timestamp.
    """
    milliseconds = parse_time(value)
    if milliseconds is None:
        return fallback
    return datetime.fromtimestamp(milliseconds / 1000.0, timezone.utc).isoformat()


# --------------------------------------------------------------------------- documents


def empty_engagement_doc(meta):
    """
    Creates the empty document structure for one engagement.

    Args:
        meta (dict): Engagement metadata.

    Returns:
        dict: A document with no entities.
    """
    return {
        'meta': meta,
        'grants': {},
        'entities': {},
        'nodes': {},
        'nodeByEntity': {},
        'edges': {},
        'edgeKeys': {},
        'keys': {},
        'notes': {},
        'history': [],
        'imports': {},
        'importIdentities': {},
        'artifacts': {},
        'reports': {},
        'reportKeys': {},
        'views': {},
    }


class EventBus:
    """Keeps the subscribers of each engagement and fans out committed events to them."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subscribers = {}
        self.seq = 0

    def subscribe(self, engagement_id, sink):
        """
        Registers a sink for one engagement.

        Args:
            engagement_id (str): The engagement the sink follows.
            sink (callable): Receives each event dict.

        Returns:
            callable: An unsubscribe function.
        """
        with self._lock:
            self._subscribers.setdefault(engagement_id, set()).add(sink)

        def unsubscribe():
            with self._lock:
                self._subscribers.get(engagement_id, set()).discard(sink)

        return unsubscribe

    def publish(self, engagement_id, event):
        """
        Delivers an event to that engagement's subscribers.

        Args:
            engagement_id (str): Target engagement.
            event (dict): The event payload.
        """
        with self._lock:
            sinks = list(self._subscribers.get(engagement_id, ()))
        for sink in sinks:
            try:
                sink(event)
            except Exception:  # a dropped client must not break the commit
                pass

    def next_seq(self):
        """
        Returns:
            int: A monotonically increasing sequence number.
        """
        with self._lock:
            self.seq += 1
            return self.seq


class Context:
    """Holds the database, its persistence and the event bus."""

    def __init__(self, data_file=None, latency_ms=0):
        self.db = {'version': 1, 'users': [dict(user) for user in USERS], 'engagements': {}}
        self.data_file = data_file
        self.latency_ms = latency_ms
        self.bus = EventBus()
        self.stats = {
            'imports': {'ok': 0, 'failed': 0, 'canceled': 0, 'warnings': 0},
            'reports': {'ok': 0, 'failed': 0},
            'revisions': 0,
            'sseConnects': 0,
            'storageErrors': 0,
        }
        self._lock = threading.RLock()
        self._save_timer = None
        self._timers = set()
        # Set when the saved database could not be used. `storage_notice` is shown to the operator;
        # `saves_blocked` is set only when the unusable file could not be moved out of the way.
        self.storage_notice = ''
        self.saves_blocked = False

    # -- persistence

    def load(self):
        """
        Reads the database file when it exists and is readable.

        A file that exists but cannot be used is moved aside rather than left in place: the
        workspace starts empty, and its first save would otherwise replace every engagement the
        file still holds.

        Returns:
            bool: True when a database was loaded.
        """
        if not self.data_file or not os.path.exists(self.data_file):
            return False
        try:
            with open(self.data_file, 'r', encoding='utf-8') as handle:
                parsed = json.load(handle)
            if isinstance(parsed, dict) and parsed.get('version') == 1 and isinstance(parsed.get('engagements'), dict):
                self.db = {'version': 1, 'users': [dict(user) for user in USERS],
                           'engagements': parsed['engagements']}
                return True
            problem = 'it is not a version 1 workspace database'
        except (OSError, ValueError) as error:
            problem = str(error)
        self.stats['storageErrors'] += 1
        print('[engage] could not read {}: {}'.format(self.data_file, problem))
        self._set_aside_database()
        return False

    def _set_aside_database(self):
        """
        Renames an unusable database to a dated backup, or blocks saving when it cannot.

        Saving stays blocked in the second case because a write would destroy the only copy.
        """
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        backup = '{}.corrupt-{}'.format(self.data_file, stamp)
        try:
            os.rename(self.data_file, backup)
        except OSError as error:
            self.saves_blocked = True
            self.storage_notice = (
                'The saved workspace could not be read or moved aside, so it opened empty and changes '
                'are not being saved. Fix or move {}, then restart.'.format(
                    os.path.basename(self.data_file)))
            print('[engage] could not move {} aside: {}'.format(self.data_file, error))
            return
        self.storage_notice = (
            'The saved workspace could not be read, so it opened empty. The original file was kept '
            'as {}.'.format(os.path.basename(backup)))
        print('[engage] kept the unreadable database as {}'.format(backup))

    def save_now(self):
        """
        Writes the database to disk through a temporary file and a rename.

        The whole write is serialized and the snapshot is taken inside the lock. Two writes can
        otherwise overlap — the debounce timer is cancelled but a write already running is not
        stopped — and the older one can reach `os.replace` last, replacing a newer file with an
        older state and silently losing committed edits on the next read.

        The snapshot is serialized under the lock, so the bytes written are a consistent view
        rather than a structure another thread may be mutating mid-dump.
        """
        if not self.data_file or self.saves_blocked:
            return
        with self._lock:
            try:
                directory = os.path.dirname(self.data_file)
                if directory:
                    os.makedirs(directory, exist_ok=True)
                # Serialize while holding the lock, so this write carries one coherent state.
                payload = json.dumps(self.db)
                descriptor, tmp_name = tempfile.mkstemp(prefix='.engage-db.', dir=directory or '.')
                try:
                    with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
                        handle.write(payload)
                    os.replace(tmp_name, self.data_file)
                except BaseException:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
            except (OSError, ValueError, TypeError) as error:
                self.stats['storageErrors'] += 1
                print('[engage] could not write {}: {}'.format(self.data_file, error))

    def save(self):
        """Schedules a debounced write, so a burst of edits costs one file write."""
        if not self.data_file:
            return
        with self._lock:
            if self._save_timer is not None:
                self._save_timer.cancel()
            self._save_timer = threading.Timer(0.15, self.save_now)
            self._save_timer.daemon = True
            self._save_timer.start()

    def emit(self, engagement_id, event_type, payload=None):
        """
        Publishes one event at the current committed revision.

        Args:
            engagement_id (str): Source engagement.
            event_type (str): One of the event names the client understands.
            payload (dict): Event body.

        Returns:
            dict: The event that was sent.
        """
        doc = self.db['engagements'].get(engagement_id)
        event = {
            'engagementId': engagement_id,
            'seq': self.bus.next_seq(),
            'revision': doc['meta']['revision'] if doc else 0,
            'type': event_type,
            'at': now_iso(),
            'payload': payload or {},
        }
        self.bus.publish(engagement_id, event)
        return event

    def close(self):
        """Stops pending timers and flushes the database."""
        with self._lock:
            if self._save_timer is not None:
                self._save_timer.cancel()
                self._save_timer = None
            timers = list(self._timers)
            self._timers.clear()
        for timer in timers:
            timer.cancel()
        self.save_now()


# --------------------------------------------------------------------------- access


def get_user(ctx, user_id):
    """
    Resolves a user id, falling back to the first identity.

    Args:
        ctx (Context): The store.
        user_id (str): Requested identity.

    Returns:
        dict: The user record.
    """
    for user in ctx.db['users']:
        if user['id'] == user_id:
            return user
    return ctx.db['users'][0]


def permissions_of(user):
    """
    Args:
        user (dict): A user record.

    Returns:
        list: The permissions granted by the user's role.
    """
    return sorted(ROLE_PERMISSIONS[user['role']])


def can(user, permission):
    """
    Args:
        user (dict): A user record.
        permission (str): Permission name.

    Returns:
        bool: True when the role holds it.
    """
    return permission in ROLE_PERMISSIONS[user['role']]


def has_grant(doc, user):
    """
    Args:
        doc (dict): Engagement document.
        user (dict): A user record.

    Returns:
        bool: True when the user may access this engagement.
    """
    return user['role'] == 'administrator' or doc['grants'].get(user['id']) is True


def get_doc(ctx, user, engagement_id):
    """
    Resolves an engagement the user may access.

    A missing engagement and an inaccessible one are indistinguishable to the caller.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.

    Returns:
        dict: The engagement document.

    Raises:
        ApiError: 404 when it does not exist or is not granted.
    """
    doc = ctx.db['engagements'].get(engagement_id)
    if not doc or not has_grant(doc, user):
        raise not_found()
    return doc


def require_permission(ctx, user, doc, permission, what):
    """
    Enforces a role permission, recording a denied attempt.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        doc (dict): Engagement document, or None when the action is not engagement-scoped.
        permission (str): Required permission.
        what (str): Human-readable action, used in the message and the audit entry.

    Raises:
        ApiError: 403 when the role does not hold the permission.
    """
    if can(user, permission):
        return
    if doc is not None:
        doc['history'].append(history_entry(
            ctx, doc, user, 'access.denied', 'Denied: {}'.format(what),
            {'outcome': 'denied', 'details': {'permission': permission}},
        ))
        ctx.save()
    raise forbidden('Your role ({}) is not permitted to {}.'.format(user['role'], what),
                    {'permission': permission})


# --------------------------------------------------------------------------- history


def history_entry(ctx, doc, user, action, summary, extra=None):
    """
    Builds one audit entry.

    Args:
        ctx (Context): The store.
        doc (dict): Engagement document.
        user (dict): Acting user.
        action (str): Stable action name.
        summary (str): Human-readable summary.
        extra (dict): `entityId`, `nodeId`, `outcome`, `details`, `engagementRevision`.

    Returns:
        dict: The history entry.
    """
    extra = extra or {}
    entity_id = extra.get('entityId')
    node_id = extra.get('nodeId')
    if node_id is None and entity_id:
        node_id = doc['nodeByEntity'].get(entity_id)
    return {
        'id': new_id('his'),
        'at': now_iso(),
        'actorId': user['id'],
        'actorName': user['name'],
        'action': action,
        'summary': summary,
        'entityId': entity_id,
        'nodeId': node_id,
        'engagementRevision': extra.get('engagementRevision', doc['meta']['revision']),
        'outcome': extra.get('outcome', 'ok'),
        'details': extra.get('details'),
    }


# --------------------------------------------------------------------------- commits


class Transaction:
    """The mutable working copy a `commit` mutator edits."""

    def __init__(self, doc, user, timestamp):
        self.doc = doc
        self.user = user
        self.now = timestamp
        self.touched = False
        self.events = []

    def touch(self):
        """Marks the transaction as changing the domain document."""
        self.touched = True

    def log(self, action, summary, extra=None):
        """
        Records an audit entry stamped with the commit time.

        Args:
            action (str): Stable action name.
            summary (str): Human-readable summary.
            extra (dict): Extra history fields.
        """
        entry = history_entry(self, self.doc, self.user, action, summary, extra or {})
        entry['at'] = self.now
        entry['engagementRevision'] = self.doc['meta']['revision'] + 1
        self.doc['history'].append(entry)

    def event(self, event_type, payload):
        """
        Queues an event to publish after the commit succeeds.

        Args:
            event_type (str): Event name.
            payload (dict): Event body.
        """
        self.events.append((event_type, payload))


def commit(ctx, engagement_id, user, mutator, notify=True):
    """
    Applies a durable domain change atomically.

    The mutator works on a private copy; if it raises, the committed document is untouched.

    Args:
        ctx (Context): The store.
        engagement_id (str): Target engagement.
        user (dict): Acting user.
        mutator (callable): Receives a `Transaction` and returns the result.
        notify (bool): Whether to publish a revision event after the commit.

    Returns:
        The mutator's return value.
    """
    with ctx._lock:
        current = ctx.db['engagements'].get(engagement_id)
        if current is None:
            raise not_found()
        draft = copy.deepcopy(current)
        tx = Transaction(draft, user, now_iso())
        result = mutator(tx)
        if tx.touched:
            draft['meta']['revision'] += 1
            draft['meta']['updatedAt'] = tx.now
            ctx.stats['revisions'] += 1
        ctx.db['engagements'][engagement_id] = draft
    ctx.save()
    if tx.touched and notify:
        ctx.emit(engagement_id, 'engagement.revision',
                 {'actorId': user['id'], 'actorName': user['name']})
    for event_type, payload in tx.events:
        ctx.emit(engagement_id, event_type, payload)
    return result


def check_revision(entity, expected, what):
    """
    Enforces optimistic concurrency on an entity.

    Args:
        entity (dict): The entity being changed.
        expected (int): The revision the client last saw.
        what (str): Human-readable entity name.

    Raises:
        ApiError: 422 when no revision is supplied, 409 when it is stale.
    """
    if expected is None:
        raise invalid('expectedRevision is required for this change.')
    if entity['revision'] != expected:
        raise conflict(
            '{} was changed by someone else (revision {}, you had {}). '
            'Reload the latest version and reapply your change.'.format(
                what, entity['revision'], expected),
            {'currentRevision': entity['revision'], 'expectedRevision': expected},
        )


def bump(tx, entity):
    """
    Increments an entity's revision and keeps its graph node in step.

    Args:
        tx (Transaction): The open transaction.
        entity (dict): The entity being changed.
    """
    entity['revision'] += 1
    entity['updatedAt'] = tx.now
    entity['updatedBy'] = tx.user['id']
    node_id = tx.doc['nodeByEntity'].get(entity['id'])
    if node_id:
        tx.doc['nodes'][node_id]['revision'] = entity['revision']
    tx.touch()


# --------------------------------------------------------------------------- input helpers


def str_field(value, field, max_length=2000, required=False, minimum=0):
    """
    Validates a free-text field.

    Args:
        value: Raw input.
        field (str): Field name used in messages.
        max_length (int): Maximum accepted length.
        required (bool): Whether an empty value is refused.
        minimum (int): Minimum accepted length when non-empty.

    Returns:
        str: The trimmed value.

    Raises:
        ApiError: 422 when the value is missing, not text, or out of range.
    """
    if value is None or value == '':
        if required:
            raise invalid('{} is required.'.format(field), {'field': field})
        return ''
    if not isinstance(value, str):
        raise invalid('{} must be text.'.format(field), {'field': field})
    text = value.strip()
    if required and len(text) < max(1, minimum):
        raise invalid('{} is required.'.format(field), {'field': field})
    if len(text) > max_length:
        raise invalid('{} must be at most {} characters.'.format(field, max_length), {'field': field})
    return text


def one_of(value, allowed, field, required=True):
    """
    Validates a value against a closed vocabulary.

    Args:
        value: Raw input.
        allowed (iterable): Accepted values.
        field (str): Field name used in messages.
        required (bool): Whether a missing value is refused.

    Returns:
        The accepted value, or None when not required and absent.

    Raises:
        ApiError: 422 when the value is not in the vocabulary.
    """
    if value is None and not required:
        return None
    if value not in allowed:
        raise invalid('{} must be one of: {}.'.format(field, ', '.join(allowed)), {'field': field})
    return value


def iso_date(value, field, required=False):
    """
    Validates a date or timestamp.

    Args:
        value: Raw input.
        field (str): Field name used in messages.
        required (bool): Whether a missing value is refused.

    Returns:
        str: An ISO-8601 timestamp, or None when absent and not required.

    Raises:
        ApiError: 422 when the value cannot be parsed as a date.
    """
    if value is None or value == '':
        if required:
            raise invalid('{} is required.'.format(field), {'field': field})
        return None
    milliseconds = parse_time(value)
    if milliseconds is None:
        raise invalid('{} must be a valid date.'.format(field), {'field': field})
    return datetime.fromtimestamp(milliseconds / 1000.0, timezone.utc).isoformat()


def only_fields(body, allowed):
    """
    Rejects unknown request fields rather than accepting arbitrary parameters.

    Args:
        body: The parsed request body.
        allowed (iterable): Accepted field names.

    Returns:
        dict: The same body.

    Raises:
        ApiError: 422 when the body is not an object or carries an unknown field.
    """
    if not isinstance(body, dict):
        raise invalid('Request body must be a JSON object.')
    for key in body:
        if key not in allowed:
            raise invalid('Unknown field "{}".'.format(key), {'field': key})
    return body
