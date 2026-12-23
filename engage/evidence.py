"""Evidence artifacts: immutable originals with integrity metadata, review state and derivatives.

Content is always delivered as JSON data and rendered as plain text. Nothing here decides that a
stored artifact is safe to render, because it never is rendered as markup.
"""

from __future__ import annotations

import base64
import re

from engage.contracts import EVIDENCE_REVIEW_STATES, REDACTION_STATES, evidence_relationships_for
from engage.core import (
    ApiError, bump, can, check_revision, commit, forbidden, get_doc, history_entry, invalid,
    iso_date, not_found, one_of, only_fields, require_permission, sha256, str_field,
)

MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
TEXT_TYPES = ('text/plain', 'application/json', 'application/xml', 'text/xml', 'text/csv')
IMAGE_TYPES = ('image/png', 'image/jpeg')

_UNSAFE_FILENAME_RE = re.compile(r'[\u0000-\u001f\u007f<>:"|?*]')
_BASE64_RE = re.compile(r'^[A-Za-z0-9+/=\s]*$')


def safe_filename(name):
    """
    Reduces an operator-supplied filename to one safe path segment.

    Args:
        name: Raw filename.

    Returns:
        str: A bare filename, never empty.
    """
    base = str(name if name is not None else '').split('/')[-1].split('\\')[-1]
    cleaned = _UNSAFE_FILENAME_RE.sub('_', base).lstrip('.').strip()[:120]
    return cleaned or 'artifact'


def normalize_media_type(value):
    """
    Restricts a media type to the small allow-list, so nothing renderable is stored as itself.

    Args:
        value: Claimed media type.

    Returns:
        str: An accepted type, or `application/octet-stream`.
    """
    media = str(value if value is not None else '').split(';')[0].strip().lower()
    if media in TEXT_TYPES or media in IMAGE_TYPES:
        return media
    return 'application/octet-stream'


def is_text_type(media_type):
    """
    Args:
        media_type (str): Normalized media type.

    Returns:
        bool: True when the artifact is stored as UTF-8 text.
    """
    return media_type in TEXT_TYPES


def store_evidence(tx, title, filename, media_type, data, source, limitations='',
                   original_at=None, import_id=None, with_node=True, retention_class='engagement'):
    """
    Stores an artifact and its evidence record inside a transaction.

    Args:
        tx (Transaction): Open transaction.
        title (str): Evidence title.
        filename (str): Original filename.
        media_type (str): Claimed media type.
        data (bytes): Artifact bytes.
        source (str): How the artifact was obtained.
        limitations (str): Known limits of the artifact.
        original_at (str): When the artifact was produced.
        import_id (str): Import that brought it in, when applicable.
        with_node (bool): Whether to give it a graph node.
        retention_class (str): Retention policy label.

    Returns:
        dict: The evidence record.

    Raises:
        ApiError: 422 when empty, 413 when too large.
    """
    if not data:
        raise invalid('The artifact is empty.')
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ApiError(413, 'too_large',
                       'Artifacts are limited to {} MB.'.format(MAX_ARTIFACT_BYTES // 1024 // 1024))
    media = normalize_media_type(media_type)
    evidence = {
        'title': title, 'filename': safe_filename(filename), 'mediaType': media,
        'byteSize': len(data), 'contentHash': sha256(data),
        'originalAt': original_at or tx.now, 'importedAt': tx.now, 'source': source,
        'importerName': tx.user['name'], 'importId': import_id,
        'reviewState': 'unreviewed',
        'redaction': {'state': 'none', 'note': '', 'derivativeHash': None, 'by': None, 'at': None},
        'retentionClass': retention_class, 'limitations': limitations, 'available': True,
    }
    from engage.graph import create_entity
    entity = create_entity(tx, 'evidence', evidence, with_node=with_node)
    if is_text_type(media):
        # Text is stored decoded so it can be shown and redacted, but only when the bytes really
        # are UTF-8. Decoding with 'replace' would store altered text while contentHash and
        # byteSize describe the original, so verification would fail immediately and the
        # original bytes would be unrecoverable. Anything else is kept byte-exact as base64.
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            tx.doc['artifacts'][entity['id']] = {
                'encoding': 'base64', 'original': base64.b64encode(data).decode('ascii'),
                'derivative': None}
        else:
            tx.doc['artifacts'][entity['id']] = {'encoding': 'utf8', 'original': text,
                                                 'derivative': None}
    else:
        tx.doc['artifacts'][entity['id']] = {'encoding': 'base64',
                                             'original': base64.b64encode(data).decode('ascii'),
                                             'derivative': None}
    return entity


def add_evidence(ctx, user, engagement_id, body):
    """
    Adds an evidence artifact, optionally linking it to entities.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        body (dict): Title, content and optional links.

    Returns:
        dict: `evidence` and its `nodeId`.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'evidence.add', 'add evidence')
    only_fields(body, ['title', 'filename', 'mediaType', 'contentText', 'contentBase64',
                       'source', 'limitations', 'originalAt', 'links'])
    title = str_field(body.get('title'), 'Title', max_length=200, required=True)
    source = str_field(body.get('source'), 'Source description', max_length=500, required=True)
    if isinstance(body.get('contentText'), str):
        data = body['contentText'].encode('utf-8')
    elif isinstance(body.get('contentBase64'), str):
        if not _BASE64_RE.match(body['contentBase64']):
            raise invalid('contentBase64 is not valid base64.')
        try:
            data = base64.b64decode(body['contentBase64'], validate=False)
        except (ValueError, TypeError):
            raise invalid('contentBase64 is not valid base64.')
    else:
        raise invalid('Provide the artifact as contentText or contentBase64.')
    links = body.get('links') if isinstance(body.get('links'), list) else []
    if len(links) > 20:
        raise invalid('Link at most 20 entities at once.')

    def mutator(tx):
        media = 'text/plain' if isinstance(body.get('contentText'), str) and not body.get('mediaType') \
            else body.get('mediaType')
        evidence = store_evidence(
            tx, title=title, filename=body.get('filename') or '{}.txt'.format(title),
            media_type=media, data=data, source=source,
            limitations=str_field(body.get('limitations'), 'Limitations', max_length=2000),
            original_at=iso_date(body.get('originalAt'), 'Original timestamp'),
        )
        tx.log('evidence.add', 'Added evidence "{}" (sha256 {}…)'.format(
            title, evidence['contentHash'][:12]), {'entityId': evidence['id']})
        for link in links:
            if not isinstance(link, dict):
                raise invalid('Each link must be an object.')
            _link_evidence(tx, evidence, link.get('nodeId'), link.get('relationship'))
        tx.event('evidence.updated', {'evidenceId': evidence['id']})
        return {'evidence': evidence, 'nodeId': tx.doc['nodeByEntity'][evidence['id']]}

    return commit(ctx, engagement_id, user, mutator)


def _link_evidence(tx, evidence, node_id, relationship):
    """
    Links an evidence item to a node with a permitted relationship.

    A remediation is verified *by* evidence, so that pair is stored in the other direction.

    Args:
        tx (Transaction): Open transaction.
        evidence (dict): The evidence entity.
        node_id (str): Target node.
        relationship (str): Relationship name.
    """
    node = tx.doc['nodes'].get(node_id)
    if node is None:
        raise not_found()
    target = tx.doc['entities'][node['entityId']]
    if target['kind'] == 'remediation' and relationship == 'verified-by':
        from engage.graph import ensure_edge
        ensure_edge(tx, target['id'], evidence['id'], 'verified-by')
    else:
        if relationship not in evidence_relationships_for(target['kind']):
            raise invalid('Evidence cannot be linked to a {} as "{}".'.format(
                target['kind'], relationship))
        from engage.graph import ensure_edge
        ensure_edge(tx, evidence['id'], target['id'], relationship)
    tx.log('evidence.link', 'Linked evidence "{}" ({}) to {}'.format(
        evidence['title'], relationship, node['label']), {'entityId': target['id']})


def link_existing_evidence(ctx, user, engagement_id, evidence_id, body):
    """
    Links an existing evidence item to another node.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        evidence_id (str): Evidence identifier.
        body (dict): `nodeId` and `relationship`.

    Returns:
        dict: `evidence` and its `nodeId`.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'evidence.add', 'link evidence')
    only_fields(body, ['nodeId', 'relationship'])

    def mutator(tx):
        evidence = tx.doc['entities'].get(evidence_id)
        if evidence is None or evidence['kind'] != 'evidence':
            raise not_found()
        _link_evidence(tx, evidence, body.get('nodeId'), body.get('relationship'))
        tx.event('evidence.updated', {'evidenceId': evidence_id})
        return {'evidence': evidence, 'nodeId': tx.doc['nodeByEntity'].get(evidence['id'])}

    return commit(ctx, engagement_id, user, mutator)


def list_evidence(ctx, user, engagement_id):
    """
    Lists every evidence item, newest first.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.

    Returns:
        list: `{'evidence': ..., 'nodeId': ...}` items.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to list evidence.')
    items = [{'evidence': entity, 'nodeId': doc['nodeByEntity'].get(entity['id'])}
             for entity in doc['entities'].values() if entity['kind'] == 'evidence']
    items.sort(key=lambda item: item['evidence'].get('importedAt') or '', reverse=True)
    return items


def mask_text(text, terms):
    """
    Replaces each listed fragment with a block run.

    Args:
        text (str): Original text.
        terms (list): Fragments to mask.

    Returns:
        str: The masked text.
    """
    out = text
    for term in terms:
        if not term:
            continue
        out = out.replace(term, '█' * max(4, min(len(term), 24)))
    return out


def update_evidence(ctx, user, engagement_id, evidence_id, body):
    """
    Updates an evidence record: title, review state, redaction or limitations.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        evidence_id (str): Evidence identifier.
        body (dict): Editable fields plus `expectedRevision`.

    Returns:
        dict: The updated evidence.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    only_fields(body, ['title', 'reviewState', 'redactionState', 'redactionNote', 'maskTerms',
                       'limitations', 'expectedRevision'])
    if body.get('reviewState') is not None:
        require_permission(ctx, user, doc0, 'evidence.review', 'review evidence')
    if body.get('redactionState') is not None:
        require_permission(ctx, user, doc0, 'evidence.redact', 'mark redaction')
    if body.get('title') is not None or body.get('limitations') is not None:
        require_permission(ctx, user, doc0, 'evidence.add', 'annotate evidence')

    def mutator(tx):
        evidence = tx.doc['entities'].get(evidence_id)
        if evidence is None or evidence['kind'] != 'evidence':
            raise not_found()
        check_revision(evidence, body.get('expectedRevision'), 'This evidence record')
        changes = []
        if body.get('title') is not None:
            evidence['title'] = str_field(body['title'], 'Title', max_length=200, required=True)
        if body.get('limitations') is not None:
            evidence['limitations'] = str_field(body['limitations'], 'Limitations', max_length=2000)
        if body.get('reviewState') is not None and body['reviewState'] != evidence['reviewState']:
            one_of(body['reviewState'], EVIDENCE_REVIEW_STATES, 'Review state')
            changes.append('review {} → {}'.format(evidence['reviewState'], body['reviewState']))
            evidence['reviewState'] = body['reviewState']
        if body.get('redactionState') is not None:
            state = one_of(body['redactionState'], REDACTION_STATES, 'Redaction state')
            note = str_field(body.get('redactionNote'), 'Redaction note', max_length=1000)
            artifact = tx.doc['artifacts'].get(evidence['id'])
            if state == 'redacted':
                if not artifact or artifact['encoding'] != 'utf8':
                    raise invalid('Only a text artifact can get a redacted derivative. '
                                  'Mark it as redaction required instead.')
                terms = [str(term) for term in (body.get('maskTerms') or [])
                         if isinstance(term, (str, int, float)) and len(str(term)) >= 2][:100]
                if not terms:
                    raise invalid('List at least one text fragment to mask in the redacted derivative.',
                                  {'field': 'maskTerms'})
                derivative = mask_text(artifact['original'], terms)
                if derivative == artifact['original']:
                    raise invalid('None of the listed fragments occur in the artifact.',
                                  {'field': 'maskTerms'})
                # The original stays untouched; the derivative is a separate representation.
                artifact['derivative'] = derivative
                evidence['redaction'] = {'state': state, 'note': note,
                                         'derivativeHash': sha256(derivative), 'by': user['name'],
                                         'at': tx.now}
            else:
                if artifact:
                    artifact['derivative'] = None
                evidence['redaction'] = {'state': state, 'note': note, 'derivativeHash': None,
                                         'by': user['name'], 'at': tx.now}
            changes.append('redaction → {}'.format(state))
        bump(tx, evidence)
        from engage.graph import refresh_label
        refresh_label(tx, evidence)
        tx.log('evidence.update', 'Updated evidence "{}"{}'.format(
            evidence['title'], ': {}'.format(', '.join(changes)) if changes else ''),
            {'entityId': evidence['id']})
        tx.event('evidence.updated', {'evidenceId': evidence['id']})
        return evidence

    return commit(ctx, engagement_id, user, mutator)


def resolve_content_access(user, evidence, requested):
    """
    Decides which representation a user may read.

    Args:
        user (dict): Requesting user.
        evidence (dict): Evidence record.
        requested (str): `original`, `redacted` or None for the default.

    Returns:
        str: The variant to serve.

    Raises:
        ApiError: 403 when the original is restricted, 404 when no derivative exists.
    """
    may_original = can(user, 'evidence.read-original') and (
        evidence['reviewState'] != 'restricted' or can(user, 'evidence.review'))
    if requested == 'original':
        if not may_original:
            raise forbidden('The original artifact is restricted. Request the approved redacted derivative.')
        return 'original'
    if requested == 'redacted':
        if evidence['redaction']['state'] != 'redacted':
            raise ApiError(404, 'no_derivative', 'No redacted derivative exists for this artifact.')
        return 'redacted'
    if evidence['redaction']['state'] == 'redacted':
        return 'redacted'
    if may_original:
        return 'original'
    raise forbidden('This artifact is restricted and has no approved redacted derivative.')


def read_evidence_content(ctx, user, engagement_id, evidence_id, requested=None):
    """
    Returns one representation of an artifact.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        evidence_id (str): Evidence identifier.
        requested (str): `original`, `redacted` or None.

    Returns:
        dict: Variant, media type, encoding, filename, hash and content text.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to read evidence.')
    evidence = doc['entities'].get(evidence_id)
    if evidence is None or evidence['kind'] != 'evidence':
        raise not_found()
    variant = resolve_content_access(user, evidence, requested)
    artifact = doc['artifacts'].get(evidence_id)
    if not evidence.get('available') or artifact is None:
        raise ApiError(410, 'artifact_unavailable',
                       'The artifact bytes are not available from the artifact store. '
                       'The evidence record and its integrity metadata are retained.')
    # Log access to protected artifacts; collapse repeats from the same actor within 10 minutes.
    action = 'evidence.read.{}'.format(variant)
    from engage.core import now_iso, parse_time
    cutoff = (parse_time(now_iso()) or 0) - 600_000
    recent = any(
        item.get('action') == action and item.get('entityId') == evidence_id
        and item.get('actorId') == user['id'] and (parse_time(item.get('at')) or 0) > cutoff
        for item in doc['history']
    )
    if not recent:
        doc['history'].append(history_entry(
            ctx, doc, user, action,
            'Read {} of "{}"'.format('original artifact' if variant == 'original' else 'redacted derivative',
                                     evidence['title']),
            {'entityId': evidence_id}))
        ctx.save()
    text = artifact['derivative'] if variant == 'redacted' else artifact['original']
    return {
        'variant': variant, 'mediaType': evidence['mediaType'], 'encoding': artifact['encoding'],
        'filename': evidence['filename'],
        'hash': evidence['redaction']['derivativeHash'] if variant == 'redacted' else evidence['contentHash'],
        'content': text,
    }


def verify_evidence(ctx, user, engagement_id, evidence_id):
    """
    Recomputes an artifact's hash and compares it with the recorded one.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        evidence_id (str): Evidence identifier.

    Returns:
        dict: `match`, both hashes, the algorithm and the time.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to verify evidence.')
    evidence = doc['entities'].get(evidence_id)
    if evidence is None or evidence['kind'] != 'evidence':
        raise not_found()
    artifact = doc['artifacts'].get(evidence_id)
    if not evidence.get('available') or artifact is None:
        raise ApiError(410, 'artifact_unavailable',
                       'The artifact bytes are not available, so the hash cannot be recomputed.')
    if artifact['encoding'] == 'base64':
        computed = sha256(base64.b64decode(artifact['original']))
    else:
        computed = sha256(artifact['original'])
    match = computed == evidence['contentHash']
    doc['history'].append(history_entry(
        ctx, doc, user, 'evidence.verify',
        'Verified integrity of "{}": {}'.format(evidence['title'], 'hash matches' if match else 'HASH MISMATCH'),
        {'entityId': evidence_id, 'outcome': 'ok' if match else 'failed'}))
    ctx.save()
    from engage.core import now_iso
    return {'match': match, 'recordedHash': evidence['contentHash'], 'computedHash': computed,
            'algorithm': 'sha256', 'at': now_iso()}
