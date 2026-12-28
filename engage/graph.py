"""Graph and entity services: typed nodes and edges over domain records, read models, notes.

Nodes exist so the graph has something stable to select and lay out. The domain record behind
a node is the truth; a node only carries the label and revision the canvas draws.
"""

from __future__ import annotations

from engage.contracts import ENTITY_ID_PREFIX, RELATIONSHIP_SCHEMA, is_relationship_allowed

# Kinds the canvas draws; removal follows this spine rather than cross-link edges.
_CANVAS_KINDS = frozenset(('asset', 'service', 'technology', 'endpoint'))
from engage.core import (
    can, check_revision, commit, empty_engagement_doc, forbidden, get_doc, has_grant, invalid,
    iso_date, new_id, not_found, only_fields, require_permission, str_field,
)
from engage.identifiers import match_scope, parse_identifier, parse_scope_entry

# Severity order for the advisories a scan matched, worst first.
_SEVERITY_ORDER = ('critical', 'high', 'medium', 'low', 'informational', 'unknown')

# Bumped whenever the automatic layout changes shape (spacing, node geometry, direction rules).
# A saved view from an older version is laid out afresh once, because its positions would keep
# the previous, sparser arrangement in place with no way for the operator to tell why.
LAYOUT_VERSION = 2


def label_for(entity):
    """
    Builds the short label a graph node shows.

    Args:
        entity (dict): Domain record.

    Returns:
        str: Display label.
    """
    kind = entity['kind']
    if kind == 'asset':
        return entity.get('displayName') or entity['identifier']
    if kind == 'service':
        return '{}/{}'.format(entity['port'], entity['transport'].upper())
    if kind == 'technology':
        return '{} {}'.format(entity['name'], entity['version']) if entity.get('version') else entity['name']
    if kind == 'endpoint':
        return '{} {}'.format(entity['method'], entity['path'])
    if kind in ('observation', 'finding', 'evidence'):
        return entity['title']
    if kind == 'remediation':
        recommendation = entity['recommendation']
        return '{}…'.format(recommendation[:77]) if len(recommendation) > 80 else recommendation
    return entity['id']


def create_entity(tx, kind, fields, with_node=True):
    """
    Creates a domain record inside a transaction.

    Args:
        tx (Transaction): Open transaction.
        kind (str): Entity kind.
        fields (dict): Kind-specific fields.
        with_node (bool): Whether to give the record a graph node.

    Returns:
        dict: The new entity.
    """
    entity = {
        'id': new_id(ENTITY_ID_PREFIX[kind]),
        'engagementId': tx.doc['meta']['id'],
        'revision': 1,
        'createdAt': tx.now,
        'updatedAt': tx.now,
        'createdBy': tx.user['id'],
        'updatedBy': tx.user['id'],
        'kind': kind,
    }
    entity.update(fields)
    tx.doc['entities'][entity['id']] = entity
    if with_node:
        ensure_node(tx, entity)
    tx.touch()
    return entity


def ensure_node(tx, entity):
    """
    Returns the entity's graph node, creating it when absent.

    Args:
        tx (Transaction): Open transaction.
        entity (dict): Domain record.

    Returns:
        dict: The node.
    """
    existing = tx.doc['nodeByEntity'].get(entity['id'])
    if existing:
        return tx.doc['nodes'][existing]
    node = {
        'id': new_id('nod'),
        'engagementId': tx.doc['meta']['id'],
        'entityKind': entity['kind'],
        'entityId': entity['id'],
        'label': label_for(entity),
        'revision': entity['revision'],
    }
    tx.doc['nodes'][node['id']] = node
    tx.doc['nodeByEntity'][entity['id']] = node['id']
    tx.touch()
    return node


def refresh_label(tx, entity):
    """
    Rewrites a node's label after the entity's label fields changed.

    Args:
        tx (Transaction): Open transaction.
        entity (dict): Domain record.
    """
    node_id = tx.doc['nodeByEntity'].get(entity['id'])
    if node_id:
        tx.doc['nodes'][node_id]['label'] = label_for(entity)


def ensure_edge(tx, source_entity_id, target_entity_id, relationship, provenance_id=None):
    """
    Adds a typed edge, or returns the equivalent existing one.

    Args:
        tx (Transaction): Open transaction.
        source_entity_id (str): Source entity.
        target_entity_id (str): Target entity.
        relationship (str): Relationship name from the closed schema.
        provenance_id (str): Import or record that justifies the edge.

    Returns:
        tuple: `(edge, created)`.

    Raises:
        ApiError: 422 when the ends do not exist, are the same, or the pair is not allowed.
    """
    source = tx.doc['entities'].get(source_entity_id)
    target = tx.doc['entities'].get(target_entity_id)
    if not source or not target:
        raise invalid('Both ends of a relationship must exist in this engagement.')
    if source['id'] == target['id']:
        raise invalid('An entity cannot be related to itself.')
    if not is_relationship_allowed(relationship, source['kind'], target['kind']):
        raise invalid('Relationship "{}" is not allowed from {} to {}.'.format(
            relationship, source['kind'], target['kind']), {'relationship': relationship})
    source_node = ensure_node(tx, source)
    target_node = ensure_node(tx, target)
    key = '{}|{}|{}'.format(source_node['id'], target_node['id'], relationship)
    existing_id = tx.doc['edgeKeys'].get(key)
    if existing_id:
        edge = tx.doc['edges'][existing_id]
        if provenance_id and provenance_id not in edge['provenanceIds']:
            edge['provenanceIds'].append(provenance_id)
        return edge, False
    edge = {
        'id': new_id('edg'),
        'engagementId': tx.doc['meta']['id'],
        'sourceNodeId': source_node['id'],
        'targetNodeId': target_node['id'],
        'relationship': relationship,
        'provenanceIds': [provenance_id] if provenance_id else [],
    }
    tx.doc['edges'][edge['id']] = edge
    tx.doc['edgeKeys'][key] = edge['id']
    tx.touch()
    return edge, True


def edges_of(doc, node_id):
    """
    Args:
        doc (dict): Engagement document.
        node_id (str): Node identifier.

    Returns:
        list: Edges with either end at that node.
    """
    return [edge for edge in doc['edges'].values()
            if edge['sourceNodeId'] == node_id or edge['targetNodeId'] == node_id]


def ensure_permitted_asset(tx, canonical):
    """
    Returns the scope entry that covers one identifier, adding it when absent.

    Targets the operator adds or discovers are recorded as permitted assets so the
    engagement scope reflects what is being assessed.

    Args:
        tx (Transaction): Open transaction.
        canonical (str): Canonical asset identifier.

    Returns:
        str: The matching scope entry text.
    """
    entry = match_scope(canonical, tx.doc['meta']['scope'])
    if entry is not None:
        return entry
    parsed = parse_scope_entry(canonical)
    scope_value = parsed['canonical'] if parsed['ok'] else canonical
    if scope_value not in tx.doc['meta']['scope']:
        tx.doc['meta']['scope'].append(scope_value)
        tx.doc['meta']['updatedAt'] = tx.now
    return scope_value


def _canvas_spine_nodes(doc, root_node_id):
    """
    Collects canvas nodes below one target by following structural hierarchy edges.

    Cross-links such as evidence ``describes`` are ignored so a shared evidence item
    cannot pull removal into another target's graph.

    Args:
        doc (dict): Engagement document.
        root_node_id (str): The target's node identifier.

    Returns:
        set: Canvas node ids owned by this target's branch.
    """
    nodes = doc['nodes']
    if root_node_id not in nodes:
        return set()
    seen = {root_node_id}
    queue = [root_node_id]
    while queue:
        node_id = queue.pop()
        for edge in doc['edges'].values():
            source_id, target_id = edge['sourceNodeId'], edge['targetNodeId']
            source = nodes.get(source_id)
            target = nodes.get(target_id)
            if source is None or target is None:
                continue
            if source['entityKind'] not in _CANVAS_KINDS or target['entityKind'] not in _CANVAS_KINDS:
                continue
            rule = RELATIONSHIP_SCHEMA.get(edge['relationship'])
            if rule is None:
                continue
            forward = rule[3] != 'reverse'
            parent_id = source_id if forward else target_id
            child_id = target_id if forward else source_id
            if parent_id == node_id and child_id not in seen:
                seen.add(child_id)
                queue.append(child_id)
    return seen


def _entities_owned_by_asset(doc, asset_entity_id, spine_node_ids):
    """
    Lists every domain record that belongs to one target, including node-less observations.

    Args:
        doc (dict): Engagement document.
        asset_entity_id (str): The asset entity identifier.
        spine_node_ids (set): Canvas nodes in the target's structural branch.

    Returns:
        set: Entity identifiers to delete.
    """
    entity_ids = {asset_entity_id}
    for node_id in spine_node_ids:
        node = doc['nodes'].get(node_id)
        if node:
            entity_ids.add(node['entityId'])
    for entity in doc['entities'].values():
        if entity.get('assetId') == asset_entity_id:
            entity_ids.add(entity['id'])
    finding_ids = {eid for eid in entity_ids
                   if doc['entities'].get(eid, {}).get('kind') == 'finding'}
    nodes = doc['nodes']
    for edge in doc['edges'].values():
        if edge['relationship'] != 'addressed-by':
            continue
        source = nodes.get(edge['sourceNodeId'])
        target = nodes.get(edge['targetNodeId'])
        if source and source['entityId'] in finding_ids:
            entity_ids.add(target['entityId'])
        if target and target['entityId'] in finding_ids:
            entity_ids.add(source['entityId'])
    for entity in doc['entities'].values():
        if entity['kind'] != 'evidence':
            continue
        evidence_node = doc['nodeByEntity'].get(entity['id'])
        if evidence_node is None:
            continue
        linked = set()
        for edge in doc['edges'].values():
            other_node = None
            if edge['sourceNodeId'] == evidence_node:
                other_node = edge['targetNodeId']
            elif edge['targetNodeId'] == evidence_node:
                other_node = edge['sourceNodeId']
            if other_node is None:
                continue
            other = nodes.get(other_node)
            if other:
                linked.add(other['entityId'])
        if linked and linked <= entity_ids:
            entity_ids.add(entity['id'])
    return entity_ids


def _purge_asset(tx, node_ids, entity_ids):
    """
    Removes owned nodes and entities, incident edges, notes, lookup keys and artifacts.

    Edges touching a removed node are always dropped. Evidence that also describes another
    target is kept when it is not wholly owned by this asset.

    Args:
        tx (Transaction): Open transaction.
        node_ids (set): Graph node identifiers to delete.
        entity_ids (set): Domain records to delete.

    Returns:
        set: Removed entity identifiers.
    """
    edge_ids = [edge_id for edge_id, edge in tx.doc['edges'].items()
                if edge['sourceNodeId'] in node_ids or edge['targetNodeId'] in node_ids]
    for edge_id in edge_ids:
        edge = tx.doc['edges'].pop(edge_id)
        key = '{}|{}|{}'.format(edge['sourceNodeId'], edge['targetNodeId'], edge['relationship'])
        tx.doc['edgeKeys'].pop(key, None)
    note_ids = [note_id for note_id, note in tx.doc['notes'].items() if note['nodeId'] in node_ids]
    for note_id in note_ids:
        tx.doc['notes'].pop(note_id)
    for entity_id in entity_ids:
        if tx.doc['entities'].get(entity_id, {}).get('kind') == 'evidence':
            tx.doc['artifacts'].pop(entity_id, None)
        tx.doc['entities'].pop(entity_id, None)
        tx.doc['nodeByEntity'].pop(entity_id, None)
    for node_id in node_ids:
        tx.doc['nodes'].pop(node_id, None)
    for key, value in list(tx.doc['keys'].items()):
        if value in entity_ids:
            tx.doc['keys'].pop(key)
    tx.touch()
    return entity_ids


def related(doc, entity_id, relationship, direction):
    """
    Lists entities linked to one entity through a relationship.

    Args:
        doc (dict): Engagement document.
        entity_id (str): The entity to start from.
        relationship (str): Relationship name.
        direction (str): `out` follows source→target, `in` follows target→source.

    Returns:
        list: Related entities.
    """
    node_id = doc['nodeByEntity'].get(entity_id)
    if not node_id:
        return []
    found = []
    for edge in doc['edges'].values():
        if edge['relationship'] != relationship:
            continue
        if direction == 'out' and edge['sourceNodeId'] == node_id:
            found.append(doc['entities'][doc['nodes'][edge['targetNodeId']]['entityId']])
        if direction == 'in' and edge['targetNodeId'] == node_id:
            found.append(doc['entities'][doc['nodes'][edge['sourceNodeId']]['entityId']])
    return found


# --------------------------------------------------------------------------- engagements


def engagement_summary(doc, user):
    """
    Args:
        doc (dict): Engagement document.
        user (dict): Requesting user.

    Returns:
        dict: Metadata plus record counts and the access level this user gets.
    """
    entities = list(doc['entities'].values())
    summary = dict(doc['meta'])
    summary['counts'] = {
        'assets': sum(1 for e in entities if e['kind'] == 'asset'),
        'findings': sum(1 for e in entities if e['kind'] == 'finding'),
        'evidence': sum(1 for e in entities if e['kind'] == 'evidence'),
    }
    summary['access'] = 'full' if can(user, 'graph.read') else 'reports-only'
    return summary


def list_engagements(ctx, user):
    """
    Args:
        ctx (Context): The store.
        user (dict): Requesting user.

    Returns:
        list: Accessible engagements, most recently updated first.
    """
    accessible = [doc for doc in ctx.db['engagements'].values() if has_grant(doc, user)]
    summaries = [engagement_summary(doc, user) for doc in accessible]
    summaries.sort(key=lambda item: item.get('updatedAt') or '', reverse=True)
    return summaries


def create_engagement(ctx, user, body):
    """
    Creates an engagement the acting user owns, granting every known identity access.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        body (dict): `name`, `purpose`, `ownerId`, `scope`, `windowStart`, `windowEnd`.

    Returns:
        dict: The new engagement summary.

    Raises:
        ApiError: 403 without `engagement.create`, 422 with field-level detail.
    """
    require_permission(ctx, user, None, 'engagement.create', 'create engagements')
    only_fields(body, ['name', 'purpose', 'ownerId', 'scope', 'windowStart', 'windowEnd'])
    fields = {}
    name = body.get('name').strip() if isinstance(body.get('name'), str) else ''
    if len(name) < 3:
        fields['name'] = 'Enter an engagement name of at least 3 characters.'
    elif len(name) > 120:
        fields['name'] = 'Name must be at most 120 characters.'
    purpose = body.get('purpose').strip() if isinstance(body.get('purpose'), str) else ''
    if len(purpose) < 10:
        fields['purpose'] = 'Describe the purpose and authorization of the assessment (at least 10 characters).'
    elif len(purpose) > 2000:
        fields['purpose'] = 'Purpose must be at most 2000 characters.'
    owner = next((item for item in ctx.db['users'] if item['id'] == body.get('ownerId')), None)
    if owner is None:
        fields['ownerId'] = 'Select an engagement owner.'
    scope = []
    raw_scope = body.get('scope')
    if not isinstance(raw_scope, list):
        fields['scope'] = 'Permitted assets must be a list (use an empty list when none are known yet).'
    elif len(raw_scope) > 200:
        fields['scope'] = 'At most 200 scope entries are supported.'
    elif len(raw_scope) > 0:
        rejected = []
        for raw in raw_scope:
            parsed = parse_scope_entry(raw)
            if not parsed['ok']:
                rejected.append(parsed['reason'])
            elif parsed['canonical'] not in scope:
                scope.append(parsed['canonical'])
        if rejected:
            fields['scope'] = ' '.join(rejected)
    start = body.get('windowStart')
    end = body.get('windowEnd')
    start_ms = _epoch(start)
    end_ms = _epoch(end)
    if start_ms is None:
        fields['windowStart'] = 'Enter the start of the assessment window.'
    if end_ms is None:
        fields['windowEnd'] = 'Enter the end of the assessment window.'
    if start_ms is not None and end_ms is not None and end_ms <= start_ms:
        fields['windowEnd'] = 'The window must end after it starts.'
    if fields:
        raise invalid('Some engagement details are missing or invalid.', {'fields': fields})

    timestamp = _now(ctx)
    meta = {
        'id': new_id('eng'), 'name': name, 'purpose': purpose,
        'ownerId': owner['id'], 'ownerName': owner['name'], 'scope': scope,
        'windowStart': iso_date(start, 'windowStart', required=True),
        'windowEnd': iso_date(end, 'windowEnd', required=True),
        'revision': 1, 'createdAt': timestamp, 'updatedAt': timestamp, 'synthetic': False,
    }
    doc = empty_engagement_doc(meta)
    for known in ctx.db['users']:
        doc['grants'][known['id']] = True
    doc['history'].append({
        'id': new_id('his'), 'at': timestamp, 'actorId': user['id'], 'actorName': user['name'],
        'action': 'engagement.create', 'summary': 'Created engagement "{}"'.format(name),
        'entityId': None, 'nodeId': None, 'engagementRevision': 1, 'outcome': 'ok', 'details': None,
    })
    ctx.db['engagements'][meta['id']] = doc
    ctx.save()
    return engagement_summary(doc, user)


def _epoch(value):
    """Parses a date for validation only, returning milliseconds or None."""
    from engage.core import parse_time
    return parse_time(value)


def _now(ctx):
    """Returns the current time as the store reports it."""
    from engage.core import now_iso
    return now_iso()


# --------------------------------------------------------------------------- assets


def add_assets(ctx, user, engagement_id, body):
    """
    Adds targets to an engagement from operator-supplied identifiers.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Target engagement.
        body (dict): `identifiers`, a list of strings.

    Returns:
        dict: `results` (one per input) and the committed `revision`.

    Raises:
        ApiError: 403 without `asset.add`, 422 for a malformed request.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'asset.add', 'add targets')
    only_fields(body, ['identifiers'])
    identifiers = body.get('identifiers')
    if not isinstance(identifiers, list) or len(identifiers) == 0:
        raise invalid('Provide at least one identifier.')
    if len(identifiers) > 100:
        raise invalid('Add at most 100 targets at a time.')

    def mutator(tx):
        results = []
        for raw in identifiers:
            text = raw.strip() if isinstance(raw, str) else ''
            parsed = parse_identifier(text)
            if not parsed['ok']:
                results.append({'input': text, 'status': 'rejected', 'reason': parsed['reason']})
                continue
            entry = ensure_permitted_asset(tx, parsed['canonical'])
            key = 'asset|{}'.format(parsed['canonical'])
            existing_id = tx.doc['keys'].get(key)
            if existing_id:
                results.append({'input': text, 'status': 'duplicate', 'identifier': parsed['canonical'],
                                'nodeId': tx.doc['nodeByEntity'].get(existing_id),
                                'reason': 'Already a target in this engagement; reconciled with the existing asset.'})
                continue
            asset = create_entity(tx, 'asset', {
                'identifier': parsed['canonical'], 'identifierType': parsed['type'],
                'displayName': parsed['canonical'], 'scopeEntry': entry, 'addedVia': 'operator',
                'lastObservedAt': None,
            })
            tx.doc['keys'][key] = asset['id']
            tx.log('asset.add', 'Added target {}'.format(parsed['canonical']), {'entityId': asset['id']})
            results.append({'input': text, 'status': 'created', 'identifier': parsed['canonical'],
                            'nodeId': tx.doc['nodeByEntity'][asset['id']]})
        return {'results': results}

    result = commit(ctx, engagement_id, user, mutator)
    result['revision'] = ctx.db['engagements'][engagement_id]['meta']['revision']
    return result


def remove_asset(ctx, user, engagement_id, node_id):
    """
    Removes one target and every graph record beneath it.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Target engagement.
        node_id (str): The asset node to remove.

    Returns:
        dict: `removedNodeId`, `removedEntityIds`, and the committed `revision`.

    Raises:
        ApiError: 403 without `asset.add`, 404, or 422 when the node is not a target.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'asset.add', 'remove targets')
    node = doc0['nodes'].get(node_id)
    if node is None:
        raise not_found()
    entity = doc0['entities'].get(node['entityId'])
    if entity is None or entity['kind'] != 'asset':
        raise invalid('Only a target node can be removed here.', {'field': 'nodeId'})

    def mutator(tx):
        spine = _canvas_spine_nodes(tx.doc, node_id)
        entity_ids = _entities_owned_by_asset(tx.doc, entity['id'], spine)
        node_ids = {nid for nid, item in tx.doc['nodes'].items() if item['entityId'] in entity_ids}
        entity_ids = _purge_asset(tx, node_ids, entity_ids)
        identifier = entity['identifier']
        tx.log('asset.remove', 'Removed target {}'.format(identifier),
               {'entityId': entity['id'], 'nodeId': node_id})
        return {'removedNodeId': node_id, 'removedEntityIds': sorted(entity_ids)}

    result = commit(ctx, engagement_id, user, mutator)
    result['revision'] = ctx.db['engagements'][engagement_id]['meta']['revision']
    return result


# --------------------------------------------------------------------------- read models


def read_graph(ctx, user, engagement_id):
    """
    Reads the whole committed graph.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.

    Returns:
        dict: `engagementId`, `revision`, `nodes` (with their entity and note count) and `edges`.

    Raises:
        ApiError: 403 for a reports-only role.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        require_permission(ctx, user, doc, 'graph.read',
                           'read the graph. Your role can open published reports only')
    note_counts = {}
    for note in doc['notes'].values():
        note_counts[note['nodeId']] = note_counts.get(note['nodeId'], 0) + 1
    nodes = []
    for node in doc['nodes'].values():
        item = dict(node)
        item['entity'] = doc['entities'][node['entityId']]
        item['noteCount'] = note_counts.get(node['id'], 0)
        nodes.append(item)
    return {
        'engagementId': engagement_id,
        'revision': doc['meta']['revision'],
        'nodes': nodes,
        'edges': list(doc['edges'].values()),
    }


def _get_node(doc, node_id):
    """Resolves a node or raises a non-disclosing 404."""
    node = doc['nodes'].get(node_id)
    if node is None:
        raise not_found()
    return node


# --------------------------------------------------------------- scan records in Overview

# A scan record is attributed to the node an operator would look at for it, not to a node of its
# own: coverage to the target, the advisory lookup to the service, and the service's findings,
# NSE output and module candidates to the technology observed on it. These helpers resolve that
# ownership from the relationships, so the answer follows the graph rather than a hard-coded port.


def _neighbour_entity(doc, entity, relationship, direction, kind):
    """
    Returns the first neighbour of one kind reached by a relationship.

    Args:
        doc (dict): Engagement document.
        entity (dict): Starting entity.
        relationship (str): Relationship to follow.
        direction (str): `out` or `in`.
        kind (str): Entity kind to return.

    Returns:
        dict: The neighbour, or None.
    """
    node_id = doc['nodeByEntity'].get(entity['id'])
    if not node_id:
        return None
    for edge in doc['edges'].values():
        if edge['relationship'] != relationship:
            continue
        if direction == 'out' and edge['sourceNodeId'] != node_id:
            continue
        if direction == 'in' and edge['targetNodeId'] != node_id:
            continue
        other = doc['nodes'].get(edge['targetNodeId'] if direction == 'out' else edge['sourceNodeId'])
        if other is None:
            continue
        candidate = doc['entities'].get(other['entityId'])
        if candidate is not None and candidate['kind'] == kind:
            return candidate
    return None


def parent_service(doc, technology):
    """
    Returns the service a technology was observed on.

    Args:
        doc (dict): Engagement document.
        technology (dict): Technology entity.

    Returns:
        dict: The service entity, or None when the technology was not recorded from a service.
    """
    return _neighbour_entity(doc, technology, 'associated-with', 'in', 'service')


def technology_of(doc, service):
    """
    Returns the technology recorded for a service's product.

    Args:
        doc (dict): Engagement document.
        service (dict): Service entity.

    Returns:
        dict: The technology entity, or None when no product was identified.
    """
    return _neighbour_entity(doc, service, 'associated-with', 'out', 'technology')


def _candidate_rows(value):
    """Splits stored candidate lines into a module path and whether the version confirmed it."""
    confirmed = {str(item) for item in (value.get('versionConfirmed') or [])}
    rows = []
    for line in value.get('candidates') or []:
        text = str(line)
        path = text.split(' (relevance ', 1)[0].strip()
        relevance = None
        if ' (relevance ' in text:
            try:
                relevance = float(text.split(' (relevance ', 1)[1].split(')', 1)[0])
            except ValueError:
                relevance = None
        rows.append({'path': path, 'relevance': relevance, 'versionConfirmed': path in confirmed})
    return rows


def _finding_row(finding, node_id):
    """Renders one finding for a scan section."""
    return {
        'findingId': finding['id'], 'nodeId': node_id, 'title': finding['title'],
        'severity': finding['severity'], 'validation': finding['validation'],
        'remediationStatus': finding['remediationStatus'], 'cve': list(finding.get('cve') or []),
        'origin': finding.get('origin'),
    }


def scan_details(doc, entity):
    """
    Groups the scan records a node's Overview shows into named sections.

    Records are routed by what they describe, not by where the importer happened to attach them:

    * coverage belongs to the target;
    * the advisory lookup and ranking, and service detection, to the service;
    * the service's NSE output, module candidates, matched advisories, version observation and
      suggested next step to the technology observed on it.

    A service with no identified product keeps the product's records itself, so nothing becomes
    unreachable when no technology node exists.

    Args:
        doc (dict): Engagement document.
        entity (dict): The node's domain record.

    Returns:
        dict: `coverage`, `advisory` (one lookup outcome), `advisoryNotes` (how broad a match
            was), `detection`, `nse`, `candidates`, `findings`, `discovered` and `nextStep`,
            each empty or None when the node has no such record.
    """
    kind = entity['kind']
    detail = {
        'coverage': None, 'advisory': [], 'advisoryNotes': [], 'detection': [], 'nse': [],
        'candidates': [], 'findings': [], 'discovered': None, 'nextStep': None,
    }
    if kind not in ('asset', 'service', 'technology'):
        return detail

    service = entity if kind == 'service' else (
        parent_service(doc, entity) if kind == 'technology' else None)
    product_owner = technology_of(doc, service) if service is not None else None
    # Whether this node speaks for the product observed on the service.
    owns_product = kind == 'technology' or (kind == 'service' and product_owner is None)
    owns_service = kind == 'service'

    # Records are stored against a subject entity: the asset for coverage, the service for the
    # lookup and detection, the technology for the rest.
    subjects = [entity['id']]
    if service is not None and service['id'] not in subjects:
        subjects.append(service['id'])

    observations = [item for item in doc['entities'].values()
                    if item['kind'] == 'observation' and item.get('subjectId') in subjects]
    observations.sort(key=lambda item: item.get('observedAt') or '')
    # A lookup outcome can be stated twice: once by the run record's coverage row and once by the
    # service report's own note. The Overview shows one row per outcome, not one per source.
    lookup = None
    notes = []
    for item in observations:
        obs_kind = item.get('obsKind') or ''
        value = item.get('value') or {}
        row = {'observedAt': item.get('observedAt'),
               'nodeId': doc['nodeByEntity'].get(item['id'])}
        if obs_kind == 'coverage':
            detail['coverage'] = dict(row, summary=value.get('summary'),
                                      portsRequested=value.get('portsRequested'),
                                      portsOpen=list(value.get('portsOpen') or []),
                                      osMatch=value.get('osMatch'))
        elif obs_kind == 'coverage:service':
            if owns_service and lookup is None:
                lookup = {'lookup': value.get('advisoryLookup'),
                          'reason': value.get('advisoryReason'),
                          'ranking': value.get('ranking'),
                          'observedAt': item.get('observedAt'),
                          'nodeId': doc['nodeByEntity'].get(item['id'])}
        elif obs_kind == 'service-detection':
            if owns_service:
                detail['detection'].append(dict(row, kind=obs_kind, title=item['title'],
                                                value=value))
        elif obs_kind == 'version-observation':
            if owns_product:
                detail['detection'].append(dict(row, kind=obs_kind, title=item['title'],
                                                value=value))
        elif not owns_product:
            continue
        elif obs_kind.startswith('nse:'):
            detail['nse'].append(dict(row, script=obs_kind.split(':', 1)[1],
                                      output=value.get('output') or ''))
        elif obs_kind == 'metasploit:candidates':
            detail['candidates'].extend(_candidate_rows(value))
        elif obs_kind == 'metasploit:proof-of-concept':
            detail['candidates'].append({'path': None, 'relevance': None,
                                         'versionConfirmed': False,
                                         'session': value.get('session')})
        elif obs_kind == 'analysis:discoveries':
            detail['discovered'] = value.get('text')
        elif obs_kind == 'analysis:advise':
            detail['nextStep'] = value.get('text')
        elif obs_kind == 'advisory:skipped':
            if owns_product and lookup is None:
                lookup = {'lookup': 'skipped', 'reason': value.get('reason'),
                          'ranking': None, 'observedAt': item.get('observedAt'),
                          'nodeId': doc['nodeByEntity'].get(item['id'])}
        elif obs_kind == 'advisory:match-note':
            # The note qualifies the advisories matched to the product, so it belongs with them.
            if owns_product:
                notes.append({'note': value.get('note'), 'observedAt': item.get('observedAt')})
    detail['advisory'] = [lookup] if lookup is not None else []
    detail['advisoryNotes'] = notes
    # Findings recorded against a service are shown on the product's node when there is one.
    if kind == 'asset':
        subjects = [entity['id']]
    elif owns_product:
        subjects = [service['id']] if service is not None else [entity['id']]
    else:
        subjects = []
    findings = [item for item in doc['entities'].values()
                if item['kind'] == 'finding' and item.get('subjectId') in subjects]
    findings.sort(key=lambda item: (_SEVERITY_ORDER.index(item['severity'])
                                    if item['severity'] in _SEVERITY_ORDER else len(_SEVERITY_ORDER),
                                    item['title']))
    detail['findings'] = [_finding_row(item, doc['nodeByEntity'].get(item['id']))
                          for item in findings]
    return detail


def read_node_detail(ctx, user, engagement_id, node_id):
    """
    Reads one node with its notes, history, evidence, observations and links.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        node_id (str): Node identifier.

    Returns:
        dict: The node detail.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to read the graph.')
    node = _get_node(doc, node_id)
    entity = doc['entities'][node['entityId']]
    evidence = []
    linked = []
    for edge in edges_of(doc, node_id):
        outgoing = edge['sourceNodeId'] == node_id
        other = doc['nodes'][edge['targetNodeId'] if outgoing else edge['sourceNodeId']]
        other_entity = doc['entities'][other['entityId']]
        linked.append({
            'nodeId': other['id'], 'relationship': edge['relationship'],
            'direction': 'out' if outgoing else 'in', 'label': other['label'],
            'entityKind': other['entityKind'],
        })
        if other_entity['kind'] == 'evidence':
            evidence.append({'nodeId': other['id'], 'relationship': edge['relationship'],
                             'evidence': other_entity})
    observations = [e for e in doc['entities'].values()
                    if e['kind'] == 'observation' and (e.get('subjectId') == entity['id'] or e['id'] == entity['id'])]
    observations.sort(key=lambda item: item.get('observedAt') or '', reverse=True)
    # Import artifacts behind those observations are evidence too, even without a graph node.
    artifact_ids = {item.get('artifactEvidenceId') for item in observations if item.get('artifactEvidenceId')}
    known = {item['evidence']['id'] for item in evidence}
    for artifact_id in artifact_ids:
        artifact = doc['entities'].get(artifact_id)
        if artifact and artifact_id not in known:
            evidence.append({'nodeId': doc['nodeByEntity'].get(artifact_id, ''),
                             'relationship': 'describes', 'evidence': artifact})
    history = [item for item in doc['history']
               if item.get('nodeId') == node_id or item.get('entityId') == entity['id']]
    history.sort(key=lambda item: item.get('at') or '', reverse=True)
    notes = [note for note in doc['notes'].values() if note['nodeId'] == node_id]
    notes.sort(key=lambda item: item.get('createdAt') or '', reverse=True)
    detail_node = dict(node)
    detail_node['entity'] = entity
    detail_node['noteCount'] = len(notes)
    detail = {'node': detail_node, 'notes': notes, 'history': history, 'evidence': evidence,
              'observations': observations, 'linked': linked,
              'scan': scan_details(doc, entity)}
    if entity['kind'] == 'asset':
        detail['scope'] = {'entry': match_scope(entity['identifier'], doc['meta']['scope']),
                           'permitted': list(doc['meta']['scope'])}
    return detail


def read_history(ctx, user, engagement_id, limit=100):
    """
    Reads the most recent audit entries.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        limit (int): Maximum entries returned.

    Returns:
        list: Newest first.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to read engagement history.')
    return list(reversed(doc['history'][-limit:]))


# --------------------------------------------------------------------------- notes


def add_note(ctx, user, engagement_id, node_id, body):
    """
    Adds an operator note to a node.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        node_id (str): Node to annotate.
        body (dict): `text`.

    Returns:
        dict: The new note.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'note.write', 'add notes')
    only_fields(body, ['text'])
    text = str_field(body.get('text'), 'Note', max_length=5000, required=True)

    def mutator(tx):
        node = _get_node(tx.doc, node_id)
        note = {
            'id': new_id('not'), 'nodeId': node_id, 'text': text,
            'authorId': user['id'], 'authorName': user['name'],
            'createdAt': tx.now, 'updatedAt': tx.now, 'revision': 1,
        }
        tx.doc['notes'][note['id']] = note
        tx.touch()
        tx.log('note.add', 'Added a note on {}'.format(node['label']),
               {'nodeId': node_id, 'entityId': node['entityId']})
        return note

    return commit(ctx, engagement_id, user, mutator)


def edit_note(ctx, user, engagement_id, note_id, body):
    """
    Edits a note the acting user wrote.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        note_id (str): Note identifier.
        body (dict): `text` and `expectedRevision`.

    Returns:
        dict: The updated note.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'note.write', 'edit notes')
    only_fields(body, ['text', 'expectedRevision'])
    text = str_field(body.get('text'), 'Note', max_length=5000, required=True)

    def mutator(tx):
        note = tx.doc['notes'].get(note_id)
        if note is None:
            raise not_found()
        if note['authorId'] != user['id'] and user['role'] != 'administrator':
            raise forbidden('Only the author can edit this note.')
        check_revision(note, body.get('expectedRevision'), 'This note')
        note['text'] = text
        note['revision'] += 1
        note['updatedAt'] = tx.now
        tx.touch()
        node = tx.doc['nodes'][note['nodeId']]
        tx.log('note.edit', 'Edited a note on {}'.format(node['label']),
               {'nodeId': note['nodeId'], 'entityId': node['entityId']})
        return note

    return commit(ctx, engagement_id, user, mutator)


# --------------------------------------------------------------------------- manual links


def add_edge(ctx, user, engagement_id, body):
    """
    Links two existing nodes with a typed relationship.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        body (dict): `sourceNodeId`, `targetNodeId`, `relationship`.

    Returns:
        dict: `edge` and whether it was `created`.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'evidence.add', 'link evidence')
    only_fields(body, ['sourceNodeId', 'targetNodeId', 'relationship'])

    def mutator(tx):
        source = _get_node(tx.doc, body.get('sourceNodeId'))
        target = _get_node(tx.doc, body.get('targetNodeId'))
        relationship = body.get('relationship')
        if relationship not in RELATIONSHIP_SCHEMA:
            raise invalid('Unknown relationship.')
        edge, created = ensure_edge(tx, source['entityId'], target['entityId'], relationship)
        if created:
            tx.log('edge.add', 'Linked {} —{}→ {}'.format(
                source['label'], RELATIONSHIP_SCHEMA[relationship][0], target['label']),
                {'nodeId': target['id'], 'entityId': target['entityId']})
            tx.event('evidence.updated', {'nodeIds': [source['id'], target['id']]})
        return {'edge': edge, 'created': created}

    return commit(ctx, engagement_id, user, mutator)


# --------------------------------------------------------------------------- view state


def read_view(ctx, user, engagement_id):
    """
    Reads this user's saved layout for one engagement.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.

    Returns:
        dict: The saved view, or an empty one.
    """
    doc = get_doc(ctx, user, engagement_id)
    return doc['views'].get(user['id']) or {
        'engagementId': engagement_id, 'userId': user['id'], 'positions': {},
        'pinnedNodeIds': [], 'collapsedNodeIds': [], 'viewport': None,
        'direction': 'RIGHT', 'revision': 0, 'layoutVersion': 0,
    }


def save_view(ctx, user, engagement_id, body):
    """
    Saves this user's layout. Layout is not domain data, so it never bumps the revision.

    Unknown node ids from the client are dropped rather than trusted.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        body (dict): Positions, pinned/collapsed ids, viewport and direction.

    Returns:
        dict: `view` and whether a newer copy was `overwroteNewer`.
    """
    doc = get_doc(ctx, user, engagement_id)
    only_fields(body, ['positions', 'pinnedNodeIds', 'collapsedNodeIds', 'viewport',
                       'direction', 'revision', 'engagementId', 'userId'])
    positions = {}
    raw_positions = body.get('positions')
    if isinstance(raw_positions, dict):
        for node_id, position in raw_positions.items():
            if node_id not in doc['nodes'] or not isinstance(position, dict):
                continue
            try:
                x = float(position.get('x'))
                y = float(position.get('y'))
            except (TypeError, ValueError):
                continue
            positions[node_id] = {'x': round(x), 'y': round(y)}

    def known_ids(value):
        if not isinstance(value, list):
            return []
        return [item for item in value if isinstance(item, str) and item in doc['nodes']]

    viewport = None
    raw_viewport = body.get('viewport')
    if isinstance(raw_viewport, dict):
        try:
            x = float(raw_viewport.get('x'))
            y = float(raw_viewport.get('y'))
            zoom = float(raw_viewport.get('zoom'))
            viewport = {'x': x, 'y': y, 'zoom': min(4.0, max(0.05, zoom))}
        except (TypeError, ValueError):
            viewport = None

    previous = doc['views'].get(user['id'])
    previous_revision = body.get('revision')
    overwrote_newer = bool(
        previous and isinstance(previous_revision, (int, float))
        and previous['revision'] > previous_revision
    )
    view = {
        'engagementId': engagement_id,
        'userId': user['id'],
        'positions': positions,
        'pinnedNodeIds': known_ids(body.get('pinnedNodeIds')),
        'collapsedNodeIds': known_ids(body.get('collapsedNodeIds')),
        'viewport': viewport,
        'direction': 'RIGHT' if body.get('direction') == 'RIGHT' else 'DOWN',
        'revision': (previous['revision'] if previous else 0) + 1,
        'layoutVersion': LAYOUT_VERSION,
    }
    doc['views'][user['id']] = view
    ctx.save()
    return {'view': view, 'overwroteNewer': overwrote_newer}
