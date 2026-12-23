"""Result ingestion: validate → preserve → normalize → reconcile → review → commit.

The preview and the commit run the same reconciliation code, the preview against a scratch copy.
A failed or canceled import never changes the committed engagement.

Reconciliation is what makes a repeated import harmless and a conflicting one visible. The
committed summary is only changed by an explicit resolution; the incoming value is always kept
as a source observation either way.
"""

from __future__ import annotations

import copy
import json
import threading

from engage.core import (
    ApiError, bump, can, commit, forbidden, get_doc, history_entry, invalid, new_id,
    not_found, only_fields, require_permission, sha256,
)
from engage.evidence import MAX_ARTIFACT_BYTES, store_evidence
from engage.findings import blank_finding
from engage.graph import create_entity, ensure_edge, refresh_label
from engage.identifiers import match_scope, parse_identifier
from engage.importers.builtin import ImportFormatError, detect_importer, find_importer

CONFIDENCE_RANK = {'unknown': 0, 'low': 1, 'medium': 2, 'high': 3}
PLAN_RANK = {'unchanged': 0, 'update': 1, 'conflict': 2, 'add': 3}


class _ScratchTx:
    """A transaction that records nothing, used for previews and dry runs."""

    def __init__(self, doc, user, timestamp):
        self.doc = copy.deepcopy(doc)
        self.user = user
        self.now = timestamp
        self.touched = False

    def touch(self):
        """Marks the scratch transaction as changing the document."""
        self.touched = True

    def log(self, action, summary, extra=None):
        """Previews record no history."""

    def event(self, event_type, payload):
        """Previews publish no events."""


def reconcile(tx, normalized, import_id, artifact_evidence_id=None, resolutions=None, source_label='import'):
    """
    Applies normalized records to a transaction document, reconciling identity.

    Args:
        tx: A `Transaction` or `_ScratchTx`.
        normalized (dict): Importer output.
        import_id (str): The import job identifier.
        artifact_evidence_id (str): Evidence record holding the original artifact.
        resolutions (dict): `{conflictId: 'incoming'|'keep'}`.
        source_label (str): Filename shown as the source.

    Returns:
        dict: `plan`, `conflicts`, `unsupported` and `counts`.
    """
    resolutions = resolutions or {}
    doc = tx.doc
    tool = normalized['format'].get('tool') or normalized['format']['name']
    plan = {}
    conflicts = []
    unsupported = []
    skipped_assets = {}

    def note(action, kind, label, key, detail=None):
        existing = plan.get(key)
        if existing is None or PLAN_RANK[action] > PLAN_RANK[existing['action']]:
            item = {'action': action, 'entityKind': kind, 'label': label, 'key': key}
            if detail:
                item['detail'] = detail
            plan[key] = item

    def resolve_asset(record):
        parsed = parse_identifier(record['asset'])
        if not parsed['ok']:
            unsupported.append({
                'record': '{} for "{}"'.format(record['type'], str(record['asset'])[:60]),
                'reason': 'asset identifier is not a valid address or hostname',
            })
            return None
        key = 'asset|{}'.format(parsed['canonical'])
        asset = doc['entities'].get(doc['keys'].get(key))
        if asset is None:
            entry = match_scope(parsed['canonical'], doc['meta']['scope'])
            if entry is None:
                skipped_assets[parsed['canonical']] = skipped_assets.get(parsed['canonical'], 0) + 1
                return None
            asset = create_entity(tx, 'asset', {
                'identifier': parsed['canonical'], 'identifierType': parsed['type'],
                'displayName': parsed['canonical'], 'scopeEntry': entry, 'addedVia': 'import',
                'lastObservedAt': None,
            })
            doc['keys'][key] = asset['id']
            note('add', 'asset', asset['identifier'], key, 'in-scope asset not yet a target')
        else:
            note('unchanged', 'asset', asset['identifier'], key)
        observed = record.get('observedAt')
        if observed and (not asset.get('lastObservedAt') or observed > asset['lastObservedAt']):
            asset['lastObservedAt'] = observed
            bump(tx, asset)
        return asset

    def merge_field(entity, field, incoming, key, label):
        if incoming is None or incoming == '':
            return False
        current = entity.get(field)
        if current is None or current == '':
            entity[field] = incoming
            return True
        if current == incoming:
            return False
        conflict_id = '{}|{}'.format(key, field)
        if resolutions.get(conflict_id) == 'incoming':
            entity[field] = incoming
            return True
        conflicts.append({'id': conflict_id, 'key': key, 'label': label, 'field': field,
                          'current': str(current), 'incoming': str(incoming)})
        return False

    def add_observation(asset, subject, record, with_node):
        value_hash = sha256(json.dumps(record.get('value'), sort_keys=True))[:16]
        key = 'obs|{}|{}|{}|{}'.format(subject['id'], record['obsKind'], value_hash, record['observedAt'])
        if doc['keys'].get(key):
            if with_node:
                note('unchanged', 'observation', record['title'], key)
            return doc['entities'][doc['keys'][key]]
        observation = create_entity(tx, 'observation', {
            'assetId': asset['id'], 'subjectId': subject['id'], 'obsKind': record['obsKind'],
            'title': record['title'], 'value': record['value'], 'status': 'recorded',
            'relevance': 'unreviewed', 'observedAt': record['observedAt'], 'importId': import_id,
            'tool': tool, 'artifactEvidenceId': artifact_evidence_id, 'valueHash': value_hash,
        }, with_node=with_node)
        doc['keys'][key] = observation['id']
        if with_node:
            ensure_edge(tx, observation['id'], subject['id'], 'observed-on', import_id)
            note('add', 'observation', record['title'], key)
        # Keep earlier source records, but mark which one is current.
        group = [item for item in doc['entities'].values()
                 if item['kind'] == 'observation' and item.get('subjectId') == subject['id']
                 and item['obsKind'] == record['obsKind']]
        group.sort(key=lambda item: item['observedAt'], reverse=True)
        for index, item in enumerate(group):
            if index == 0:
                item['status'] = 'recorded'
            elif item.get('valueHash') == group[0].get('valueHash'):
                item['status'] = 'outdated'
            else:
                item['status'] = 'superseded'
        return observation

    def upsert_service(asset, record):
        key = 'svc|{}|{}|{}'.format(asset['id'], record['transport'], record['port'])
        label = '{} {}/{}'.format(asset['identifier'], record['port'], record['transport'].upper())
        service = doc['entities'].get(doc['keys'].get(key))
        if service is None:
            service = create_entity(tx, 'service', {
                'assetId': asset['id'], 'transport': record['transport'], 'port': record['port'],
                'name': record.get('name'), 'product': record.get('product'),
                'version': record.get('version'), 'confidence': record.get('confidence') or 'unknown',
                'firstSeen': record['observedAt'], 'lastSeen': record['observedAt'],
            })
            doc['keys'][key] = service['id']
            ensure_edge(tx, asset['id'], service['id'], 'exposes', import_id)
            note('add', 'service', label, key)
        else:
            before = len(conflicts)
            changed = False
            for field in ('name', 'product', 'version'):
                changed = merge_field(service, field, record.get(field), key, label) or changed
            if CONFIDENCE_RANK.get(record.get('confidence') or 'unknown', 0) > CONFIDENCE_RANK.get(
                    service['confidence'], 0):
                service['confidence'] = record['confidence']
                changed = True
            if record['observedAt'] > service['lastSeen']:
                service['lastSeen'] = record['observedAt']
                changed = True
            if record['observedAt'] < service['firstSeen']:
                service['firstSeen'] = record['observedAt']
                changed = True
            if changed:
                bump(tx, service)
                refresh_label(tx, service)
            if len(conflicts) > before:
                note('conflict', 'service', label, key,
                     'current summary kept; incoming value preserved as a source observation')
            elif changed:
                note('update', 'service', label, key)
            else:
                note('unchanged', 'service', label, key)
        return service

    def ensure_service(asset, record):
        key = 'svc|{}|{}|{}'.format(asset['id'], record['transport'], record['port'])
        existing = doc['entities'].get(doc['keys'].get(key))
        if existing is not None:
            return existing
        return upsert_service(asset, dict(record, name=record.get('serviceName'), product=None,
                                          version=None, confidence='unknown'))

    def subject_of(asset, record):
        return ensure_service(asset, record) if record.get('port') is not None else asset

    for record in normalized['records']:
        asset = resolve_asset(record)
        if asset is None:
            continue
        kind = record['type']
        if kind == 'host':
            continue
        if kind == 'service':
            service = upsert_service(asset, record)
            if record.get('name') or record.get('product') or record.get('version'):
                add_observation(asset, service, {
                    'obsKind': 'service-detection',
                    'title': 'Service detection {}/{}'.format(record['port'], record['transport']),
                    'observedAt': record['observedAt'],
                    'value': {'name': record.get('name'), 'product': record.get('product'),
                              'version': record.get('version'),
                              'confidence': record.get('confidence') or 'unknown'},
                }, with_node=False)
        elif kind == 'technology':
            parent = subject_of(asset, record)
            key = 'tec|{}|{}'.format(parent['id'], record['name'].lower())
            label = '{} {}'.format(record['name'], record['version']) if record.get('version') else record['name']
            technology = doc['entities'].get(doc['keys'].get(key))
            if technology is None:
                technology = create_entity(tx, 'technology', {
                    'assetId': asset['id'], 'name': record['name'], 'version': record.get('version'),
                    'confidence': record.get('confidence') or 'unknown',
                    'source': '{} ({})'.format(tool, source_label),
                    'firstSeen': record['observedAt'], 'lastSeen': record['observedAt'],
                })
                doc['keys'][key] = technology['id']
                ensure_edge(tx, parent['id'], technology['id'], 'associated-with', import_id)
                note('add', 'technology', label, key)
            else:
                before = len(conflicts)
                changed = merge_field(technology, 'version', record.get('version'), key, technology['name'])
                if record['observedAt'] > technology['lastSeen']:
                    technology['lastSeen'] = record['observedAt']
                    changed = True
                if changed:
                    bump(tx, technology)
                    refresh_label(tx, technology)
                if len(conflicts) > before:
                    note('conflict', 'technology', label, key)
                elif changed:
                    note('update', 'technology', label, key)
                else:
                    note('unchanged', 'technology', label, key)
            add_observation(asset, technology, {
                'obsKind': 'version-observation', 'title': 'Version observation {}'.format(record['name']),
                'observedAt': record['observedAt'],
                'value': {'name': record['name'], 'version': record.get('version'),
                          'confidence': record.get('confidence') or 'unknown'},
            }, with_node=False)
        elif kind == 'endpoint':
            service = ensure_service(asset, record)
            key = 'end|{}|{}|{}'.format(service['id'], record['method'], record['path'])
            label = '{} {}'.format(record['method'], record['path'])
            endpoint = doc['entities'].get(doc['keys'].get(key))
            if endpoint is None:
                endpoint = create_entity(tx, 'endpoint', {
                    'assetId': asset['id'], 'serviceId': service['id'], 'method': record['method'],
                    'path': record['path'], 'statusCode': record.get('statusCode'),
                    'contentLength': record.get('contentLength'),
                    'source': '{} ({})'.format(tool, source_label),
                    'firstSeen': record['observedAt'], 'lastSeen': record['observedAt'],
                })
                doc['keys'][key] = endpoint['id']
                ensure_edge(tx, service['id'], endpoint['id'], 'exposes', import_id)
                note('add', 'endpoint', label, key)
            elif record['observedAt'] > endpoint['lastSeen']:
                endpoint['statusCode'] = record.get('statusCode', endpoint.get('statusCode'))
                endpoint['contentLength'] = record.get('contentLength', endpoint.get('contentLength'))
                endpoint['lastSeen'] = record['observedAt']
                bump(tx, endpoint)
                note('update', 'endpoint', label, key, 'newer response recorded')
            else:
                note('unchanged', 'endpoint', label, key)
            add_observation(asset, endpoint, {
                'obsKind': 'endpoint-response', 'title': 'Response for {}'.format(label),
                'observedAt': record['observedAt'],
                'value': {'statusCode': record.get('statusCode'),
                          'contentLength': record.get('contentLength')},
            }, with_node=False)
        elif kind == 'observation':
            add_observation(asset, subject_of(asset, record), record, with_node=True)
        elif kind == 'finding':
            subject = subject_of(asset, record)
            key = 'fnd|{}|{}'.format(subject['id'], record['key'])
            finding = doc['entities'].get(doc['keys'].get(key))
            if finding is None:
                finding = create_entity(tx, 'finding', blank_finding({
                    'assetId': asset['id'], 'subjectId': subject['id'], 'title': record['title'],
                    'description': record.get('description'), 'impact': record.get('impact'),
                    'recommendation': record.get('recommendation'),
                    'limitations': record.get('limitations'), 'severity': record['severity'],
                    'severityRationale': record.get('severityRationale'),
                    'severitySource': record.get('severitySource')
                                      or 'Reported by {}; not independently assessed'.format(tool),
                    'cvss': record.get('cvss'), 'cve': record.get('cve'), 'cwe': record.get('cwe'),
                    'cveStatus': record.get('cveStatus'), 'epss': record.get('epss'),
                    'kev': record.get('kev'), 'exposure': record.get('exposure'),
                    'assetImportance': record.get('assetImportance'),
                    'validation': 'potential' if record.get('cve') else 'unreviewed',
                    'validationRationale': 'Imported advisory match. Not yet reviewed.'
                                           if record.get('cve')
                                           else 'Imported result. Not yet reviewed.',
                    'firstSeen': record['observedAt'], 'lastSeen': record['observedAt'],
                    'origin': 'import',
                }))
                doc['keys'][key] = finding['id']
                ensure_edge(tx, subject['id'], finding['id'], 'associated-with', import_id)
                note('add', 'finding', record['title'], key, 'recorded as unreviewed')
            else:
                before = len(conflicts)
                # Reviewed fields are never overwritten silently by an import.
                changed = merge_field(finding, 'severity',
                                      None if record['severity'] == 'unknown' else record['severity'],
                                      key, finding['title'])
                if record['observedAt'] > finding['lastSeen']:
                    finding['lastSeen'] = record['observedAt']
                    changed = True
                if record['observedAt'] < finding['firstSeen']:
                    finding['firstSeen'] = record['observedAt']
                    changed = True
                if changed:
                    bump(tx, finding)
                if len(conflicts) > before:
                    note('conflict', 'finding', finding['title'], key)
                elif changed:
                    note('update', 'finding', finding['title'], key)
                else:
                    note('unchanged', 'finding', finding['title'], key)
        elif kind == 'evidence':
            subject = subject_of(asset, record)
            target = subject
            relationship = 'describes'
            if record.get('findingKey'):
                target = doc['entities'].get(doc['keys'].get(
                    'fnd|{}|{}'.format(subject['id'], record['findingKey'])))
                relationship = record['relationship']
                if target is None:
                    unsupported.append({
                        'record': 'evidence "{}"'.format(record['title']),
                        'reason': 'refers to finding key "{}" that is not in this artifact or engagement'.format(
                            record['findingKey']),
                    })
                    continue
            data = record['text'].encode('utf-8')
            key = 'evd|{}|{}'.format(sha256(data), target['id'])
            if doc['keys'].get(key):
                note('unchanged', 'evidence', record['title'], key)
                continue
            evidence = store_evidence(
                tx, title=record['title'], filename='{}.txt'.format(record['title']),
                media_type='text/plain', data=data,
                source='Excerpt imported with {} ({})'.format(source_label, tool),
                original_at=record['observedAt'], import_id=import_id,
            )
            doc['keys'][key] = evidence['id']
            ensure_edge(tx, evidence['id'], target['id'], relationship, import_id)
            note('add', 'evidence', record['title'], key)
        else:
            unsupported.append({'record': str(kind), 'reason': 'unsupported record type'})

    for identifier, count in skipped_assets.items():
        unsupported.append({
            'record': '{} record{} for {}'.format(count, '' if count == 1 else 's', identifier),
            'reason': "outside the engagement's permitted assets — skipped",
        })
    items = list(plan.values())
    counts = {'add': 0, 'update': 0, 'unchanged': 0, 'conflict': 0}
    for item in items:
        counts[item['action']] += 1
    return {'plan': items, 'conflicts': conflicts, 'unsupported': unsupported, 'counts': counts}


# --------------------------------------------------------------------------- job lifecycle


def public_job(job):
    """
    Strips the private working fields from an import job.

    Args:
        job (dict): The stored job.

    Returns:
        dict: The client-facing job.
    """
    return {key: value for key, value in job.items() if key not in ('content', 'normalized')}


def _job_of(ctx, engagement_id, import_id):
    """Returns a stored import job, or None."""
    doc = ctx.db['engagements'].get(engagement_id)
    if doc is None:
        return None
    return doc['imports'].get(import_id)


def _update(ctx, engagement_id, import_id, **patch):
    """Applies a patch to a job and publishes the change."""
    job = _job_of(ctx, engagement_id, import_id)
    if job is None:
        return None
    job.update(patch)
    job['updatedAt'] = _now()
    ctx.save()
    ctx.emit(engagement_id, 'import.status', {'import': public_job(job)})
    return job


def _now():
    """Returns the current time."""
    from engage.core import now_iso
    return now_iso()


def _fail(ctx, engagement_id, import_id, code, message):
    """Marks a job failed, clears its working data and records the failure."""
    ctx.stats['imports']['failed'] += 1
    job = _update(ctx, engagement_id, import_id, status='failed', stage='Failed',
                  error={'code': code, 'message': message}, content=None, normalized=None)
    if job is not None:
        doc = ctx.db['engagements'][engagement_id]
        doc['history'].append(history_entry(
            ctx, doc, {'id': job['createdBy'], 'name': job['createdByName']}, 'import.failed',
            'Import of {} failed: {}'.format(job['filename'], message),
            {'outcome': 'failed',
             'details': {'importId': import_id, 'code': code, 'correlationId': job['correlationId']}}))
    return job


def _stage_validate(ctx, engagement_id, import_id, _user):
    """Chooses the importer and rejects binary artifacts."""
    job = _job_of(ctx, engagement_id, import_id)
    if job is None or job['status'] == 'canceled':
        return False
    _update(ctx, engagement_id, import_id, status='processing', stage='Validating artifact', progress=15)
    if '\u0000' in job['content']:
        _fail(ctx, engagement_id, import_id, 'invalid_format',
              'The artifact contains binary data. Result importers accept text formats only.')
        return False
    importer = find_importer(job['importerId']) if job['importerId'] else detect_importer(job['content'])
    if importer is None:
        _fail(ctx, engagement_id, import_id, 'invalid_format',
              'The artifact format was not recognized by any importer. '
              'Choose an importer explicitly or check the file.')
        return False
    _update(ctx, engagement_id, import_id, importerId=importer['id'], importerName=importer['name'],
            limitations=importer['limitations'])
    return True


def _stage_preserve(ctx, engagement_id, import_id, _user):
    """Records the artifact hash and whether it was imported before."""
    job = _job_of(ctx, engagement_id, import_id)
    if job is None or job['status'] != 'processing':
        return False
    digest = sha256(job['content'].encode('utf-8'))
    doc = ctx.db['engagements'][engagement_id]
    _update(ctx, engagement_id, import_id, stage='Preserving original artifact', progress=35,
            artifactHash=digest,
            duplicateOf=doc['importIdentities'].get('{}|{}'.format(job['importerId'], digest)))
    return True


def _stage_normalize(ctx, engagement_id, import_id, _user):
    """Runs the importer."""
    job = _job_of(ctx, engagement_id, import_id)
    if job is None or job['status'] != 'processing':
        return False
    _update(ctx, engagement_id, import_id, stage='Normalizing observations', progress=60)
    try:
        normalized = find_importer(job['importerId'])['parse'](job['content'], job['createdAt'])
        _update(ctx, engagement_id, import_id, normalized=normalized, format=normalized['format'],
                warnings=normalized['warnings'], unsupported=normalized['unsupported'])
    except ImportFormatError as error:
        _fail(ctx, engagement_id, import_id, 'invalid_format', str(error))
        return False
    except Exception as error:  # an importer bug must not corrupt the engagement
        print('[engage] importer error: {}'.format(error))
        _fail(ctx, engagement_id, import_id, 'internal',
              'The importer failed unexpectedly. The engagement was not changed.')
        return False
    return True


def _stage_reconcile(ctx, engagement_id, import_id, user):
    """Previews the change set against a scratch copy."""
    job = _job_of(ctx, engagement_id, import_id)
    if job is None or job['status'] != 'processing':
        return False
    _update(ctx, engagement_id, import_id, stage='Reconciling with engagement', progress=85)
    doc = ctx.db['engagements'][engagement_id]
    result = reconcile(_ScratchTx(doc, user, _now()), job['normalized'], import_id,
                       source_label=job['filename'])
    unsupported = list(job['unsupported']) + result['unsupported']
    ctx.stats['imports']['warnings'] += len(job['warnings']) + len(unsupported)
    _update(ctx, engagement_id, import_id, status='awaiting-review', stage='Ready for review',
            progress=100, plan=result['plan'], conflicts=result['conflicts'],
            counts=result['counts'], unsupported=unsupported, partial=bool(unsupported))
    return True


def _new_job(user, engagement_id, importer_id, filename, content):
    """Builds a queued import job."""
    timestamp = _now()
    return {
        'id': new_id('imp'), 'engagementId': engagement_id, 'importerId': importer_id or '',
        'importerName': (find_importer(importer_id) or {}).get('name', '') if importer_id
                        else 'Detecting format…',
        'filename': filename, 'artifactHash': None, 'byteSize': len(content.encode('utf-8')),
        'status': 'pending', 'stage': 'Queued', 'progress': 0, 'createdAt': timestamp,
        'updatedAt': timestamp, 'createdBy': user['id'], 'createdByName': user['name'],
        'format': None, 'limitations': [], 'warnings': [], 'unsupported': [], 'plan': [],
        'conflicts': [], 'counts': {'add': 0, 'update': 0, 'unchanged': 0, 'conflict': 0},
        'duplicateOf': None, 'partial': False, 'committedRevision': None, 'error': None,
        'correlationId': new_id('cor'), 'content': content, 'normalized': None,
    }


def _validate_upload(ctx, user, engagement_id, body, fixtures):
    """Validates an upload request and returns its normalized input."""
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'import.run', 'import results')
    only_fields(body, ['importerId', 'filename', 'content', 'fixtureId'])
    importer_id = body.get('importerId')
    filename = body.get('filename')
    content = body.get('content')
    if body.get('fixtureId'):
        fixture = next((item for item in fixtures if item['id'] == body['fixtureId']), None)
        if fixture is None:
            raise invalid('Unknown fixture.')
        importer_id = fixture['importerId']
        filename = fixture['filename']
        content = fixture['content']
    if importer_id and find_importer(importer_id) is None:
        raise invalid('Unknown importer.')
    if not isinstance(content, str) or not content:
        raise invalid('The artifact is empty.')
    if len(content.encode('utf-8')) > MAX_ARTIFACT_BYTES:
        raise ApiError(413, 'too_large',
                       'Artifacts are limited to {} MB.'.format(MAX_ARTIFACT_BYTES // 1024 // 1024))
    import re
    name = re.split(r'[\\/]', str(filename or 'artifact'))[-1]
    name = re.sub(r'[^\w.\- ()]', '_', name)[:120] or 'artifact'
    return importer_id, name, content


def _run_stages(ctx, engagement_id, job_id, user, stages):
    """Runs import stages in order, stopping when one returns False."""
    if not stages:
        return
    head, rest = stages[0], stages[1:]

    def step():
        if head(ctx, engagement_id, job_id, user):
            _run_stages(ctx, engagement_id, job_id, user, rest)

    if ctx.latency_ms:
        timer = threading.Timer(ctx.latency_ms / 1000.0, step)
        timer.daemon = True
        ctx._timers.add(timer)
        timer.start()
    else:
        step()


def create_import(ctx, user, engagement_id, body, fixtures=None):
    """
    Starts an asynchronous import and returns the queued job.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        body (dict): `importerId`/`filename`/`content` or `fixtureId`.
        fixtures (list): Known fixtures, for `fixtureId`.

    Returns:
        dict: The public job.
    """
    importer_id, filename, content = _validate_upload(ctx, user, engagement_id, body, fixtures or [])
    job = _new_job(user, engagement_id, importer_id, filename, content)
    ctx.db['engagements'][engagement_id]['imports'][job['id']] = job
    ctx.save()
    ctx.emit(engagement_id, 'import.status', {'import': public_job(job)})
    _run_stages(ctx, engagement_id, job['id'], user,
                (_stage_validate, _stage_preserve, _stage_normalize, _stage_reconcile))
    return public_job(job)


def list_imports(ctx, user, engagement_id):
    """
    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.

    Returns:
        list: Import jobs, newest first.

    Raises:
        ApiError: 403 without `graph.read`.

    An import plan names assets, ports, finding titles and conflicting values, so it is graph
    content, not metadata. A reader who cannot see the graph must not see it either.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to read the graph.')
    jobs = [public_job(job) for job in doc['imports'].values()]
    jobs.sort(key=lambda item: item['createdAt'], reverse=True)
    return jobs


def read_import(ctx, user, engagement_id, import_id):
    """
    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        import_id (str): Import identifier.

    Returns:
        dict: The public job.

    Raises:
        ApiError: 403 without `graph.read`, 404 for an unknown import.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to read the graph.')
    job = doc['imports'].get(import_id)
    if job is None:
        raise not_found()
    return public_job(job)


def _apply_import(ctx, user, engagement_id, import_id, resolutions):
    """Commits a reviewed change set atomically."""
    job = _job_of(ctx, engagement_id, import_id)
    if job is None or job['status'] != 'committing':
        return None
    try:
        doc = ctx.db['engagements'][engagement_id]
        # Dry run first: a repeat import that changes nothing must not create a revision.
        scratch = _ScratchTx(doc, user, _now())
        dry = reconcile(scratch, job['normalized'], import_id, resolutions=resolutions,
                        source_label=job['filename'])
        result = dry
        committed_revision = None
        if scratch.touched:
            def mutator(tx):
                artifact_key = 'evd|{}|import-artifact'.format(job['artifactHash'])
                artifact_id = tx.doc['keys'].get(artifact_key)
                if not artifact_id:
                    extension = job['filename'].rsplit('.', 1)[-1].lower() if '.' in job['filename'] else ''
                    media = 'application/xml' if extension == 'xml' else (
                        'application/json' if extension == 'json' else 'text/plain')
                    artifact = store_evidence(
                        tx, title='Import artifact: {}'.format(job['filename']),
                        filename=job['filename'], media_type=media,
                        data=job['content'].encode('utf-8'),
                        source='Original artifact imported with {}'.format(job['importerName']),
                        import_id=import_id, with_node=False,
                        limitations='Unprocessed tool output. Treat as untrusted data.',
                    )
                    artifact_id = artifact['id']
                    tx.doc['keys'][artifact_key] = artifact_id
                applied = reconcile(tx, job['normalized'], import_id,
                                    artifact_evidence_id=artifact_id, resolutions=resolutions,
                                    source_label=job['filename'])
                tx.doc['importIdentities']['{}|{}'.format(job['importerId'], job['artifactHash'])] = import_id
                summary = 'Imported {}: {} added, {} updated, {} unchanged{}'.format(
                    job['filename'], applied['counts']['add'], applied['counts']['update'],
                    applied['counts']['unchanged'],
                    ', {} kept in conflict'.format(applied['counts']['conflict'])
                    if applied['counts']['conflict'] else '')
                tx.log('import.commit', summary, {'details': {
                    'importId': import_id, 'importer': job['importerId'],
                    'artifactHash': job['artifactHash'], 'correlationId': job['correlationId']}})
                return applied

            result = commit(ctx, engagement_id, user, mutator)
            committed_revision = ctx.db['engagements'][engagement_id]['meta']['revision']
        else:
            identity = '{}|{}'.format(job['importerId'], job['artifactHash'])
            if identity not in doc['importIdentities']:
                doc['importIdentities'][identity] = import_id
        ctx.stats['imports']['ok'] += 1
        return _update(ctx, engagement_id, import_id, status='complete',
                       stage='Committed' if committed_revision else 'No changes — already up to date',
                       progress=100, plan=result['plan'], conflicts=result['conflicts'],
                       counts=result['counts'], committedRevision=committed_revision,
                       content=None, normalized=None)
    except Exception as error:
        print('[engage] import commit failed: {}'.format(error))
        return _fail(ctx, engagement_id, import_id, 'internal',
                     'The change set could not be committed. The engagement is unchanged.')


def commit_import(ctx, user, engagement_id, import_id, body=None):
    """
    Commits a reviewed change set.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        import_id (str): Import identifier.
        body (dict): `resolutions`, mapping conflict ids to `keep` or `incoming`.

    Returns:
        dict: The job, now committing.
    """
    body = body or {}
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'import.run', 'commit imports')
    only_fields(body, ['resolutions'])
    job = doc['imports'].get(import_id)
    if job is None:
        raise not_found()
    if job['status'] != 'awaiting-review':
        raise ApiError(409, 'conflict',
                       'This import is {} and cannot be committed.'.format(job['status']))
    resolutions = {}
    raw = body.get('resolutions')
    if isinstance(raw, dict):
        for key, choice in raw.items():
            if choice in ('incoming', 'keep'):
                resolutions[key] = choice
    _update(ctx, engagement_id, import_id, status='committing', stage='Committing change set', progress=100)
    _apply_import_later(ctx, user, engagement_id, import_id, resolutions)
    return public_job(_job_of(ctx, engagement_id, import_id))


def _apply_import_later(ctx, user, engagement_id, import_id, resolutions):
    """Runs the commit stage after the short latency, or immediately when latency is off."""
    def step():
        _apply_import(ctx, user, engagement_id, import_id, resolutions)

    if ctx.latency_ms:
        timer = threading.Timer(ctx.latency_ms / 1000.0, step)
        timer.daemon = True
        ctx._timers.add(timer)
        timer.start()
    else:
        step()


def cancel_import(ctx, user, engagement_id, import_id):
    """
    Cancels an import that has not committed.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        import_id (str): Import identifier.

    Returns:
        dict: The canceled job.
    """
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'import.run', 'cancel imports')
    job = doc['imports'].get(import_id)
    if job is None:
        raise not_found()
    if job['status'] not in ('pending', 'processing', 'awaiting-review'):
        raise ApiError(409, 'conflict',
                       'This import is {} and can no longer be canceled.'.format(job['status']))
    ctx.stats['imports']['canceled'] += 1
    return public_job(_update(ctx, engagement_id, import_id, status='canceled',
                              stage='Canceled', content=None, normalized=None))


def run_import_sync(ctx, user, engagement_id, importer_id, filename, content,
                    resolutions=None, commit_changes=True):
    """
    Runs every stage inline and commits. Used by the seeder and by tests.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        importer_id (str): Importer identifier, or None to detect.
        filename (str): Artifact filename.
        content (str): Artifact text.
        resolutions (dict): Conflict resolutions.
        commit_changes (bool): Whether to commit or stop at review.

    Returns:
        dict: The finished job.
    """
    validated_id, name, text = _validate_upload(
        ctx, user, engagement_id,
        {'importerId': importer_id, 'filename': filename, 'content': content}, [])
    job = _new_job(user, engagement_id, validated_id, name, text)
    ctx.db['engagements'][engagement_id]['imports'][job['id']] = job
    ok = (_stage_validate(ctx, engagement_id, job['id'], user)
          and _stage_preserve(ctx, engagement_id, job['id'], user)
          and _stage_normalize(ctx, engagement_id, job['id'], user)
          and _stage_reconcile(ctx, engagement_id, job['id'], user))
    if ok and commit_changes:
        _update(ctx, engagement_id, job['id'], status='committing')
        _apply_import(ctx, user, engagement_id, job['id'], resolutions or {})
    return public_job(_job_of(ctx, engagement_id, job['id']))
