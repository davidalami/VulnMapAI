"""Finding lifecycle: manual records, validation decisions, severity edits and remediation.

Validation, remediation, disposition and severity are separate dimensions. A finding is never
"vulnerable"; it carries what was observed, what a reviewer decided, and what is planned.
"""

from __future__ import annotations

import re

from engage.contracts import (
    DISPOSITIONS, RELEVANCE_STATES, REMEDIATION_STATES, SEVERITIES, VALIDATION_STATES,
    VERIFICATION_STATES,
)
from engage.core import (
    bump, can, check_revision, commit, forbidden, get_doc, invalid, iso_date, not_found, one_of,
    only_fields, require_permission, str_field,
)
from engage.graph import create_entity, ensure_edge, refresh_label, related

CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')
CWE_RE = re.compile(r'^CWE-\d{1,5}$')


def _id_list(value, pattern, field):
    """
    Validates a list of CVE or CWE identifiers.

    Args:
        value: Raw input.
        pattern (re.Pattern): Acceptable identifier shape.
        field (str): Field name used in messages.

    Returns:
        list: Deduplicated identifiers, in input order.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise invalid('{} must be a list.'.format(field), {'field': field})
    out = []
    for raw in value:
        identifier = str(raw).strip().upper()
        if not identifier:
            continue
        if not pattern.match(identifier):
            raise invalid('"{}" is not a valid {} identifier.'.format(raw, field), {'field': field})
        if identifier not in out:
            out.append(identifier)
    return out


def blank_finding(fields):
    """
    Creates a finding record with every dimension defaulted.

    Args:
        fields (dict): Kind-specific overrides.

    Returns:
        dict: The finding fields.
    """
    base = {
        'description': '', 'impact': '', 'recommendation': '', 'limitations': '',
        'severity': 'unknown', 'severityRationale': '', 'severitySource': '',
        'cvss': None, 'cve': [], 'cwe': [], 'cveStatus': 'unknown', 'epss': None, 'kev': None,
        'exposure': 'unknown', 'assetImportance': 'unknown',
        'validation': 'unreviewed', 'validationRationale': '',
        'disposition': 'active', 'dispositionDetail': None,
        'remediationStatus': 'open', 'owner': None, 'dueDate': None, 'fixedDate': None,
        'verification': 'unverified',
        'origin': 'manual',
    }
    base.update(fields)
    return base


def derive_remediation(tx, finding):
    """
    Recomputes a finding's remediation summary from its linked remediation records.

    Args:
        tx (Transaction): Open transaction.
        finding (dict): The finding to update.
    """
    remediations = related(tx.doc, finding['id'], 'addressed-by', 'out')
    before = (finding['remediationStatus'], finding['owner'], finding['dueDate'],
              finding['fixedDate'], finding['verification'])
    if not remediations:
        finding['remediationStatus'] = 'open'
        finding['owner'] = None
        finding['dueDate'] = None
        finding['fixedDate'] = None
        finding['verification'] = 'unverified'
    else:
        # The least-advanced linked action is what the finding reports.
        least = min(remediations, key=lambda item: REMEDIATION_STATES.index(item['status']))
        dues = sorted(item['dueDate'] for item in remediations if item.get('dueDate'))
        all_resolved = all(item['status'] == 'resolved' for item in remediations)
        finding['remediationStatus'] = least['status']
        finding['owner'] = next((item['owner'] for item in remediations if item.get('owner')), None)
        finding['dueDate'] = dues[0] if dues else None
        resolved_dates = sorted(item['resolvedAt'] for item in remediations if item.get('resolvedAt'))
        finding['fixedDate'] = (resolved_dates[-1] if resolved_dates else None) if all_resolved else None
        if all(item['verification'] == 'verified-retest' for item in remediations):
            finding['verification'] = 'verified-retest'
        elif any(item['verification'] != 'unverified' for item in remediations):
            finding['verification'] = 'claimed'
        else:
            finding['verification'] = 'unverified'
    after = (finding['remediationStatus'], finding['owner'], finding['dueDate'],
             finding['fixedDate'], finding['verification'])
    if before != after:
        bump(tx, finding)


def _get_entity(doc, entity_id, kind):
    """Resolves an entity of a specific kind or raises a non-disclosing 404."""
    entity = doc['entities'].get(entity_id)
    if entity is None or entity['kind'] != kind:
        raise not_found()
    return entity


def record_finding(ctx, user, engagement_id, body):
    """
    Records a finding against a subject, optionally from an advisory reference.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        body (dict): Finding fields plus `subjectNodeId` and optional `advisoryId`.

    Returns:
        dict: `finding`, `nodeId` and whether it was `created`.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'finding.write', 'record findings')
    only_fields(body, ['subjectNodeId', 'title', 'severity', 'severityRationale', 'description',
                       'impact', 'recommendation', 'limitations', 'cve', 'cwe', 'cveStatus',
                       'exposure', 'advisoryId', 'modulePath'])
    title = str_field(body.get('title'), 'Title', max_length=200, required=True, minimum=5)
    severity = one_of(body.get('severity'), SEVERITIES, 'Severity')
    cve = _id_list(body.get('cve'), CVE_RE, 'CVE')
    cwe = _id_list(body.get('cwe'), CWE_RE, 'CWE')

    def mutator(tx):
        subject_node = tx.doc['nodes'].get(body.get('subjectNodeId'))
        if subject_node is None:
            raise not_found()
        subject = tx.doc['entities'][subject_node['entityId']]
        observation = None
        if subject['kind'] == 'observation':
            observation = subject
            subject = tx.doc['entities'][subject['subjectId']]
        if subject['kind'] not in ('asset', 'service', 'endpoint', 'technology'):
            raise invalid('A finding cannot be recorded against a {}.'.format(subject['kind']))
        advisory = None
        if body.get('advisoryId'):
            advisory = next((item for item in advise_for(tx.doc, subject)
                             if item['id'] == body['advisoryId']), None)
            if advisory is None:
                raise invalid('That advisory reference does not apply to this entity.')
            if advisory['alreadyRecordedFindingId']:
                existing = tx.doc['entities'][advisory['alreadyRecordedFindingId']]
                return {'finding': existing,
                        'nodeId': tx.doc['nodeByEntity'].get(existing['id']), 'created': False}
        # A module candidate is recorded the same way an advisory is: attributed, keyed, and
        # deduplicated, so recording the same module twice returns the first finding.
        module_path = body.get('modulePath')
        if module_path is not None:
            from engage.modules import _index
            known = {row.get('path') for row in _index()}
            if module_path not in known:
                raise invalid('That module is not in the local Metasploit index.',
                              {'field': 'modulePath'})
            recorded = tx.doc['keys'].get('msf|{}|{}'.format(subject['id'], module_path))
            if recorded:
                existing = tx.doc['entities'][recorded]
                return {'finding': existing,
                        'nodeId': tx.doc['nodeByEntity'].get(existing['id']), 'created': False}
        if advisory:
            key = 'fnd|{}|{}'.format(subject['id'], advisory['id'])
        elif module_path:
            key = 'msf|{}|{}'.format(subject['id'], module_path)
        else:
            key = None
        finding = create_entity(tx, 'finding', blank_finding({
            'assetId': subject['id'] if subject['kind'] == 'asset' else subject['assetId'],
            'subjectId': subject['id'],
            'title': title,
            'description': str_field(body.get('description'), 'Description', max_length=5000),
            'impact': str_field(body.get('impact'), 'Impact', max_length=3000),
            'recommendation': str_field(body.get('recommendation'), 'Recommendation', max_length=3000),
            'limitations': str_field(body.get('limitations'), 'Limitations', max_length=3000),
            'severity': severity,
            'severityRationale': str_field(body.get('severityRationale'), 'Severity rationale', max_length=2000),
            'severitySource': 'Attributed to {}'.format(advisory['source']) if advisory
                              else 'Attributed to a Metasploit module reference' if module_path
                              else 'Operator assessment ({})'.format(user['name']),
            'cve': cve, 'cwe': cwe,
            'cveStatus': 'listed' if cve else ('not-applicable' if body.get('cveStatus') == 'not-applicable'
                                               else 'unknown'),
            'exposure': one_of(body.get('exposure', 'unknown'),
                               ('internet-facing', 'internal', 'unknown'), 'Exposure'),
            'validation': 'potential',
            'validationRationale': 'Recorded from an advisory reference by version correlation only. '
                                   'Not confirmed.' if advisory
                                   else 'Recorded from a Metasploit module reference. The module '
                                        'mentions this product; nothing was tested.' if module_path
                                   else 'Recorded manually by the operator. Not yet reviewed.',
            'firstSeen': tx.now, 'lastSeen': tx.now,
            'origin': 'advisory' if (advisory or module_path) else 'manual',
        }))
        if key:
            tx.doc['keys'][key] = finding['id']
        ensure_edge(tx, subject['id'], finding['id'], 'associated-with')
        if observation is not None:
            ensure_edge(tx, finding['id'], observation['id'], 'references')
        tx.log('finding.record', 'Recorded potential finding "{}"'.format(title),
               {'entityId': finding['id'], 'details': {'severity': severity, 'origin': finding['origin']}})
        tx.event('finding.status', {'findingId': finding['id']})
        return {'finding': finding, 'nodeId': tx.doc['nodeByEntity'][finding['id']], 'created': True}

    return commit(ctx, engagement_id, user, mutator)


def update_finding(ctx, user, engagement_id, finding_id, body):
    """
    Edits a finding's narrative and severity. A severity change needs a fresh rationale.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        finding_id (str): Finding identifier.
        body (dict): Editable fields plus `expectedRevision`.

    Returns:
        dict: The updated finding.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'finding.write', 'edit findings')
    only_fields(body, ['title', 'severity', 'severityRationale', 'description', 'impact',
                       'recommendation', 'limitations', 'exposure', 'assetImportance',
                       'expectedRevision'])

    def mutator(tx):
        finding = _get_entity(tx.doc, finding_id, 'finding')
        check_revision(finding, body.get('expectedRevision'), 'This finding')
        changes = []
        if body.get('severity') is not None and body['severity'] != finding['severity']:
            one_of(body['severity'], SEVERITIES, 'Severity')
            rationale = str_field(body.get('severityRationale'), 'Severity rationale',
                                  max_length=2000, required=True, minimum=10)
            changes.append('severity {} → {}'.format(finding['severity'], body['severity']))
            finding['severity'] = body['severity']
            finding['severityRationale'] = rationale
            finding['severitySource'] = 'Operator assessment ({})'.format(user['name'])
        elif body.get('severityRationale') is not None:
            finding['severityRationale'] = str_field(body.get('severityRationale'),
                                                     'Severity rationale', max_length=2000)
        for field, limit in (('title', 200), ('description', 5000), ('impact', 3000),
                             ('recommendation', 3000), ('limitations', 3000)):
            if body.get(field) is None:
                continue
            value = str_field(body[field], field, max_length=limit, required=field == 'title')
            if value != finding[field]:
                finding[field] = value
                changes.append(field)
        if body.get('exposure') is not None:
            finding['exposure'] = one_of(body['exposure'],
                                         ('internet-facing', 'internal', 'unknown'), 'Exposure')
        if body.get('assetImportance') is not None:
            finding['assetImportance'] = one_of(body['assetImportance'],
                                                ('high', 'medium', 'low', 'unknown'), 'Asset importance')
        bump(tx, finding)
        refresh_label(tx, finding)
        tx.log('finding.edit', 'Edited finding "{}"{}'.format(
            finding['title'], ': {}'.format(', '.join(changes)) if changes else ''),
            {'entityId': finding['id']})
        tx.event('finding.status', {'findingId': finding['id']})
        return finding

    return commit(ctx, engagement_id, user, mutator)


def review_finding(ctx, user, engagement_id, finding_id, body):
    """
    Records a validation decision.

    Confirming a finding needs supporting evidence, or a reviewer's explicit decision. Version
    correlation alone is not enough, which is what keeps an advisory match from becoming a
    confirmed vulnerability.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        finding_id (str): Finding identifier.
        body (dict): `validation`, `disposition`, `rationale`, `expectedRevision`.

    Returns:
        dict: The updated finding.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'finding.review', 'record validation decisions')
    only_fields(body, ['validation', 'disposition', 'rationale', 'dispositionDetail', 'expectedRevision'])
    validation = one_of(body.get('validation'), VALIDATION_STATES, 'Validation status')
    disposition = one_of(body.get('disposition', 'active'), DISPOSITIONS, 'Disposition')
    rationale = str_field(body.get('rationale'), 'Rationale', max_length=3000, required=True)
    if len(rationale) < 10:
        raise invalid('Give a rationale of at least 10 characters for the decision.',
                      {'field': 'rationale'})

    def mutator(tx):
        finding = _get_entity(tx.doc, finding_id, 'finding')
        check_revision(finding, body.get('expectedRevision'), 'This finding')
        supporting = related(tx.doc, finding['id'], 'supports', 'in')
        if validation == 'confirmed' and not supporting and not can(user, 'finding.confirm-by-decision'):
            raise invalid(
                'Confirmation needs at least one supporting evidence item linked to the finding, '
                'or an explicit reviewer decision. Version correlation alone is not sufficient.',
                {'field': 'validation'})
        detail = None
        if disposition == 'accepted-risk':
            raw = body.get('dispositionDetail') or {}
            if not isinstance(raw, dict):
                raise invalid('dispositionDetail must be an object.')
            detail = {
                'owner': str_field(raw.get('owner'), 'Risk owner', max_length=120, required=True),
                'approver': str_field(raw.get('approver'), 'Approver', max_length=120, required=True),
                'expiry': iso_date(raw.get('expiry'), 'Expiry'),
                'compensatingControls': str_field(raw.get('compensatingControls'),
                                                  'Compensating controls', max_length=2000),
            }
        before = '{}/{}'.format(finding['validation'], finding['disposition'])
        finding['validation'] = validation
        finding['validationRationale'] = rationale
        finding['disposition'] = disposition
        finding['dispositionDetail'] = detail
        bump(tx, finding)
        tx.log('finding.review',
               'Validation decision on "{}": {} → {}/{}'.format(
                   finding['title'], before, validation, disposition),
               {'entityId': finding['id'],
                'details': {'validation': validation, 'disposition': disposition,
                            'rationale': rationale,
                            'supportingEvidence': [item['id'] for item in supporting],
                            'decidedByRole': user['role']}})
        tx.event('finding.status', {'findingId': finding['id']})
        return finding

    return commit(ctx, engagement_id, user, mutator)


def assign_remediation(ctx, user, engagement_id, finding_id, body):
    """
    Creates a remediation action for a finding.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        finding_id (str): Finding identifier.
        body (dict): `recommendation`, `owner`, `dueDate`.

    Returns:
        dict: `remediation` and its `nodeId`.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'remediation.write', 'assign remediation')
    only_fields(body, ['recommendation', 'owner', 'dueDate'])
    recommendation = str_field(body.get('recommendation'), 'Recommendation',
                               max_length=3000, required=True, minimum=5)
    owner = str_field(body.get('owner'), 'Owner', max_length=120) or None
    due_date = iso_date(body.get('dueDate'), 'Due date')

    def mutator(tx):
        finding = _get_entity(tx.doc, finding_id, 'finding')
        remediation = create_entity(tx, 'remediation', {
            'recommendation': recommendation, 'owner': owner, 'dueDate': due_date,
            'status': 'assigned' if owner else 'open',
            'resolvedAt': None, 'outcome': '', 'verification': 'unverified',
        })
        ensure_edge(tx, finding['id'], remediation['id'], 'addressed-by')
        derive_remediation(tx, finding)
        tx.log('remediation.assign', 'Assigned remediation for "{}"{}'.format(
            finding['title'], ' to {}'.format(owner) if owner else ''), {'entityId': finding['id']})
        tx.log('remediation.create', 'Remediation record created', {'entityId': remediation['id']})
        tx.event('finding.status', {'findingId': finding['id']})
        return {'remediation': remediation, 'nodeId': tx.doc['nodeByEntity'][remediation['id']]}

    return commit(ctx, engagement_id, user, mutator)


def update_remediation(ctx, user, engagement_id, remediation_id, body):
    """
    Updates a remediation action and re-derives the findings it addresses.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        remediation_id (str): Remediation identifier.
        body (dict): Editable fields plus `expectedRevision`.

    Returns:
        dict: The updated remediation.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'remediation.write', 'update remediation')
    only_fields(body, ['recommendation', 'owner', 'dueDate', 'status', 'outcome',
                       'verification', 'expectedRevision'])

    def mutator(tx):
        remediation = _get_entity(tx.doc, remediation_id, 'remediation')
        check_revision(remediation, body.get('expectedRevision'), 'This remediation record')
        changes = []
        if body.get('recommendation') is not None:
            remediation['recommendation'] = str_field(body['recommendation'], 'Recommendation',
                                                      max_length=3000, required=True)
        if body.get('owner') is not None:
            owner = str_field(body['owner'], 'Owner', max_length=120) or None
            if owner != remediation['owner']:
                changes.append('owner → {}'.format(owner or 'unassigned'))
            remediation['owner'] = owner
        # A due date can be cleared, so presence decides whether this is an update: `null` means
        # "remove the deadline", and only an absent key means "leave it alone". Testing the value
        # for None conflated the two and silently kept the old date.
        if 'dueDate' in body:
            due = iso_date(body['dueDate'], 'Due date')
            if due != remediation['dueDate']:
                changes.append('due date → {}'.format(due[:10] if due else 'none'))
            remediation['dueDate'] = due
        if body.get('outcome') is not None:
            remediation['outcome'] = str_field(body['outcome'], 'Outcome', max_length=3000)
        if body.get('verification') is not None:
            remediation['verification'] = one_of(body['verification'], VERIFICATION_STATES, 'Verification')
        if body.get('status') is not None and body['status'] != remediation['status']:
            one_of(body['status'], REMEDIATION_STATES, 'Status')
            if body['status'] == 'resolved':
                if not remediation['outcome']:
                    raise invalid('Record the outcome before marking remediation resolved.',
                                  {'field': 'outcome'})
                remediation['resolvedAt'] = tx.now
                if remediation['verification'] == 'unverified':
                    remediation['verification'] = 'claimed'
            else:
                remediation['resolvedAt'] = None
            changes.append('status {} → {}'.format(remediation['status'], body['status']))
            remediation['status'] = body['status']
        if (remediation['verification'] == 'verified-retest'
                and not related(tx.doc, remediation['id'], 'verified-by', 'out')):
            raise invalid(
                'Link verification evidence before recording a verified retest. '
                'A claimed fix and a verified retest are different outcomes.',
                {'field': 'verification'})
        bump(tx, remediation)
        refresh_label(tx, remediation)
        for finding in related(tx.doc, remediation['id'], 'addressed-by', 'in'):
            derive_remediation(tx, finding)
            tx.event('finding.status', {'findingId': finding['id']})
        tx.log('remediation.update', 'Updated remediation{}'.format(
            ': {}'.format(', '.join(changes)) if changes else ''), {'entityId': remediation['id']})
        return remediation

    return commit(ctx, engagement_id, user, mutator)


def update_observation(ctx, user, engagement_id, observation_id, body):
    """
    Marks an observation relevant or not. The recorded source value stays immutable.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        observation_id (str): Observation identifier.
        body (dict): `relevance` and `expectedRevision`.

    Returns:
        dict: The updated observation.
    """
    doc0 = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc0, 'note.write', 'mark observation relevance')
    only_fields(body, ['relevance', 'expectedRevision'])
    relevance = one_of(body.get('relevance'), RELEVANCE_STATES, 'Relevance')

    def mutator(tx):
        observation = _get_entity(tx.doc, observation_id, 'observation')
        check_revision(observation, body.get('expectedRevision'), 'This observation')
        observation['relevance'] = relevance
        bump(tx, observation)
        tx.log('observation.relevance', 'Marked observation "{}" as {}'.format(
            observation['title'], relevance), {'entityId': observation['id']})
        return observation

    return commit(ctx, engagement_id, user, mutator)


# --------------------------------------------------------------------------- advisories


def advise_for(doc, entity):
    """
    Lists advisory references that name-match a technology or a service's product.

    A match is an attributed reference, not evidence that the asset is affected.

    Args:
        doc (dict): Engagement document.
        entity (dict): The entity to match.

    Returns:
        list: Advisory references.
    """
    name = ''
    version = None
    if entity['kind'] == 'technology':
        name = entity['name']
        version = entity.get('version')
    elif entity['kind'] == 'service':
        name = entity.get('product') or ''
        version = entity.get('version')
    else:
        return []
    lowered = name.lower()
    if not lowered:
        return []
    return [
        {
            'id': advisory['id'], 'title': advisory['title'], 'summary': advisory['summary'],
            'attributedSeverity': advisory['attributedSeverity'], 'cve': list(advisory['cve']),
            'cwe': list(advisory['cwe']), 'source': ADVISORY_SOURCE, 'published': advisory['published'],
            'appliesTo': '{} {} (name match; version applicability not evaluated)'.format(name, version)
                         if version else '{} (version not observed)'.format(name),
            'alreadyRecordedFindingId': doc['keys'].get('fnd|{}|{}'.format(entity['id'], advisory['id'])),
        }
        for advisory in ADVISORY_FEED if advisory['match'] in lowered
    ]


def list_advisories(ctx, user, engagement_id, node_id):
    """
    Lists advisory references for one node.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        node_id (str): Node identifier.

    Returns:
        dict: `source`, `note` and `references`.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to read the graph.')
    node = doc['nodes'].get(node_id)
    if node is None:
        raise not_found()
    return {
        'source': ADVISORY_SOURCE,
        'note': 'References are matched by product name only. A match is an attributed reference, '
                'not evidence that the asset is vulnerable.',
        'references': advise_for(doc, doc['entities'][node['entityId']]),
    }


# Synthetic advisory references. The identifiers use the year 2099 so they cannot be mistaken
# for real CVE records. Read-oriented enrichment only.
ADVISORY_SOURCE = 'Synthetic advisory feed (mock data — not a real advisory source)'

ADVISORY_FEED = (
    {'id': 'SYN-ADV-2099-0001', 'match': 'nginx',
     'title': 'HTTP/2 request handling resource exhaustion in example web server builds',
     'summary': 'Synthetic advisory: certain builds may consume excessive resources when handling crafted HTTP/2 streams.',
     'attributedSeverity': 'high', 'cve': ('CVE-2099-10001',), 'cwe': ('CWE-400',), 'published': '2026-03-18'},
    {'id': 'SYN-ADV-2099-0002', 'match': 'nginx',
     'title': 'Information exposure through default error pages',
     'summary': 'Synthetic advisory: default error pages disclose the component version.',
     'attributedSeverity': 'low', 'cve': (), 'cwe': ('CWE-200',), 'published': '2025-11-02'},
    {'id': 'SYN-ADV-2099-0003', 'match': 'openssh',
     'title': 'Pre-authentication timing discrepancy in example SSH server builds',
     'summary': 'Synthetic advisory: a timing difference may allow account enumeration in specific configurations.',
     'attributedSeverity': 'medium', 'cve': ('CVE-2099-10002',), 'cwe': ('CWE-208',), 'published': '2026-01-27'},
    {'id': 'SYN-ADV-2099-0004', 'match': 'tomcat',
     'title': 'End-of-life application server branch no longer receives fixes',
     'summary': 'Synthetic advisory: the observed branch is outside vendor maintenance.',
     'attributedSeverity': 'high', 'cve': (), 'cwe': ('CWE-1104',), 'published': '2026-02-09'},
    {'id': 'SYN-ADV-2099-0005', 'match': 'postgresql',
     'title': 'Privilege handling flaw in example database extension loading',
     'summary': 'Synthetic advisory: affects installations that allow untrusted extension creation.',
     'attributedSeverity': 'medium', 'cve': ('CVE-2099-10003',), 'cwe': ('CWE-269',), 'published': '2026-05-11'},
)
