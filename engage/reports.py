"""Findings reports: immutable snapshot, deterministic summary, draft → review → publish.

The snapshot copies every fact it reports, so later edits to findings or evidence cannot change
a generated or published report. A refresh is always a new version; an existing version is
never rewritten.
"""

from __future__ import annotations

import json
import re
import threading

from engage.contracts import (
    FORMAT_VERSION, REMEDIATION_STATES, SEVERITIES, VALIDATION_STATES,
)
from engage.core import (
    ApiError, can, canonical_json, check_revision, get_doc, history_entry, invalid, new_id,
    not_found, only_fields, require_permission, sha256, str_field,
)
from engage.evidence import is_text_type
from engage.graph import related
from engage.report_model import MODEL_VERSION, compute_security_summary

RENDERER_VERSION = 'findings-report-renderer/1.0.0'

EXCERPT_CHARS = 1500


def _section(section_type, title, optional_by=None):
    """Builds one declarative report section."""
    item = {'type': section_type, 'title': title}
    if optional_by:
        item['optionalBy'] = optional_by
    return item


TEMPLATES = (
    {
        'id': 'technical-assessment', 'version': '1.0.0',
        'name': 'Technical Vulnerability Assessment', 'audience': 'Technical security team',
        'description': 'Scope, method, coverage, asset inventory, findings with evidence, fixes and limitations.',
        'requiresSingleFinding': False, 'outputs': ['html', 'pdf', 'json', 'csv'],
        'sections': [
            _section('summary', 'Summary'), _section('narrative', 'Reviewed narrative'),
            _section('scope-coverage', 'Scope and assessment coverage'),
            _section('methodology', 'Method'), _section('severity-distribution', 'Findings by severity'),
            _section('validation-distribution', 'Validation status'),
            _section('remediation-metrics', 'Remediation status'),
            _section('baseline-comparison', 'Change since baseline'), _section('top-risks', 'Top open risks'),
            _section('asset-inventory', 'Asset inventory', 'inventory'),
            _section('graph-snapshot', 'Graph snapshot', 'graph'),
            _section('finding-details', 'Findings'),
            _section('remediation-groups', 'Remediation actions', 'remediation'),
            _section('evidence-appendix', 'Evidence appendix', 'evidenceAppendix'),
            _section('limitations', 'Limitations'), _section('sources', 'Sources'),
        ],
    },
    {
        'id': 'remediation-plan', 'version': '1.0.0',
        'name': 'Remediation Plan', 'audience': 'Engineers and IT owners',
        'description': 'Corrective actions grouped by owner, with affected assets and findings, due dates and verification.',
        'requiresSingleFinding': False, 'outputs': ['html', 'pdf', 'json', 'csv'],
        'sections': [
            _section('summary', 'Summary'), _section('narrative', 'Reviewed narrative'),
            _section('remediation-metrics', 'Remediation status'),
            _section('remediation-groups', 'Remediation actions by owner'),
            _section('finding-details', 'Affected findings'),
            _section('scope-coverage', 'Scope and assessment coverage'),
            _section('limitations', 'Limitations'), _section('sources', 'Sources'),
        ],
    },
    {
        'id': 'executive-summary', 'version': '1.0.0',
        'name': 'Executive Posture Summary', 'audience': 'CISO / leadership',
        'description': 'Risk posture, major risks, coverage, outstanding high and critical items, and decisions needed.',
        'requiresSingleFinding': False, 'outputs': ['html', 'pdf', 'json'],
        'sections': [
            _section('summary', 'Posture summary'),
            _section('narrative', 'Reviewed narrative and decisions needed'),
            _section('severity-distribution', 'Findings by severity'),
            _section('remediation-metrics', 'Remediation status'),
            _section('top-risks', 'Major open risks'),
            _section('baseline-comparison', 'Change since baseline'),
            _section('scope-coverage', 'Scope and assessment coverage'),
            _section('limitations', 'Limitations'),
        ],
    },
    {
        'id': 'single-finding', 'version': '1.0.0',
        'name': 'Single Finding / Disclosure', 'audience': 'Triage or product security',
        'description': 'One finding with severity rationale, evidence, impact, recommendation, status and limitations.',
        'requiresSingleFinding': True, 'outputs': ['html', 'pdf', 'json'],
        'sections': [
            _section('finding-details', 'Finding'), _section('narrative', 'Reviewed narrative'),
            _section('evidence-appendix', 'Evidence', 'evidenceAppendix'),
            _section('remediation-groups', 'Remediation', 'remediation'),
            _section('limitations', 'Limitations'), _section('sources', 'Sources'),
        ],
    },
    {
        'id': 'assessment-report', 'version': '1.0.0',
        'name': 'Penetration Test / Assessment Report', 'audience': 'Authorized client and reviewers',
        'description': 'Scope, approved method summary, observed and validated findings, evidence-backed impact, '
                       'recommendations, retest and limitations.',
        'requiresSingleFinding': False, 'outputs': ['html', 'pdf', 'json', 'csv'],
        'sections': [
            _section('summary', 'Summary'), _section('narrative', 'Reviewed narrative'),
            _section('scope-coverage', 'Scope and assessment coverage'),
            _section('methodology', 'Approved method summary'),
            _section('severity-distribution', 'Findings by severity'),
            _section('validation-distribution', 'Observed and validated findings'),
            _section('top-risks', 'Top open risks'),
            _section('asset-inventory', 'Asset inventory', 'inventory'),
            _section('graph-snapshot', 'Graph snapshot', 'graph'),
            _section('finding-details', 'Findings'),
            _section('remediation-groups', 'Recommendations and retest', 'remediation'),
            _section('remediation-metrics', 'Remediation and retest status'),
            _section('evidence-appendix', 'Evidence appendix', 'evidenceAppendix'),
            _section('limitations', 'Limitations'), _section('sources', 'Sources'),
        ],
    },
)


def public_report(record, with_snapshot=False):
    """
    Strips the private working fields from a report record.

    Args:
        record (dict): Stored report.
        with_snapshot (bool): Whether to include the frozen snapshot.

    Returns:
        dict: The client-facing record.
    """
    public = {key: value for key, value in record.items()
              if key not in ('snapshot', 'graphView', 'options', 'idempotencyKey')}
    if with_snapshot:
        public['snapshot'] = record.get('snapshot')
    return public


def _subset(value, allowed, field):
    """Validates a non-empty subset of a closed vocabulary."""
    if not isinstance(value, list):
        raise invalid('{} must be a list.'.format(field), {'field': field})
    out = [item for item in allowed if item in value]
    if not out:
        raise invalid('Select at least one {} value. A report cannot silently exclude everything.'.format(field),
                      {'field': field})
    return out


def validate_options(doc, raw):
    """
    Validates report options against the closed template catalog.

    Args:
        doc (dict): Engagement document.
        raw (dict): Requested options.

    Returns:
        tuple: `(template, options)`.
    """
    if not isinstance(raw, dict):
        raise invalid('Report options are required.')
    only_fields(raw, ['templateId', 'title', 'audience', 'brief', 'scope', 'severities', 'validation',
                      'remediation', 'include', 'redaction', 'baselineReportId'])
    template = next((item for item in TEMPLATES if item['id'] == raw.get('templateId')), None)
    if template is None:
        raise invalid('Choose one of the predefined report templates.', {'field': 'templateId'})
    scope = raw.get('scope') if isinstance(raw.get('scope'), dict) else {'mode': 'all'}
    mode = 'selected' if scope.get('mode') == 'selected' else 'all'

    def of_kind(ids, kind):
        if not isinstance(ids, list):
            return []
        return [item for item in ids
                if isinstance(item, str) and doc['entities'].get(item, {}).get('kind') == kind]

    asset_ids = of_kind(scope.get('assetIds'), 'asset') if mode == 'selected' else []
    finding_ids = of_kind(scope.get('findingIds'), 'finding') if mode == 'selected' else []
    if mode == 'selected' and not asset_ids and not finding_ids:
        raise invalid('Select at least one asset or finding, or include the entire engagement.',
                      {'field': 'scope'})
    if template['requiresSingleFinding'] and not (mode == 'selected' and len(finding_ids) == 1
                                                  and not asset_ids):
        raise invalid('This template reports exactly one finding. Select a single finding as the scope.',
                      {'field': 'scope'})
    baseline_report_id = None
    if raw.get('baselineReportId'):
        baseline = doc['reports'].get(raw['baselineReportId'])
        if baseline is None or baseline['status'] != 'published':
            raise invalid('The baseline must be a published report of this engagement.',
                          {'field': 'baselineReportId'})
        baseline_report_id = baseline['id']
    include = raw.get('include') if isinstance(raw.get('include'), dict) else {}
    options = {
        'templateId': template['id'],
        'title': str_field(raw.get('title'), 'Title', max_length=200, required=True, minimum=3),
        'audience': str_field(raw.get('audience'), 'Audience', max_length=200) or template['audience'],
        'brief': str_field(raw.get('brief'), 'Narrative brief', max_length=2000),
        'scope': {'mode': mode, 'assetIds': asset_ids, 'findingIds': finding_ids},
        'severities': _subset(raw.get('severities', list(SEVERITIES)), SEVERITIES, 'severity'),
        'validation': _subset(raw.get('validation', list(VALIDATION_STATES)), VALIDATION_STATES,
                              'validation status'),
        'remediation': _subset(raw.get('remediation', list(REMEDIATION_STATES)), REMEDIATION_STATES,
                               'remediation status'),
        'include': {
            'graph': include.get('graph') is not False,
            'evidenceAppendix': include.get('evidenceAppendix') is not False,
            'inventory': include.get('inventory') is not False,
            'remediation': include.get('remediation') is not False,
        },
        # Server policy: originals that are not approved are never placed in a report.
        'redaction': 'metadata-only' if raw.get('redaction') == 'metadata-only'
                     else 'approved-derivatives-only',
        'baselineReportId': baseline_report_id,
    }
    return template, options


def _evidence_reference(doc, evidence, options, finding_ids):
    """Builds one evidence reference, withholding anything that is not releasable."""
    artifact = doc['artifacts'].get(evidence['id'])
    base = {
        'id': evidence['id'], 'title': evidence['title'], 'mediaType': evidence['mediaType'],
        'byteSize': evidence['byteSize'], 'contentHash': evidence['contentHash'],
        'source': evidence['source'], 'importedAt': evidence['importedAt'],
        'reviewState': evidence['reviewState'], 'redactionState': evidence['redaction']['state'],
        'representation': None, 'representationHash': None, 'excerpt': None,
        'withheldReason': None, 'findingIds': finding_ids,
    }

    def withhold(reason):
        item = dict(base)
        item['withheldReason'] = reason
        return item

    if options['redaction'] == 'metadata-only':
        return withhold('Report option: evidence metadata only.')
    if evidence['reviewState'] != 'approved':
        return withhold('Restricted by a reviewer.' if evidence['reviewState'] == 'restricted'
                        else 'Not yet approved for release by a reviewer.')
    if evidence['redaction']['state'] == 'required':
        return withhold('Redaction required; no redacted derivative exists yet.')
    if not evidence.get('available') or artifact is None:
        return withhold('Artifact bytes unavailable from the artifact store.')
    if not is_text_type(evidence['mediaType']):
        return withhold('Non-text artifact; referenced by hash only.')
    redacted = evidence['redaction']['state'] == 'redacted'
    text = artifact['derivative'] if redacted else artifact['original']
    item = dict(base)
    item['representation'] = 'redacted-derivative' if redacted else 'original'
    item['representationHash'] = evidence['redaction']['derivativeHash'] if redacted else evidence['contentHash']
    if len(text) > EXCERPT_CHARS:
        item['excerpt'] = '{}\n… [excerpt truncated; {} more characters]'.format(
            text[:EXCERPT_CHARS], len(text) - EXCERPT_CHARS)
    else:
        item['excerpt'] = text
    return item


def affected_label(doc, finding):
    """
    Describes what a finding is recorded against.

    Args:
        doc (dict): Engagement document.
        finding (dict): Finding entity.

    Returns:
        str: A label such as `10.0.0.5 · 80/tcp`.
    """
    asset = doc['entities'].get(finding['assetId'])
    subject = doc['entities'].get(finding['subjectId'])
    if subject is None or subject['kind'] == 'asset':
        return asset['identifier'] if asset else 'unknown asset'
    parts = [asset['identifier'] if asset else 'unknown asset']
    if subject['kind'] == 'service':
        parts.append('{}/{}'.format(subject['port'], subject['transport']))
    elif subject['kind'] == 'endpoint':
        service = doc['entities'].get(subject['serviceId'])
        if service:
            parts.append('{}/{}'.format(service['port'], service['transport']))
        parts.append('{} {}'.format(subject['method'], subject['path']))
    elif subject['kind'] == 'technology':
        parts.append('{} {}'.format(subject['name'], subject['version']) if subject.get('version')
                     else subject['name'])
    return ' · '.join(parts)


def build_snapshot(doc, user, options, template, report_id, graph_view=None, now=None,
                   idempotency_key=None, correlation_id=None):
    """
    Builds the immutable snapshot from a committed engagement document.

    Args:
        doc (dict): Engagement document.
        user (dict): Author.
        options (dict): Validated report options.
        template (dict): The chosen template.
        report_id (str): Report identifier.
        graph_view (dict): The operator's current layout, for the optional snapshot.
        now (str): Reference time.
        idempotency_key (str): The request key, when supplied.
        correlation_id (str): Trace identifier.

    Returns:
        dict: The snapshot.
    """
    from engage.core import now_iso
    now = now or now_iso()
    entities = list(doc['entities'].values())
    all_assets = [item for item in entities if item['kind'] == 'asset']
    all_findings = [item for item in entities if item['kind'] == 'finding']

    # 1. Scope. Graph filters never reach this function; only explicit report options do.
    scoped_findings = all_findings
    scoped_assets = all_assets
    if options['scope']['mode'] == 'selected':
        asset_set = set(options['scope']['assetIds'])
        finding_set = set(options['scope']['findingIds'])
        scoped_findings = [item for item in all_findings
                           if item['assetId'] in asset_set or item['id'] in finding_set]
        for item in scoped_findings:
            asset_set.add(item['assetId'])
        scoped_assets = [item for item in all_assets if item['id'] in asset_set]
    exclusions = []

    def exclude(what, count, reason):
        if count > 0:
            exclusions.append({'what': what, 'count': count, 'reason': reason})

    exclude('Assets', len(all_assets) - len(scoped_assets), 'Outside the selected report scope.')
    exclude('Findings', len(all_findings) - len(scoped_findings), 'Outside the selected report scope.')

    # 2. Explicit filters, each reported as an exclusion.
    by_severity = [item for item in scoped_findings if item['severity'] in options['severities']]
    exclude('Findings', len(scoped_findings) - len(by_severity),
            'Severity not included ({}).'.format(
                ', '.join(key for key in SEVERITIES if key not in options['severities'])))
    by_validation = [item for item in by_severity if item['validation'] in options['validation']]
    exclude('Findings', len(by_severity) - len(by_validation),
            'Validation status not included ({}).'.format(
                ', '.join(key for key in VALIDATION_STATES if key not in options['validation'])))
    included = [item for item in by_validation if item['remediationStatus'] in options['remediation']]
    exclude('Findings', len(by_validation) - len(included),
            'Remediation status not included ({}).'.format(
                ', '.join(key for key in REMEDIATION_STATES if key not in options['remediation'])))
    included.sort(key=lambda item: (SEVERITIES.index(item['severity'])
                                    if item['severity'] in SEVERITIES else len(SEVERITIES),
                                    item['title']))

    # 3. Findings, with the evidence and remediation they reference.
    evidence_use = {}
    remediation_use = {}

    def use_evidence(evidence, finding_id):
        entry = evidence_use.setdefault(evidence['id'], {'evidence': evidence, 'findingIds': []})
        if finding_id and finding_id not in entry['findingIds']:
            entry['findingIds'].append(finding_id)

    findings = []
    for finding in included:
        supporting = related(doc, finding['id'], 'supports', 'in')
        contradicting = related(doc, finding['id'], 'contradicts', 'in')
        remediations = related(doc, finding['id'], 'addressed-by', 'out')
        for evidence in supporting + contradicting:
            use_evidence(evidence, finding['id'])
        for remediation in remediations:
            entry = remediation_use.setdefault(remediation['id'],
                                               {'remediation': remediation, 'findingIds': []})
            entry['findingIds'].append(finding['id'])
            for evidence in related(doc, remediation['id'], 'verified-by', 'out'):
                use_evidence(evidence, finding['id'])
        decisions = []
        for item in doc['history']:
            if (item.get('entityId') == finding['id'] and item.get('outcome') == 'ok'
                    and item.get('action') in ('finding.review', 'finding.edit', 'finding.record',
                                               'remediation.assign')):
                rationale = (item.get('details') or {}).get('rationale')
                decisions.append({
                    'at': item['at'], 'actorName': item['actorName'],
                    'summary': '{} — {}'.format(item['summary'], rationale) if rationale else item['summary'],
                })
        asset = doc['entities'].get(finding['assetId'])
        findings.append({
            'id': finding['id'], 'title': finding['title'], 'description': finding['description'],
            'impact': finding['impact'], 'recommendation': finding['recommendation'],
            'limitations': finding['limitations'], 'severity': finding['severity'],
            'severityRationale': finding['severityRationale'],
            'severitySource': finding['severitySource'], 'cvss': finding.get('cvss'),
            'cve': list(finding.get('cve') or []), 'cwe': list(finding.get('cwe') or []),
            'cveStatus': finding['cveStatus'], 'epss': finding.get('epss'), 'kev': finding.get('kev'),
            'exposure': finding['exposure'], 'assetImportance': finding['assetImportance'],
            'validation': finding['validation'], 'validationRationale': finding['validationRationale'],
            'disposition': finding['disposition'],
            'dispositionDetail': finding.get('dispositionDetail'),
            'remediationStatus': finding['remediationStatus'], 'owner': finding.get('owner'),
            'dueDate': finding.get('dueDate'), 'fixedDate': finding.get('fixedDate'),
            'verification': finding['verification'], 'firstSeen': finding['firstSeen'],
            'lastSeen': finding['lastSeen'], 'assetId': finding['assetId'],
            'assetIdentifier': asset['identifier'] if asset else '',
            'affected': affected_label(doc, finding),
            'evidenceIds': [item['id'] for item in supporting],
            'contradictingEvidenceIds': [item['id'] for item in contradicting],
            'remediationIds': [item['id'] for item in remediations],
            'entityRevision': finding['revision'], 'decisions': decisions,
        })

    if options['include']['evidenceAppendix'] or template['requiresSingleFinding']:
        evidence_references = [_evidence_reference(doc, entry['evidence'], options, entry['findingIds'])
                               for entry in evidence_use.values()]
    else:
        evidence_references = []
        for entry in evidence_use.values():
            item = _evidence_reference(doc, entry['evidence'],
                                       {'redaction': 'metadata-only'}, entry['findingIds'])
            item['withheldReason'] = 'Evidence appendix not included in this report.'
            evidence_references.append(item)
    exclude('Evidence excerpts', sum(1 for item in evidence_references if item['excerpt'] is None),
            'Withheld by redaction or review policy; referenced by title and hash only.')

    remediation_actions = []
    for entry in remediation_use.values():
        remediation = entry['remediation']
        remediation_actions.append({
            'id': remediation['id'], 'recommendation': remediation['recommendation'],
            'owner': remediation.get('owner'), 'dueDate': remediation.get('dueDate'),
            'status': remediation['status'], 'resolvedAt': remediation.get('resolvedAt'),
            'outcome': remediation['outcome'], 'verification': remediation['verification'],
            'findingIds': entry['findingIds'],
            'verificationEvidenceIds': [item['id'] for item in
                                        related(doc, remediation['id'], 'verified-by', 'out')],
        })

    # 4. Inventory and coverage.
    included_finding_ids = {item['id'] for item in findings}
    assets = []
    for asset in scoped_assets:
        own = [item for item in entities if item.get('assetId') == asset['id']]
        services = [item for item in own if item['kind'] == 'service']
        services.sort(key=lambda item: item['port'])
        assets.append({
            'id': asset['id'], 'identifier': asset['identifier'],
            'identifierType': asset['identifierType'], 'displayName': asset['displayName'],
            'scopeEntry': asset.get('scopeEntry'),
            'services': [{'id': item['id'], 'transport': item['transport'], 'port': item['port'],
                          'name': item.get('name'), 'product': item.get('product'),
                          'version': item.get('version'), 'confidence': item['confidence']}
                         for item in services],
            'technologies': [{'id': item['id'], 'name': item['name'], 'version': item.get('version'),
                              'confidence': item['confidence']}
                             for item in own if item['kind'] == 'technology'],
            'endpointCount': sum(1 for item in own if item['kind'] == 'endpoint'),
            'observationCount': sum(1 for item in own if item['kind'] == 'observation'),
            'findingIds': [item['id'] for item in own
                           if item['kind'] == 'finding' and item['id'] in included_finding_ids],
            'lastObservedAt': asset.get('lastObservedAt'),
        })
    assets.sort(key=_natural_asset_key)
    unobserved = [item['identifier'] for item in assets
                  if item['observationCount'] == 0 and not item['services']]
    committed_imports = [item for item in doc['imports'].values()
                         if item['status'] == 'complete' and item.get('committedRevision')]
    assessment_coverage = {
        'scopeEntries': list(doc['meta']['scope']),
        'assetsInEngagement': len(all_assets),
        'assetsIncluded': len(assets),
        'assetsWithObservations': len(assets) - len(unobserved),
        'assetsWithoutObservations': unobserved,
        'importCount': len(committed_imports),
        'window': {'start': doc['meta']['windowStart'], 'end': doc['meta']['windowEnd']},
        'statement': 'Coverage reflects recorded observations only. Permitted assets that are not targets '
                     'in the engagement, and services that were not observed, are unknown — not assessed as clean.',
    }

    # 5. Optional graph snapshot: the operator's current layout, labelled from server data.
    graph_snapshot = None
    if options['include']['graph'] and isinstance(graph_view, dict) and isinstance(graph_view.get('positions'), dict):
        asset_ids = {item['id'] for item in assets}
        positions = graph_view['positions']
        # Evidence and remediation carry no assetId: they attach to whatever they describe. Their
        # inclusion is therefore decided by what they relate to, not by their own fields, or a
        # report scoped to one asset would publish another asset's evidence titles and
        # remediation text through its graph labels.
        in_scope_entity_ids = _scoped_entity_ids(doc, asset_ids)
        in_scope = []
        for node in doc['nodes'].values():
            entity = doc['entities'][node['entityId']]
            if entity['kind'] == 'asset':
                if entity['id'] in asset_ids:
                    in_scope.append(node)
            elif entity.get('assetId'):
                if entity['assetId'] in asset_ids:
                    in_scope.append(node)
            elif entity['id'] in in_scope_entity_ids:
                # Reached through a relationship to something in scope.
                in_scope.append(node)
        visible_ids = graph_view.get('visibleNodeIds')
        visible = set(visible_ids) if isinstance(visible_ids, list) else {node['id'] for node in in_scope}
        shown = []
        for node in in_scope:
            position = positions.get(node['id'])
            if node['id'] not in visible or not isinstance(position, dict):
                continue
            try:
                float(position.get('x'))
                float(position.get('y'))
            except (TypeError, ValueError):
                continue
            shown.append(node)
        shown = shown[:150]
        shown_ids = {node['id'] for node in shown}
        nodes_out = []
        for node in shown:
            entity = doc['entities'][node['entityId']]
            if entity['kind'] == 'service':
                sublabel = ' · '.join(item for item in (entity.get('name'), entity.get('product')) if item)
            elif entity['kind'] == 'finding':
                sublabel = entity['validation']
            else:
                sublabel = ''
            nodes_out.append({
                'id': node['id'], 'kind': node['entityKind'], 'label': node['label'],
                'severity': entity['severity'] if entity['kind'] == 'finding' else None,
                'sublabel': sublabel,
                'x': round(float(positions[node['id']]['x'])),
                'y': round(float(positions[node['id']]['y'])),
            })
        graph_snapshot = {
            'nodes': nodes_out,
            'edges': [{'source': edge['sourceNodeId'], 'target': edge['targetNodeId'],
                       'relationship': edge['relationship']}
                      for edge in doc['edges'].values()
                      if edge['sourceNodeId'] in shown_ids and edge['targetNodeId'] in shown_ids],
            'totalNodes': len(in_scope),
            'hiddenNodes': len(in_scope) - len(shown),
            'note': "A labelled snapshot of the operator's graph view for context. It is not a complete "
                    'inventory; see the asset inventory and findings sections.',
        }

    # 6. Baseline and deterministic figures.
    baseline = None
    if options['baselineReportId']:
        previous = doc['reports'].get(options['baselineReportId'])
        if previous and previous.get('snapshot'):
            baseline = {'reportId': previous['id'], 'createdAt': previous['snapshot']['createdAt'],
                        'findings': previous['snapshot']['findings']}
    deterministic_summary = compute_security_summary(findings, now, baseline=baseline)

    limitations = [
        'This report is generated from recorded observations, imported results and reviewer decisions held '
        'in the engagement. No testing was initiated from the workspace.',
        'A finding that is unreviewed or potential has not been confirmed. Advisory references and version '
        'correlation are attributed information, not proof that an asset is affected.',
        'Absence of a finding does not demonstrate absence of a weakness. See assessment coverage.',
    ]
    unreviewed = sum(1 for item in findings if item['validation'] in ('unreviewed', 'potential'))
    if unreviewed:
        limitations.append('{} included finding{} unreviewed or potential at the snapshot revision.'.format(
            unreviewed, ' is' if unreviewed == 1 else 's are'))
    partial = sum(1 for item in committed_imports if item.get('partial'))
    if partial:
        limitations.append('{} committed import{} had unsupported or skipped records; see sources.'.format(
            partial, '' if partial == 1 else 's'))
    if doc['meta'].get('synthetic'):
        limitations.append('This engagement contains synthetic demonstration data using reserved '
                           'documentation addresses.')

    committed_imports.sort(key=lambda item: item['createdAt'])
    sources = [{'id': item['id'], 'kind': 'import',
                'description': '{} — {}{}'.format(
                    item['filename'], item['importerName'],
                    ' (partial: some records unsupported or skipped)' if item.get('partial') else ''),
                'artifactHash': item.get('artifactHash'), 'at': item['updatedAt']}
               for item in committed_imports]
    manual = sum(1 for item in all_findings if item['origin'] != 'import')
    if manual:
        sources.append({'id': 'manual', 'kind': 'manual',
                        'description': '{} finding record{} entered manually or from an advisory reference '
                                       'by operators'.format(manual, '' if manual == 1 else 's'),
                        'artifactHash': None, 'at': now})

    importer_names = []
    for item in committed_imports:
        if item['importerName'] not in importer_names:
            importer_names.append(item['importerName'])
    methodology = [
        'Operator-led review of results that were imported into, or recorded manually in, the '
        'engagement workspace.',
        'Result formats imported: {}.'.format('; '.join(importer_names)) if importer_names
        else 'No result artifacts were imported; all records were entered manually.',
        'Findings are validated by explicit operator or reviewer decisions with a recorded rationale. '
        'Severity and validation are tracked separately.',
    ]

    snapshot = {
        'formatVersion': FORMAT_VERSION, 'reportId': report_id, 'engagementId': doc['meta']['id'],
        'engagementName': doc['meta']['name'], 'engagementRevision': doc['meta']['revision'],
        'templateId': template['id'], 'templateVersion': template['version'],
        'title': options['title'], 'audience': options['audience'],
        'createdAt': now, 'author': {'id': user['id'], 'name': user['name']},
        'options': options,
        'scope': {'mode': options['scope']['mode'], 'permitted': list(doc['meta']['scope']),
                  'purpose': doc['meta']['purpose'],
                  'window': {'start': doc['meta']['windowStart'], 'end': doc['meta']['windowEnd']},
                  'includedAssets': [item['identifier'] for item in assets]},
        'exclusions': exclusions, 'methodology': methodology,
        'assessmentCoverage': assessment_coverage, 'assets': assets, 'findings': findings,
        'evidenceReferences': evidence_references, 'remediationActions': remediation_actions,
        'graphSnapshotReference': graph_snapshot, 'deterministicSummary': deterministic_summary,
        'limitations': limitations, 'sources': sources,
        'generationMetadata': {
            'generator': 'vulnmapai-engage', 'rendererVersion': RENDERER_VERSION,
            'modelVersion': MODEL_VERSION, 'generatedAt': now, 'snapshotHash': '',
            'idempotencyKey': idempotency_key, 'correlationId': correlation_id,
        },
    }
    hashable = dict(snapshot)
    hashable['generationMetadata'] = {key: value for key, value in snapshot['generationMetadata'].items()
                                      if key != 'snapshotHash'}
    snapshot['generationMetadata']['snapshotHash'] = sha256(canonical_json(hashable))
    return snapshot


def _scoped_entity_ids(doc, asset_ids):
    """
    Finds entities that belong to a report scope through their relationships.

    Evidence and remediation records carry no `assetId`, so a report scoped to selected assets
    cannot decide their inclusion from their own fields. They are in scope when they relate,
    directly or through one hop (evidence that verifies a remediation, for instance), to
    something that is: an in-scope asset, or an entity that belongs to one.

    Args:
        doc (dict): Engagement document.
        asset_ids (set): Assets the report covers.

    Returns:
        set: Entity ids in scope by relationship.
    """
    in_scope = set()
    for entity in doc['entities'].values():
        if entity['kind'] == 'asset' and entity['id'] in asset_ids:
            in_scope.add(entity['id'])
        elif entity.get('assetId') in asset_ids:
            in_scope.add(entity['id'])
    node_of = {node['id']: node['entityId'] for node in doc['nodes'].values()}
    # Two passes reach evidence that verifies a remediation that addresses an in-scope finding.
    for _ in range(2):
        grew = False
        for edge in doc['edges'].values():
            source = node_of.get(edge['sourceNodeId'])
            target = node_of.get(edge['targetNodeId'])
            if source is None or target is None:
                continue
            for near, far in ((source, target), (target, source)):
                if near in in_scope and far not in in_scope and _scoped_by_relationship(doc, far):
                    in_scope.add(far)
                    grew = True
        if not grew:
            break
    return in_scope


def _scoped_by_relationship(doc, entity_id):
    """
    Says whether an entity may be pulled into scope by a relationship alone.

    Only evidence and remediation do this: every other kind either carries an assetId or is a
    target in its own right, and pulling those in by association would widen a scoped report.

    Args:
        doc (dict): Engagement document.
        entity_id (str): Entity to test.

    Returns:
        bool: True when the kind is included by relationship.
    """
    entity = doc['entities'].get(entity_id)
    return entity is not None and entity['kind'] in ('evidence', 'remediation')


def _natural_asset_key(asset):
    """Sorts asset identifiers with embedded numbers in numeric order."""
    return [(0, int(part)) if part.isdigit() else (1, part)
            for part in re.split(r'(\d+)', asset['identifier'])]


# --------------------------------------------------------------------------- lifecycle


def _report_of(ctx, engagement_id, report_id):
    """Returns a stored report, or None."""
    doc = ctx.db['engagements'].get(engagement_id)
    if doc is None:
        return None
    return doc['reports'].get(report_id)


def _update(ctx, engagement_id, report_id, bump_revision=False, **patch):
    """Applies a patch to a report and publishes the change."""
    record = _report_of(ctx, engagement_id, report_id)
    if record is None:
        return None
    record.update(patch)
    record['updatedAt'] = _now()
    if bump_revision:
        record['revision'] += 1
    ctx.save()
    ctx.emit(engagement_id, 'report.status', {'report': public_report(record)})
    return record


def _now():
    """Returns the current time."""
    from engage.core import now_iso
    return now_iso()


def _log(ctx, engagement_id, user, action, summary, details):
    """Records an audit entry on the engagement."""
    doc = ctx.db['engagements'][engagement_id]
    doc['history'].append(history_entry(ctx, doc, user, action, summary, {'details': details}))


def _generate(ctx, user, engagement_id, report_id):
    """Builds the snapshot for a generating report."""
    record = _report_of(ctx, engagement_id, report_id)
    if record is None or record['status'] != 'generating':
        return
    try:
        doc = ctx.db['engagements'][engagement_id]
        template = next((item for item in TEMPLATES if item['id'] == record['templateId']), None)
        snapshot = build_snapshot(doc, user, record['options'], template, report_id,
                                  graph_view=record.get('graphView'), now=_now(),
                                  idempotency_key=record.get('idempotencyKey'),
                                  correlation_id=record['correlationId'])
        _update(ctx, engagement_id, report_id, stage='Computing deterministic metrics', progress=60,
                snapshot=snapshot, engagementRevision=snapshot['engagementRevision'], graphView=None)
        _later(ctx, 0, lambda: _finish_generation(ctx, engagement_id, report_id, user))
    except Exception as error:
        print('[engage] report generation failed: {}'.format(error))
        ctx.stats['reports']['failed'] += 1
        _update(ctx, engagement_id, report_id, status='failed', stage='Failed',
                error={'code': 'render_failed',
                       'message': 'The report could not be generated. The engagement and earlier reports '
                                  'are unchanged.'})


def _finish_generation(ctx, engagement_id, report_id, user):
    """Marks a generated report as a draft."""
    record = _report_of(ctx, engagement_id, report_id)
    if record is None or record['status'] != 'generating':
        return
    ctx.stats['reports']['ok'] += 1
    updated = _update(ctx, engagement_id, report_id, status='draft', stage='Draft ready', progress=100)
    _log(ctx, engagement_id, user, 'report.draft',
         'Generated draft "{}" (v{}) from engagement revision {}'.format(
             updated['title'], updated['version'], updated['engagementRevision']),
         {'reportId': report_id, 'correlationId': updated['correlationId']})


def _later(ctx, _delay, fn):
    """Runs a follow-up step, in the background when latency is simulated."""
    if ctx.latency_ms:
        timer = threading.Timer(ctx.latency_ms / 1000.0, fn)
        timer.daemon = True
        ctx._timers.add(timer)
        timer.start()
    else:
        fn()


def _new_record(user, doc, template, options, version, line_id=None, idempotency_key=None,
                graph_view=None):
    """Builds a report record in the generating state."""
    timestamp = _now()
    return {
        'id': new_id('rep'), 'lineId': line_id or new_id('rln'), 'version': version,
        'engagementId': doc['meta']['id'], 'status': 'generating', 'title': options['title'],
        'templateId': template['id'], 'templateVersion': template['version'],
        'audience': options['audience'], 'createdAt': timestamp, 'updatedAt': timestamp,
        'createdBy': user['id'], 'createdByName': user['name'], 'revision': 1, 'progress': 10,
        'stage': 'Freezing engagement snapshot', 'engagementRevision': None,
        'reviewedNarrative': '', 'narrativeEditedBy': None, 'reviewRequestedBy': None,
        'publishedAt': None, 'publishedBy': None, 'publishedByName': None, 'contentHash': None,
        'error': None, 'correlationId': new_id('cor'), 'options': options,
        'idempotencyKey': idempotency_key, 'graphView': graph_view, 'snapshot': None,
    }


def create_report(ctx, user, engagement_id, body):
    """
    Starts generating a report.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        body (dict): `options`, optional `graphView` and `idempotencyKey`.

    Returns:
        dict: The new report record.
    """
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'report.draft', 'generate reports')
    only_fields(body, ['options', 'graphView', 'idempotencyKey'])
    key = body.get('idempotencyKey')
    key = key if isinstance(key, str) and len(key) <= 100 else None
    if key and doc['reportKeys'].get(key) in doc['reports']:
        return public_report(doc['reports'][doc['reportKeys'][key]])  # retried request: same draft
    if not any(item['kind'] == 'asset' for item in doc['entities'].values()):
        raise invalid('This engagement has no assets yet, so there is nothing to report.')
    template, options = validate_options(doc, body.get('options'))
    record = _new_record(user, doc, template, options, 1, idempotency_key=key,
                         graph_view=body.get('graphView'))
    doc['reports'][record['id']] = record
    if key:
        doc['reportKeys'][key] = record['id']
    ctx.save()
    ctx.emit(engagement_id, 'report.status', {'report': public_report(record)})
    _later(ctx, 0, lambda: _generate(ctx, user, engagement_id, record['id']))
    return public_report(record)


def new_report_version(ctx, user, engagement_id, report_id, body=None):
    """
    Creates a new version of an existing report line.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        report_id (str): The report to refresh.
        body (dict): Optional `graphView`.

    Returns:
        dict: The new version's record.
    """
    body = body or {}
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'report.draft', 'generate reports')
    only_fields(body, ['graphView'])
    previous = doc['reports'].get(report_id)
    if previous is None:
        raise not_found()
    template = next(item for item in TEMPLATES if item['id'] == previous['templateId'])
    line = [item for item in doc['reports'].values() if item['lineId'] == previous['lineId']]
    # A refresh is always a new version; an existing version is never rewritten.
    options = dict(previous['options'])
    options['baselineReportId'] = (previous['id'] if previous['status'] == 'published'
                                   else previous['options'].get('baselineReportId'))
    record = _new_record(user, doc, template, options,
                         max(item['version'] for item in line) + 1,
                         line_id=previous['lineId'], graph_view=body.get('graphView'))
    doc['reports'][record['id']] = record
    ctx.save()
    ctx.emit(engagement_id, 'report.status', {'report': public_report(record)})
    _later(ctx, 0, lambda: _generate(ctx, user, engagement_id, record['id']))
    return public_report(record)


def list_reports(ctx, user, engagement_id):
    """
    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.

    Returns:
        list: Reports this user may see, newest first.
    """
    doc = get_doc(ctx, user, engagement_id)
    readable = [item for item in doc['reports'].values()
                if can(user, 'graph.read') or item['status'] == 'published']
    readable.sort(key=lambda item: item['createdAt'], reverse=True)
    return [public_report(item) for item in readable]


def _get_report(ctx, user, engagement_id, report_id):
    """Resolves a report the user may read."""
    doc = get_doc(ctx, user, engagement_id)
    record = doc['reports'].get(report_id)
    if record is None or not (can(user, 'graph.read') or record['status'] == 'published'):
        raise not_found()
    return doc, record


def read_report(ctx, user, engagement_id, report_id):
    """
    Reads one report with its snapshot.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        report_id (str): Report identifier.

    Returns:
        dict: The report record with `snapshot`.
    """
    _doc, record = _get_report(ctx, user, engagement_id, report_id)
    return public_report(record, with_snapshot=True)


def patch_report(ctx, user, engagement_id, report_id, body):
    """
    Saves the reviewed narrative of a draft.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        report_id (str): Report identifier.
        body (dict): `reviewedNarrative` and `expectedRevision`.

    Returns:
        dict: The updated report with its snapshot.
    """
    doc, record = _get_report(ctx, user, engagement_id, report_id)
    require_permission(ctx, user, doc, 'report.draft', 'edit report drafts')
    only_fields(body, ['reviewedNarrative', 'expectedRevision'])
    if record['status'] == 'published':
        raise ApiError(409, 'immutable',
                       'A published report version is immutable. Create a new version instead.')
    if record['status'] not in ('draft', 'in-review'):
        raise ApiError(409, 'conflict',
                       'This report is {} and cannot be edited.'.format(record['status']))
    check_revision(record, body.get('expectedRevision'), 'This report draft')
    narrative = str_field(body.get('reviewedNarrative'), 'Narrative', max_length=20000)
    _update(ctx, engagement_id, report_id, bump_revision=True, reviewedNarrative=narrative,
            narrativeEditedBy=user['name'], status='draft', stage='Draft ready', reviewRequestedBy=None)
    return public_report(_report_of(ctx, engagement_id, report_id), with_snapshot=True)


def request_review(ctx, user, engagement_id, report_id, body=None):
    """
    Sends a draft for review.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        report_id (str): Report identifier.
        body (dict): `expectedRevision`.

    Returns:
        dict: The updated report with its snapshot.
    """
    body = body or {}
    doc, record = _get_report(ctx, user, engagement_id, report_id)
    require_permission(ctx, user, doc, 'report.draft', 'request report review')
    if record['status'] != 'draft':
        raise ApiError(409, 'conflict',
                       'Only a draft can be sent for review (this report is {}).'.format(record['status']))
    check_revision(record, body.get('expectedRevision'), 'This report draft')
    _update(ctx, engagement_id, report_id, bump_revision=True, status='in-review',
            stage='Waiting for reviewer', reviewRequestedBy=user['name'])
    _log(ctx, engagement_id, user, 'report.request-review',
         'Requested review of "{}" (v{})'.format(record['title'], record['version']),
         {'reportId': report_id})
    return public_report(_report_of(ctx, engagement_id, report_id), with_snapshot=True)


def publish_report(ctx, user, engagement_id, report_id, body=None):
    """
    Publishes a draft or in-review report, freezing its content hash.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        report_id (str): Report identifier.
        body (dict): `expectedRevision`.

    Returns:
        dict: The published report with its snapshot.
    """
    body = body or {}
    doc, record = _get_report(ctx, user, engagement_id, report_id)
    require_permission(ctx, user, doc, 'report.publish', 'publish reports')
    if record['status'] == 'published':
        raise ApiError(409, 'immutable', 'This version is already published.')
    if record['status'] not in ('draft', 'in-review') or not record.get('snapshot'):
        raise ApiError(409, 'conflict',
                       'This report is {} and cannot be published.'.format(record['status']))
    check_revision(record, body.get('expectedRevision'), 'This report draft')
    timestamp = _now()
    content_hash = sha256(canonical_json({'snapshot': record['snapshot'],
                                          'reviewedNarrative': record['reviewedNarrative']}))
    _update(ctx, engagement_id, report_id, bump_revision=True, status='published', stage='Published',
            publishedAt=timestamp, publishedBy=user['id'], publishedByName=user['name'],
            contentHash=content_hash)
    _log(ctx, engagement_id, user, 'report.publish',
         'Published "{}" v{} (sha256 {}…)'.format(record['title'], record['version'], content_hash[:12]),
         {'reportId': report_id, 'contentHash': content_hash,
          'engagementRevision': record['engagementRevision']})
    return public_report(_report_of(ctx, engagement_id, report_id), with_snapshot=True)


def cancel_report(ctx, user, engagement_id, report_id):
    """
    Cancels a report that is still generating.

    Args:
        ctx (Context): The store.
        user (dict): Acting user.
        engagement_id (str): Engagement identifier.
        report_id (str): Report identifier.

    Returns:
        dict: The canceled report.
    """
    doc, record = _get_report(ctx, user, engagement_id, report_id)
    require_permission(ctx, user, doc, 'report.draft', 'cancel report generation')
    if record['status'] != 'generating':
        raise ApiError(409, 'conflict',
                       'This report is {} and cannot be canceled.'.format(record['status']))
    return public_report(_update(ctx, engagement_id, report_id, status='canceled',
                                 stage='Canceled', snapshot=None))


# --------------------------------------------------------------------------- exports


def _csv_cell(value):
    """Formats one CSV cell, neutralizing spreadsheet formulas."""
    text = '' if value is None else str(value)
    if text[:1] in ('=', '+', '-', '@', '\t', '\r'):
        text = "'{}".format(text)
    if any(character in text for character in ('"', ',', '\n', '\r')):
        return '"{}"'.format(text.replace('"', '""'))
    return text


def findings_csv(findings):
    """
    Renders findings as CSV.

    Args:
        findings (list): Snapshot or entity findings.

    Returns:
        str: CRLF-terminated CSV text.
    """
    header = ['finding_id', 'title', 'severity', 'validation', 'disposition', 'remediation_status',
              'verification', 'asset', 'affected', 'cve', 'cwe', 'first_seen', 'last_seen', 'owner',
              'due_date', 'fixed_date']
    rows = [header]
    for finding in findings:
        rows.append([
            finding['id'], finding['title'], finding['severity'], finding['validation'],
            finding['disposition'], finding['remediationStatus'], finding['verification'],
            finding.get('assetIdentifier'), finding.get('affected'),
            ' '.join(finding.get('cve') or []), ' '.join(finding.get('cwe') or []),
            finding['firstSeen'], finding['lastSeen'], finding.get('owner'),
            finding.get('dueDate'), finding.get('fixedDate'),
        ])
    return '\r\n'.join(','.join(_csv_cell(cell) for cell in row) for row in rows) + '\r\n'


def export_report(ctx, user, engagement_id, report_id, fmt):
    """
    Exports a report snapshot.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        report_id (str): Report identifier.
        fmt (str): `json` or `csv`.

    Returns:
        dict: `filename`, `type` and `body`.
    """
    doc, record = _get_report(ctx, user, engagement_id, report_id)
    if not record.get('snapshot'):
        raise ApiError(409, 'conflict', 'This report has no snapshot to export yet.')
    if record['status'] != 'published':
        require_permission(ctx, user, doc, 'export.data', 'export report drafts')
    base = re.sub(r'[^\w.-]+', '_', record['title'])[:60]
    base = '{}{}_v{}'.format(base, '' if base.endswith('_') else '', record['version'])
    _log(ctx, engagement_id, user, 'report.export',
         'Exported "{}" v{} as {}'.format(record['title'], record['version'], fmt),
         {'reportId': report_id, 'format': fmt})
    ctx.save()
    if fmt == 'csv':
        return {'filename': '{}_findings.csv'.format(base), 'type': 'text/csv; charset=utf-8',
                'body': findings_csv(record['snapshot']['findings'])}
    if fmt == 'json':
        body = json.dumps({
            'schema': 'vulnmapai.findings-report', 'formatVersion': FORMAT_VERSION,
            'status': record['status'], 'version': record['version'],
            'publishedAt': record['publishedAt'], 'publishedBy': record['publishedByName'],
            'contentHash': record['contentHash'], 'reviewedNarrative': record['reviewedNarrative'],
            'snapshot': record['snapshot'],
        }, indent=2)
        return {'filename': '{}.json'.format(base), 'type': 'application/json; charset=utf-8', 'body': body}
    raise invalid('Unsupported export format. Use json or csv.')


def export_engagement(ctx, user, engagement_id, fmt):
    """
    Exports domain records. Artifact bytes are never included.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        fmt (str): `json` or `findings-csv`.

    Returns:
        dict: `filename`, `type` and `body`.
    """
    doc = get_doc(ctx, user, engagement_id)
    require_permission(ctx, user, doc, 'export.data', 'export engagement records')
    base = re.sub(r'[^\w.-]+', '_', doc['meta']['name'])[:60]
    _log(ctx, engagement_id, user, 'engagement.export',
         'Exported engagement records as {}'.format(fmt), {'format': fmt})
    ctx.save()
    entities = list(doc['entities'].values())
    if fmt == 'findings-csv':
        rows = []
        for finding in entities:
            if finding['kind'] != 'finding':
                continue
            asset = doc['entities'].get(finding['assetId'])
            rows.append(dict(finding, assetIdentifier=asset['identifier'] if asset else '',
                             affected=affected_label(doc, finding)))
        return {'filename': '{}_findings.csv'.format(base), 'type': 'text/csv; charset=utf-8',
                'body': findings_csv(rows)}
    if fmt == 'json':
        may_original = can(user, 'evidence.read-original')
        exported = []
        for entity in entities:
            if (entity['kind'] == 'evidence' and entity['reviewState'] == 'restricted'
                    and not may_original):
                exported.append({'id': entity['id'], 'kind': entity['kind'],
                                 'contentHash': entity['contentHash'],
                                 'reviewState': entity['reviewState'], 'restricted': True})
            else:
                exported.append(entity)
        body = json.dumps({
            'schema': 'vulnmapai.engagement-export', 'formatVersion': FORMAT_VERSION,
            'exportedAt': _now(), 'exportedBy': user['name'],
            'declaredScope': 'All domain records and typed relationships of the engagement at the stated '
                             'revision. Evidence is exported as metadata and integrity hashes only; artifact '
                             'bytes and restricted evidence details are excluded.',
            'engagement': doc['meta'], 'entities': exported,
            'nodes': list(doc['nodes'].values()), 'edges': list(doc['edges'].values()),
            'notes': list(doc['notes'].values()),
        }, indent=2)
        return {'filename': '{}_r{}.json'.format(base, doc['meta']['revision']),
                'type': 'application/json; charset=utf-8', 'body': body}
    raise invalid('Unsupported export format. Use json or findings-csv.')
