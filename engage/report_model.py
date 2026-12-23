"""The single authoritative security-report calculation module.

Renderers, dashboards and narrative helpers consume this output; none of them recompute
figures. Missing data is reported as unknown (None), never as zero — a rate with no denominator
is undefined, not 0% or 100%.

`ui/shared/security-report-model.ts` is the browser-side twin of this module. The two must agree;
`tests/test_engage_report_model.py` pins the shared cases.
"""

from __future__ import annotations

import math

from engage.core import parse_time

MODEL_VERSION = 'security-report-model/1.0.0'

SEVERITY_ORDER = ('critical', 'high', 'medium', 'low', 'informational', 'unknown')
VALIDATION_ORDER = ('confirmed', 'potential', 'unreviewed', 'inconclusive', 'not-supported')
DAY_MS = 86_400_000.0

METRIC_DEFINITIONS = {
    'findingCount': 'Distinct finding records included in the snapshot after scope and filter options.',
    'applicable': 'Included findings with disposition active and validation other than not supported.',
    'open': 'Applicable findings whose remediation status is not resolved at the reference time.',
    'resolved': 'Applicable findings whose remediation status is resolved at the reference time.',
    'openOverdue': 'Open findings with a due date earlier than the reference time. Open findings without a '
                   'due date are counted separately, not treated as on time.',
    'onTimeRemediation': 'Resolved applicable findings with both a due date and a fixed date, fixed on or '
                         'before the due date, divided by all such findings. Undefined when there are none.',
    'timeToRemediation': 'Days between first seen and fixed date for resolved applicable findings that record '
                         'both. Reported with sample size.',
    'changes': 'Compared with the selected baseline report snapshot by stable finding ID. Added: absent from '
               'baseline. Fixed: open in baseline, resolved now. Reopened: resolved in baseline, open now.',
    'topRisks': 'Open findings ordered by severity, then KEV listing, validation state, EPSS and age. '
                'No composite score is calculated.',
    'coverage': 'Coverage lists what was in scope and what has recorded observations. Zero findings does not '
                'imply complete coverage.',
}


def _round1(value):
    """Rounds to one decimal place the way the TypeScript model does."""
    return math.floor(value * 10 + 0.5) / 10 if value >= 0 else -math.floor(-value * 10 + 0.5) / 10


def is_applicable(finding):
    """
    Args:
        finding (dict): A snapshot finding.

    Returns:
        bool: True when the finding counts as applicable.
    """
    return finding['disposition'] == 'active' and finding['validation'] != 'not-supported'


def is_open(finding):
    """
    Args:
        finding (dict): A snapshot finding.

    Returns:
        bool: True when the finding is applicable and not resolved.
    """
    return is_applicable(finding) and finding['remediationStatus'] != 'resolved'


def is_resolved(finding):
    """
    Args:
        finding (dict): A snapshot finding.

    Returns:
        bool: True when the finding is applicable and resolved.
    """
    return is_applicable(finding) and finding['remediationStatus'] == 'resolved'


def compute_security_summary(findings, reference_time, baseline=None, top_risk_limit=5):
    """
    Computes every figure a report shows.

    Args:
        findings (list): Snapshot findings.
        reference_time (str): The time the figures are calculated at.
        baseline (dict): `{'reportId', 'createdAt', 'findings'}` for a comparison, or None.
        top_risk_limit (int): How many open risks to list.

    Returns:
        dict: The deterministic summary.
    """
    reference = parse_time(reference_time) or 0.0
    by_id = {}
    for finding in findings:
        if finding['id'] not in by_id:
            by_id[finding['id']] = finding
    unique = list(by_id.values())

    by_severity = {key: 0 for key in SEVERITY_ORDER}
    by_validation = {key: 0 for key in
                     ('unreviewed', 'potential', 'confirmed', 'not-supported', 'inconclusive')}
    by_disposition = {key: 0 for key in ('active', 'false-positive', 'accepted-risk')}
    by_remediation = {key: 0 for key in
                      ('open', 'assigned', 'in-progress', 'pending-verification', 'resolved')}

    applicable = 0
    open_count = 0
    resolved_count = 0
    open_high_critical = 0
    overdue = 0
    open_with_due = 0
    open_without_due = 0
    on_time = 0
    eligible = 0
    durations = []

    for finding in unique:
        by_severity[finding['severity'] if finding['severity'] in by_severity else 'unknown'] += 1
        if finding['validation'] in by_validation:
            by_validation[finding['validation']] += 1
        if finding['disposition'] in by_disposition:
            by_disposition[finding['disposition']] += 1
        if not is_applicable(finding):
            continue
        applicable += 1
        if finding['remediationStatus'] in by_remediation:
            by_remediation[finding['remediationStatus']] += 1
        due = parse_time(finding.get('dueDate'))
        if finding['remediationStatus'] == 'resolved':
            resolved_count += 1
            fixed = parse_time(finding.get('fixedDate'))
            if due is not None and fixed is not None:
                eligible += 1
                if fixed <= due:
                    on_time += 1
            first = parse_time(finding.get('firstSeen'))
            if first is not None and fixed is not None and fixed >= first:
                durations.append((fixed - first) / DAY_MS)
        else:
            open_count += 1
            if finding['severity'] in ('critical', 'high'):
                open_high_critical += 1
            if due is None:
                open_without_due += 1
            else:
                open_with_due += 1
                if due < reference:
                    overdue += 1

    durations.sort()
    sample = len(durations)
    if sample == 0:
        median = None
    elif sample % 2:
        median = durations[(sample - 1) // 2]
    else:
        median = (durations[sample // 2 - 1] + durations[sample // 2]) / 2

    changes = None
    if baseline:
        base = {item['id']: item for item in baseline['findings']}
        added, fixed_ids, reopened, unchanged = [], [], [], []
        for finding in unique:
            previous = base.get(finding['id'])
            if previous is None:
                added.append(finding['id'])
            elif is_open(previous) and is_resolved(finding):
                fixed_ids.append(finding['id'])
            elif is_resolved(previous) and is_open(finding):
                reopened.append(finding['id'])
            else:
                unchanged.append(finding['id'])
        not_in_scope = [key for key in base if key not in by_id]
        changes = {
            'baselineReportId': baseline['reportId'],
            'baselineCreatedAt': baseline['createdAt'],
            'added': added, 'fixed': fixed_ids, 'reopened': reopened,
            'unchanged': unchanged, 'notInCurrentScope': not_in_scope,
        }

    def kev_rank(finding):
        kev = finding.get('kev')
        if not kev:
            return 1
        return 0 if kev.get('listed') else 2

    def risk_key(finding):
        first = parse_time(finding.get('firstSeen'))
        epss = finding.get('epss')
        return (
            SEVERITY_ORDER.index(finding['severity']) if finding['severity'] in SEVERITY_ORDER
            else len(SEVERITY_ORDER),
            kev_rank(finding),
            VALIDATION_ORDER.index(finding['validation']) if finding['validation'] in VALIDATION_ORDER
            else len(VALIDATION_ORDER),
            -(epss['value'] if epss else -1),
            first if first is not None else float('inf'),
            finding['id'],
        )

    top_risks = []
    for finding in sorted((item for item in unique if is_open(item)), key=risk_key)[:top_risk_limit]:
        first = parse_time(finding.get('firstSeen'))
        kev = finding.get('kev')
        epss = finding.get('epss')
        top_risks.append({
            'findingId': finding['id'], 'title': finding['title'],
            'severity': finding['severity'], 'validation': finding['validation'],
            'kev': 'listed' if (kev and kev.get('listed')) else ('not-listed' if kev else 'unknown'),
            'epss': {'value': epss['value'], 'date': epss['date']} if epss else None,
            'exposure': finding['exposure'], 'assetImportance': finding['assetImportance'],
            'ageDays': None if first is None else max(0, int((reference - first) // DAY_MS)),
            'affected': finding['affected'],
        })

    return {
        'modelVersion': MODEL_VERSION,
        'referenceTime': reference_time,
        'findingCount': len(unique),
        'bySeverity': by_severity,
        'byValidation': by_validation,
        'byDisposition': by_disposition,
        'byRemediationStatus': by_remediation,
        'applicable': applicable,
        'open': open_count,
        'resolved': resolved_count,
        'openHighCritical': open_high_critical,
        'openOverdue': {'count': overdue, 'openWithDueDate': open_with_due,
                        'openWithoutDueDate': open_without_due},
        'onTimeRemediation': {'onTime': on_time, 'eligible': eligible,
                              'rate': None if eligible == 0 else on_time / eligible},
        'timeToRemediation': {
            'unit': 'days', 'sampleSize': sample,
            'median': None if median is None else _round1(median),
            'mean': None if sample == 0 else _round1(sum(durations) / sample),
            'min': None if sample == 0 else _round1(durations[0]),
            'max': None if sample == 0 else _round1(durations[-1]),
        },
        'changes': changes,
        'topRisks': top_risks,
        'definitions': METRIC_DEFINITIONS,
    }


def summary_sentences(summary):
    """
    Builds deterministic plain-language sentences from computed figures only.

    Args:
        summary (dict): Output of `compute_security_summary`.

    Returns:
        list: Sentences.
    """
    out = []

    def plural(count, word):
        return '{} {}{}'.format(count, word, '' if count == 1 else 's')

    if summary['findingCount'] == 0:
        out.append('No finding records are included in this snapshot. This does not establish that the '
                   'assessed assets are free of weaknesses; see assessment coverage.')
        return out
    severities = ', '.join('{} {}'.format(summary['bySeverity'][key], key)
                           for key in SEVERITY_ORDER if summary['bySeverity'][key] > 0)
    out.append('The snapshot includes {} ({}).'.format(
        plural(summary['findingCount'], 'finding record'), severities))
    out.append('{} confirmed, {} potential, {} unreviewed, {} inconclusive and {} not supported.'.format(
        summary['byValidation']['confirmed'], summary['byValidation']['potential'],
        summary['byValidation']['unreviewed'], summary['byValidation']['inconclusive'],
        summary['byValidation']['not-supported']))
    out.append('{} remain open and {} {} resolved; {} open {} rated high or critical.'.format(
        plural(summary['open'], 'applicable finding'), summary['resolved'],
        'is' if summary['resolved'] == 1 else 'are', summary['openHighCritical'],
        'finding is' if summary['openHighCritical'] == 1 else 'findings are'))
    on_time = summary['onTimeRemediation']
    rate = ('the on-time remediation rate is undefined (no resolved finding has both a due date and a fixed date)'
            if on_time['rate'] is None
            else '{} of {} eligible resolved findings were fixed by their due date'.format(
                on_time['onTime'], on_time['eligible']))
    out.append('{} {} past due and {} open {} no due date; {}.'.format(
        plural(summary['openOverdue']['count'], 'open finding'),
        'is' if summary['openOverdue']['count'] == 1 else 'are',
        summary['openOverdue']['openWithoutDueDate'],
        'finding has' if summary['openOverdue']['openWithoutDueDate'] == 1 else 'findings have', rate))
    if summary['byDisposition']['false-positive'] or summary['byDisposition']['accepted-risk']:
        out.append('{} recorded as false positive and {} as accepted risk.'.format(
            summary['byDisposition']['false-positive'], summary['byDisposition']['accepted-risk']))
    return out
