"""Closed vocabularies shared by the API, the importers and the report model.

These mirror `ui/shared/contracts.ts`. A value that is not listed here is not accepted, so
nothing free-form reaches an entity field or a report.
"""

from __future__ import annotations

FORMAT_VERSION = '1.0'

ENTITY_KINDS = (
    'asset', 'service', 'technology', 'endpoint',
    'observation', 'finding', 'evidence', 'remediation',
)

SEVERITIES = ('critical', 'high', 'medium', 'low', 'informational', 'unknown')
VALIDATION_STATES = ('unreviewed', 'potential', 'confirmed', 'not-supported', 'inconclusive')
REMEDIATION_STATES = ('open', 'assigned', 'in-progress', 'pending-verification', 'resolved')
DISPOSITIONS = ('active', 'false-positive', 'accepted-risk')
OBSERVATION_STATES = ('recorded', 'outdated', 'superseded')
CONFIDENCE_LEVELS = ('high', 'medium', 'low', 'unknown')
RELEVANCE_STATES = ('unreviewed', 'relevant', 'not-relevant')
EVIDENCE_REVIEW_STATES = ('unreviewed', 'approved', 'restricted')
REDACTION_STATES = ('none', 'required', 'redacted')
VERIFICATION_STATES = ('unverified', 'claimed', 'verified-retest')

RELATIONSHIPS = (
    'exposes', 'observed-on', 'associated-with', 'describes', 'supports',
    'contradicts', 'references', 'addressed-by', 'verified-by',
)

# relationship -> (label, source kinds, target kinds, hierarchy)
# `hierarchy` only decides which end is drawn as the parent; it never changes meaning.
RELATIONSHIP_SCHEMA = {
    'exposes': ('exposes', ('asset', 'service'), ('service', 'endpoint'), 'forward'),
    'observed-on': ('observed on', ('observation',), ('asset', 'service', 'endpoint', 'technology'), 'reverse'),
    'associated-with': ('associated with', ('asset', 'service', 'endpoint', 'technology'),
                        ('technology', 'finding'), 'forward'),
    'describes': ('describes', ('evidence',),
                  ('asset', 'service', 'endpoint', 'technology', 'observation', 'remediation'), 'reverse'),
    'supports': ('supports', ('evidence',), ('finding', 'observation'), 'reverse'),
    'contradicts': ('contradicts', ('evidence',), ('finding', 'observation'), 'reverse'),
    'references': ('references', ('finding', 'observation'), ('finding', 'observation', 'technology'), 'forward'),
    'addressed-by': ('addressed by', ('finding',), ('remediation',), 'forward'),
    'verified-by': ('verified by', ('remediation',), ('evidence',), 'forward'),
}

ROLES = ('operator', 'reviewer', 'remediation-owner', 'reader', 'administrator')

PERMISSIONS = (
    'engagement.create', 'graph.read', 'asset.add', 'import.run', 'module.run', 'note.write',
    'evidence.add', 'evidence.review', 'evidence.redact', 'evidence.read-original',
    'finding.write', 'finding.review', 'finding.confirm-by-decision',
    'remediation.write', 'report.draft', 'report.publish', 'export.data',
)

ROLE_PERMISSIONS = {
    'operator': frozenset((
        'engagement.create', 'graph.read', 'asset.add', 'import.run', 'module.run', 'note.write',
        'evidence.add', 'evidence.redact', 'evidence.read-original', 'finding.write',
        'finding.review', 'remediation.write', 'report.draft', 'export.data',
    )),
    'reviewer': frozenset((
        'graph.read', 'note.write', 'evidence.review', 'evidence.redact', 'evidence.read-original',
        'finding.review', 'finding.confirm-by-decision', 'report.draft', 'report.publish', 'export.data',
    )),
    'remediation-owner': frozenset(('graph.read', 'note.write', 'remediation.write')),
    'reader': frozenset(),
    'administrator': frozenset(PERMISSIONS),
}

# Identities the workspace can act as. The role, not the person, decides what is permitted.
USERS = (
    {'id': 'usr_operator', 'name': 'Avery Lindqvist', 'role': 'operator'},
    {'id': 'usr_reviewer', 'name': 'Noor Haddad', 'role': 'reviewer'},
    {'id': 'usr_remediation', 'name': 'Sam Okafor', 'role': 'remediation-owner'},
    {'id': 'usr_reader', 'name': 'Riley Tanaka', 'role': 'reader'},
    {'id': 'usr_admin', 'name': 'Jordan Meyer', 'role': 'administrator'},
)

ENTITY_ID_PREFIX = {
    'asset': 'ast', 'service': 'svc', 'technology': 'tec', 'endpoint': 'end',
    'observation': 'obs', 'finding': 'fnd', 'evidence': 'evd', 'remediation': 'rem',
}


def is_relationship_allowed(relationship, source_kind, target_kind):
    """
    Checks a typed edge against the closed relationship schema.

    Args:
        relationship (str): Candidate relationship name.
        source_kind (str): Entity kind at the source end.
        target_kind (str): Entity kind at the target end.

    Returns:
        bool: True when the schema permits this direction and kind pair.
    """
    rule = RELATIONSHIP_SCHEMA.get(relationship)
    if rule is None:
        return False
    return source_kind in rule[1] and target_kind in rule[2]


def evidence_relationships_for(kind):
    """
    Lists the relationships an evidence item may use against an entity of `kind`.

    Args:
        kind (str): Target entity kind.

    Returns:
        list: Relationship names, in schema order.
    """
    return [rel for rel in ('supports', 'contradicts', 'describes')
            if kind in RELATIONSHIP_SCHEMA[rel][2]]
