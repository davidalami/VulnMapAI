"""Metasploit module candidates for a technology, as attributed references.

A technology is what the follow-up testing is done against, so the workspace lists the modules
that mention it. This is a *shortlist with attribution*, not an exploit and not a verdict:

* matching is by name and description text against the observed product, optionally narrowed by
  the CPE nmap reported;
* `versionConfirmed` means the discovered version text appears in the module's name or
  description. It is evidence that the module mentions that version, nothing more;
* nothing here runs a module, and nothing here authorizes one.

The ranking uses the same shortlist the batch scanner uses (`exploit.metasploit`), so a module
listed here is the same module a scan would have ranked. Relevance is the local heuristic rather
than the decision model: a workspace request should answer immediately and must not depend on a
model endpoint being reachable.
"""

from __future__ import annotations

import json
from functools import lru_cache

from engage.core import can, forbidden, get_doc, not_found
from config import MSF_INDEX_FILE

# The local heuristic weights a name match over a description match, and a version match over
# both. This mirrors `shortlist_modules` so the ordering agrees with a scan's.
def _relevance(row):
    """
    Computes a bounded relevance score from the shortlist heuristic.

    Args:
        row (dict): A shortlisted module.

    Returns:
        float: A score in (0, 1], higher is a closer match.
    """
    return round(min(1.0, 0.35 + 0.1 * row.get('heuristic', 0)), 4)


@lru_cache(maxsize=1)
def _index():
    """
    Reads the Metasploit module index once per process.

    Returns:
        tuple: The index rows.

    Raises:
        OSError: When the index file cannot be read.
    """
    with open(str(MSF_INDEX_FILE)) as handle:
        return tuple(json.load(handle))


def _subject(node):
    """
    Reads the product and version a node is about.

    A technology carries its own name; a service carries the product it detected.

    Args:
        node (dict): A graph node with its entity.

    Returns:
        tuple: `(product, version, cpe)` where any value may be empty.
    """
    entity = node['entity']
    if entity['kind'] == 'technology':
        return entity.get('name') or '', entity.get('version') or '', ''
    if entity['kind'] == 'service':
        return entity.get('product') or '', entity.get('version') or '', entity.get('cpe') or ''
    return '', '', ''


def candidates_for(doc, node, limit=50):
    """
    Lists ranked Metasploit modules that mention this technology.

    Args:
        doc (dict): Engagement document.
        node (dict): A graph node with its entity.
        limit (int): Maximum candidates returned.

    Returns:
        dict: `product`, `version`, `source`, `note`, `candidates`, and `recordedFindingId`
            when a finding already records this subject.

    Raises:
        OSError: When the module index is unavailable.
    """
    from exploit.metasploit import shortlist_modules

    product, version, cpe = _subject(node)
    if not product:
        return {'product': '', 'version': '', 'source': MODULE_SOURCE, 'note': NO_PRODUCT,
                'candidates': [], 'recordedFindingId': None}
    rows = shortlist_modules(list(_index()), product, version, cpe)
    # The shortlist widens to a product's parts so modules filed under "ssh" or "ftp" are not
    # lost, which also pulls in other daemons in the same family. Without the decision model to
    # judge them, keep the modules that name this product when any do — the same focus the batch
    # scanner's heuristic fallback applies — so the listing does not bury the real candidates.
    preferred = [row for row in rows if row.get('label_match')] or rows
    preferred.sort(key=lambda row: (-row.get('heuristic', 0), not row.get('version_confirmed'), row['path']))
    candidates = [{
        'path': row['path'],
        'name': row.get('name') or row['path'],
        'type': 'exploit' if not row['path'].startswith('auxiliary/') else 'auxiliary',
        'versionConfirmed': bool(row.get('version_confirmed')),
        'relevance': _relevance(row),
        'alreadyRecordedFindingId': doc['keys'].get('msf|{}|{}'.format(node['entity']['id'], row['path'])),
    } for row in preferred[:limit]]
    return {
        'product': product,
        'version': version,
        'source': MODULE_SOURCE,
        'note': MATCH_NOTE,
        'candidates': candidates,
        'recordedFindingId': doc['keys'].get('msf|{}|*'.format(node['entity']['id'])),
    }


def list_candidates(ctx, user, engagement_id, node_id):
    """
    Lists module candidates for one node.

    Args:
        ctx (Context): The store.
        user (dict): Requesting user.
        engagement_id (str): Engagement identifier.
        node_id (str): Node identifier.

    Returns:
        dict: The candidate listing.

    Raises:
        ApiError: 403 without `graph.read`, 404 for an unknown node.
    """
    doc = get_doc(ctx, user, engagement_id)
    if not can(user, 'graph.read'):
        raise forbidden('Not permitted to read the graph.')
    node = doc['nodes'].get(node_id)
    if node is None:
        raise not_found()
    if node['entityKind'] not in ('technology', 'service'):
        raise not_found()
    item = dict(node)
    item['entity'] = doc['entities'][node['entityId']]
    return candidates_for(doc, item)


MODULE_SOURCE = 'Local Metasploit module index'

MATCH_NOTE = ('Modules are matched by product name in their name and description, then ranked by a '
              'local heuristic. "Version confirmed" means the discovered version text appears in '
              'the module, which is a reference — not a test that the target is exploitable. '
              'Recording one is a reference; running one is your authorization, and the server '
              're-checks the target against this engagement\'s scope before it launches.')

NO_PRODUCT = 'No product has been observed for this entity, so no module can be matched to it.'
