"""Asset identifier validation, canonical form and scope matching.

Used by the browser for immediate feedback and by the service as the authoritative check.
Pure functions, no I/O.

The rules are deliberately strict: a bare address or hostname only, no scheme, path or port.
A hostname could resolve somewhere other than where the operator pointed, so the workspace
never treats one as if it were an address it had verified.
"""

from __future__ import annotations

import re

_IPV4_RE = re.compile(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$')
_IPV6_CHARS_RE = re.compile(r'^[0-9a-f:.]+$', re.IGNORECASE)
_IPV6_GROUP_RE = re.compile(r'^[0-9a-f]{1,4}$', re.IGNORECASE)
_HOST_LABEL_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
_NUMERIC_RE = re.compile(r'^[0-9.]+$')
_BITS_RE = re.compile(r'^\d{1,3}$')
_IDENTIFIER_REJECT_RE = re.compile(r'[\s/\\@?#]|://')


def _parse_ipv4(text):
    """
    Parses a dotted-quad address into one integer.

    Args:
        text (str): Candidate address.

    Returns:
        int: The address as a 32-bit integer, or None when it is not a valid address.
    """
    match = _IPV4_RE.match(text)
    if match is None:
        return None
    value = 0
    for index in range(1, 5):
        part = match.group(index)
        # A leading zero is ambiguous (octal in some parsers), so it is rejected rather than guessed.
        if len(part) > 1 and part.startswith('0'):
            return None
        number = int(part)
        if number > 255:
            return None
        value = value * 256 + number
    return value


def _ipv6_groups(segment):
    """
    Splits one side of an IPv6 address into 16-bit groups.

    Args:
        segment (str): Text between colons, possibly empty for a `::` side.

    Returns:
        list: Group values, or None when the segment is malformed.
    """
    if segment == '':
        return []
    parts = segment.split(':')
    groups = []
    for index, part in enumerate(parts):
        if '.' in part:
            # An embedded IPv4 tail is only legal as the final part.
            if index != len(parts) - 1:
                return None
            embedded = _parse_ipv4(part)
            if embedded is None:
                return None
            groups.append(embedded // 65536)
            groups.append(embedded % 65536)
        else:
            if not _IPV6_GROUP_RE.match(part):
                return None
            groups.append(int(part, 16))
    return groups


def _parse_ipv6(text):
    """
    Parses an IPv6 address into one integer.

    Args:
        text (str): Candidate address.

    Returns:
        int: The address as a 128-bit integer, or None when it is not a valid address.
    """
    if not _IPV6_CHARS_RE.match(text) or ':' not in text:
        return None
    head = text
    tail = None
    double = text.find('::')
    if double != -1:
        # Only one `::` is legal: it stands for the one run of zero groups.
        if text.find('::', double + 1) != -1:
            return None
        head = text[:double]
        tail = text[double + 2:]
    head_groups = _ipv6_groups(head)
    tail_groups = [] if tail is None else _ipv6_groups(tail)
    if head_groups is None or tail_groups is None:
        return None
    if tail is None:
        if len(head_groups) != 8:
            return None
        groups = head_groups
    else:
        missing = 8 - len(head_groups) - len(tail_groups)
        if missing < 1:
            return None
        groups = head_groups + [0] * missing + tail_groups
    value = 0
    for group in groups:
        value = (value << 16) | group
    return value


def _format_ipv6(value):
    """
    Writes an IPv6 integer in canonical compressed form.

    Args:
        value (int): 128-bit address.

    Returns:
        str: The compressed address, lowercase.
    """
    groups = [(value >> (index * 16)) & 0xffff for index in range(7, -1, -1)]
    # Compress the longest run of zero groups, but only when it is at least two long.
    best_start = -1
    best_len = 0
    current_start = -1
    current_len = 0
    for index, group in enumerate(groups):
        if group == 0:
            if current_start == -1:
                current_start = index
                current_len = 0
            current_len += 1
            if current_len > best_len:
                best_start = current_start
                best_len = current_len
        else:
            current_start = -1
    hex_groups = ['{:x}'.format(group) for group in groups]
    if best_len < 2:
        return ':'.join(hex_groups)
    return '{}::{}'.format(
        ':'.join(hex_groups[:best_start]),
        ':'.join(hex_groups[best_start + best_len:]),
    )


def _parse_hostname(text):
    """
    Normalizes a hostname, or returns None when it is not one.

    Args:
        text (str): Candidate hostname.

    Returns:
        str: The lowercase hostname without a trailing dot, or None.
    """
    host = text.lower()
    if host.endswith('.'):
        host = host[:-1]
    if not host or len(host) > 253:
        return None
    for label in host.split('.'):
        if not _HOST_LABEL_RE.match(label):
            return None
    # A purely numeric name is a malformed address, not a hostname.
    if _NUMERIC_RE.match(host):
        return None
    return host


def parse_identifier(value):
    """
    Validates and normalizes an operator-supplied asset identifier.

    Args:
        value: Candidate identifier.

    Returns:
        dict: `{'ok': True, 'type': ..., 'canonical': ...}` or `{'ok': False, 'reason': ...}`.
    """
    text = str(value if value is not None else '').strip()
    if not text:
        return {'ok': False, 'reason': 'Enter an IP address or hostname.'}
    if len(text) > 255:
        return {'ok': False, 'reason': 'Identifier is too long.'}
    if _IDENTIFIER_REJECT_RE.search(text):
        return {'ok': False, 'reason': 'Enter a bare IP address or hostname, without a scheme, path, port or range.'}
    if _parse_ipv4(text) is not None:
        return {'ok': True, 'type': 'ipv4', 'canonical': text}
    if ':' in text:
        parsed = _parse_ipv6(text)
        if parsed is None:
            return {'ok': False, 'reason': 'Not a valid IPv6 address.'}
        return {'ok': True, 'type': 'ipv6', 'canonical': _format_ipv6(parsed)}
    host = _parse_hostname(text)
    if host is None:
        return {'ok': False, 'reason': 'Not a valid IPv4 address, IPv6 address or hostname.'}
    return {'ok': True, 'type': 'hostname', 'canonical': host}


def parse_scope_entry(value):
    """
    Validates one permitted-asset entry: address, CIDR block, hostname or `*.domain` wildcard.

    Args:
        value: Candidate scope entry.

    Returns:
        dict: `{'ok': True, 'canonical': ..., 'kind': ...}` or `{'ok': False, 'reason': ...}`.
    """
    text = str(value if value is not None else '').strip()
    if not text:
        return {'ok': False, 'reason': 'Empty scope entry.'}
    if text.startswith('*.'):
        host = _parse_hostname(text[2:])
        if not host:
            return {'ok': False, 'reason': '"{}" is not a valid wildcard hostname.'.format(text)}
        return {'ok': True, 'canonical': '*.{}'.format(host), 'kind': 'wildcard'}
    if '/' in text:
        address, _, bits_text = text.partition('/')
        if not _BITS_RE.match(bits_text):
            return {'ok': False, 'reason': '"{}" has an invalid prefix length.'.format(text)}
        bits = int(bits_text)
        if _parse_ipv4(address) is not None:
            if bits > 32:
                return {'ok': False, 'reason': '"{}" has an invalid prefix length.'.format(text)}
            return {'ok': True, 'canonical': '{}/{}'.format(address, bits), 'kind': 'ipv4-cidr'}
        parsed = _parse_ipv6(address)
        if parsed is not None:
            if bits > 128:
                return {'ok': False, 'reason': '"{}" has an invalid prefix length.'.format(text)}
            return {'ok': True, 'canonical': '{}/{}'.format(_format_ipv6(parsed), bits), 'kind': 'ipv6-cidr'}
        return {'ok': False, 'reason': '"{}" is not a valid CIDR block.'.format(text)}
    parsed = parse_identifier(text)
    if not parsed['ok']:
        return {'ok': False, 'reason': '"{}" is not a valid address, CIDR block or hostname.'.format(text)}
    return {'ok': True, 'canonical': parsed['canonical'], 'kind': parsed['type']}


def match_scope(identifier, scope):
    """
    Finds the permitted-asset entry that covers an identifier.

    Args:
        identifier (str): Asset identifier.
        scope (iterable): Permitted-asset entries.

    Returns:
        str: The matching entry exactly as the operator wrote it, or None when out of scope.
    """
    parsed = parse_identifier(identifier)
    if not parsed['ok']:
        return None
    for raw in scope:
        entry = parse_scope_entry(raw)
        if not entry['ok']:
            continue
        if entry['kind'] == 'wildcard':
            # `*.example.test` covers a name below it, not the bare domain itself.
            if parsed['type'] == 'hostname' and parsed['canonical'].endswith(entry['canonical'][1:]):
                return raw
        elif entry['kind'] == 'ipv4-cidr':
            if parsed['type'] != 'ipv4':
                continue
            address, _, bits_text = entry['canonical'].partition('/')
            bits = int(bits_text)
            size = 2 ** (32 - bits)
            base = _parse_ipv4(address)
            value = _parse_ipv4(parsed['canonical'])
            if base // size == value // size:
                return raw
        elif entry['kind'] == 'ipv6-cidr':
            if parsed['type'] != 'ipv6':
                continue
            address, _, bits_text = entry['canonical'].partition('/')
            shift = 128 - int(bits_text)
            base = _parse_ipv6(address)
            value = _parse_ipv6(parsed['canonical'])
            if base >> shift == value >> shift:
                return raw
        elif entry['canonical'] == parsed['canonical']:
            return raw
    return None


def split_identifiers(text):
    """
    Splits free text on commas, semicolons and whitespace into candidate identifiers.

    Args:
        text: Operator input.

    Returns:
        list: Non-empty candidate strings, in input order.
    """
    return [part for part in re.split(r'[\s,;]+', str(text if text is not None else '')) if part]
