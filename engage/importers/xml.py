"""A minimal, defensive XML element reader for importer use.

It reads elements and attributes only: no DTD processing, and no entity expansion beyond the
five predefined entities and numeric character references. Depth and node count are bounded, so
a hostile document cannot exhaust the process. A document that declares entities is refused
outright rather than parsed.
"""

from __future__ import annotations

import re

MAX_NODES = 200_000
MAX_DEPTH = 64

_ENTITY_DECL_RE = re.compile(r'<!ENTITY', re.IGNORECASE)
_REFERENCE_RE = re.compile(r'&(#x[0-9a-fA-F]{1,6}|#\d{1,7}|lt|gt|amp|quot|apos);')
_PI_RE = re.compile(r'<\?[\s\S]*?\?>')
_COMMENT_RE = re.compile(r'<!--[\s\S]*?-->')
_DOCTYPE_RE = re.compile(r'<!DOCTYPE[^>\[]*(\[[\s\S]*?\])?\s*>', re.IGNORECASE)
_CDATA_RE = re.compile(r'<!\[CDATA\[[\s\S]*?\]\]>')
_TAG_RE = re.compile(
    r'<(\/?)([A-Za-z_][\w:.-]*)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|\'[^\']*\'))*)\s*(\/?)>')
_ATTR_RE = re.compile(r'([\w:.-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')')

_PREDEFINED = {'lt': '<', 'gt': '>', 'amp': '&', 'quot': '"', 'apos': "'"}


class XmlError(Exception):
    """A document that cannot be read safely."""


def decode_xml(text):
    """
    Resolves the predefined entities and numeric character references.

    Args:
        text (str): Raw text.

    Returns:
        str: Decoded text. Unknown or out-of-range references become U+FFFD.
    """
    def replace(match):
        reference = match.group(1)
        if reference in _PREDEFINED:
            return _PREDEFINED[reference]
        code = int(reference[2:], 16) if reference[1] == 'x' else int(reference[1:], 10)
        if code > 0x10FFFF or (code < 0x20 and code not in (9, 10, 13)):
            return '\ufffd'
        try:
            return chr(code)
        except (ValueError, OverflowError):
            return '\ufffd'

    return _REFERENCE_RE.sub(replace, text)


class Element:
    """One XML element with its attributes and children."""

    __slots__ = ('name', 'attrs', 'children')

    def __init__(self, name, attrs=None):
        self.name = name
        self.attrs = attrs or {}
        self.children = []

    def __repr__(self):
        return 'Element({!r}, {} children)'.format(self.name, len(self.children))


def parse_xml(source):
    """
    Parses an XML document into an element tree.

    Args:
        source (str): The document.

    Returns:
        Element: A synthetic `#document` root whose children are the top-level elements.

    Raises:
        XmlError: When the document declares entities, is unbalanced, nests too deeply,
            has too many elements, or contains none.
    """
    if _ENTITY_DECL_RE.search(source):
        raise XmlError('XML entity declarations are not accepted.')
    text = _PI_RE.sub('', source)
    text = _COMMENT_RE.sub('', text)
    text = _DOCTYPE_RE.sub('', text)
    text = _CDATA_RE.sub('', text)
    root = Element('#document')
    stack = [root]
    count = 0
    for match in _TAG_RE.finditer(text):
        closing, name, raw_attrs, self_closing = match.groups()
        if closing:
            if len(stack) < 2 or stack[-1].name != name:
                raise XmlError('Unbalanced closing tag </{}>.'.format(name))
            stack.pop()
            continue
        count += 1
        if count > MAX_NODES:
            raise XmlError('XML document has too many elements.')
        attrs = {}
        for attribute in _ATTR_RE.finditer(raw_attrs):
            attrs[attribute.group(1)] = decode_xml(attribute.group(2) if attribute.group(2) is not None
                                                   else attribute.group(3))
        node = Element(name, attrs)
        stack[-1].children.append(node)
        if not self_closing:
            if len(stack) >= MAX_DEPTH:
                raise XmlError('XML document is nested too deeply.')
            stack.append(node)
    if len(stack) != 1:
        raise XmlError('Unclosed element <{}>.'.format(stack[-1].name))
    if not root.children:
        raise XmlError('No XML elements found.')
    return root


def children_of(node, name):
    """
    Args:
        node (Element): Parent element.
        name (str): Child element name.

    Returns:
        list: Matching children, in document order.
    """
    return [child for child in node.children if child.name == name]


def child_of(node, name):
    """
    Args:
        node (Element): Parent element.
        name (str): Child element name.

    Returns:
        Element: The first matching child, or None.
    """
    for child in node.children:
        if child.name == name:
            return child
    return None
