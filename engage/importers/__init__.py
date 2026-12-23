"""Result importers.

Each importer turns one documented artifact format into the common normalized record schema, and
reports its format and version, its limitations, parse warnings and unsupported records.

Importers only parse. They never execute anything, fetch anything, or decide that an observation
is a finding.
"""
