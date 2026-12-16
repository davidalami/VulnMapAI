import ipaddress
from dataclasses import dataclass
from typing import Iterable, Optional

from constants import AttackModeConstants


class ScopeError(ValueError):
    """Raised when a scope entry, or the scope as a whole, is not usable."""


def normalize_host(host: str) -> str:
    """
    Reduces a user- or model-supplied host to a bare IP address string.

    Accepts a plain IPv4/IPv6 address and the convenient 'ip:port' IPv4 form, because that is how hosts
    appear in scan output. Hostnames are deliberately not resolved: resolving would let a name point at
    an in-scope address and then re-resolve elsewhere (DNS rebinding), so the operator must give an IP.

    Args:
        host (str): The host as supplied.

    Returns:
        str: The canonical IP address string.

    Raises:
        ScopeError: If the value is not an IP address, or is a hostname.
    """
    candidate = (host or "").strip()
    if not candidate:
        raise ScopeError(AttackModeConstants.EMPTY_TARGET)

    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass

    # 'ip:port' is common in scan output; split on the last colon so IPv6 literals are not mangled.
    if candidate.count(':') == 1:
        address, _, port = candidate.partition(':')
        try:
            ipaddress.ip_address(address)
        except ValueError:
            pass
        else:
            if port.isdigit() and 0 < int(port) <= 65535:
                return str(ipaddress.ip_address(address))

    raise ScopeError(AttackModeConstants.HOSTNAME_NOT_ALLOWED.format(host=candidate))


@dataclass(frozen=True)
class TargetScope:
    """
    The set of addresses an assessment may touch, as parsed from operator-supplied CIDRs and hosts.

    This is the outer boundary of the whole interactive mode: every action that reaches the network is
    checked against it, and nothing an LLM proposes can widen it, because parsing happens once at startup
    from operator input and the result is immutable.
    """

    networks: tuple

    @classmethod
    def parse(cls, entries: Iterable[str]) -> "TargetScope":
        """
        Builds a scope from operator-supplied CIDRs and addresses.

        Args:
            entries (Iterable[str]): Values such as '10.0.0.0/24' or '10.0.0.5'.

        Returns:
            TargetScope: A frozen scope containing one network per entry.

        Raises:
            ScopeError: If no entries were given or an entry is not valid CIDR/address text.
        """
        networks = []
        for entry in entries or []:
            text = (entry or "").strip()
            if not text:
                continue
            try:
                networks.append(ipaddress.ip_network(text, strict=False))
            except ValueError as error:
                raise ScopeError(AttackModeConstants.INVALID_SCOPE_ENTRY.format(entry=text)) from error

        if not networks:
            raise ScopeError(AttackModeConstants.SCOPE_REQUIRED)

        return cls(networks=tuple(networks))

    def contains(self, host: str) -> bool:
        """
        Reports whether a host is inside the authorized scope.

        Args:
            host (str): The host to check, in plain or 'ip:port' form.

        Returns:
            bool: True only if a supplied IP address falls within one of the scope networks.

        Raises:
            ScopeError: If the host is not an IP address, so a hostname cannot be treated as in scope.
        """
        address = ipaddress.ip_address(normalize_host(host))
        return any(address.version == network.version and address in network for network in self.networks)

    def describe(self) -> str:
        """
        Renders the scope for display and for inclusion in the planner prompt.

        Returns:
            str: A comma-separated list of the scope networks.
        """
        return ", ".join(str(network) for network in self.networks)

    def is_unbounded(self) -> bool:
        """
        Reports whether the scope authorizes every address, which usually means it was a mistake.

        Returns:
            bool: True when the scope contains a /0 network.
        """
        return any(network.prefixlen == 0 for network in self.networks)


def parse_scope(entries: Optional[Iterable[str]]) -> TargetScope:
    """
    Convenience wrapper so callers do not need to import both the class and ScopeError.

    Args:
        entries (Iterable[str]): Raw scope entries from the command line.

    Returns:
        TargetScope: The parsed scope.
    """
    return TargetScope.parse(entries)
