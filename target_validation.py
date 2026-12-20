"""Validation helpers for GhostRecon scan targets."""

import ipaddress
import re

_DOMAIN_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def is_valid_ip_or_domain(target: str) -> bool:
    """Return whether *target* is a valid IPv4 address or DNS-style domain.

    IPv6 addresses, CIDR ranges, hostnames without a dot, and surrounding
    whitespace are intentionally not accepted by the interactive prompt.
    """
    if not isinstance(target, str) or not target or target != target.strip():
        return False

    try:
        ipaddress.IPv4Address(target)
        return True
    except ipaddress.AddressValueError:
        pass

    domain = target[:-1] if target.endswith(".") else target
    if not domain or len(domain) > 253:
        return False

    labels = domain.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        return False

    top_level_label = labels[-1]
    return len(top_level_label) >= 2 and (
        top_level_label.isalpha() or top_level_label.lower().startswith("xn--")
    )
