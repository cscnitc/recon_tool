"""
scope/allowlist.
empty allowlist is an error, right?
only IPv4/hostname are supported.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path


class ScopeError(ValueError):
    """scope or target validation has failed"""


@dataclass(frozen=True)
class ScopeEntry:
    kind: str   # "host" / "cidr"
    value: str


def normalize_host(value: str) -> str:
    """
    rejects NUL bytes, whitespace/control characters, CIDR targets, IPv6, malformed dotted IPv4, URLs/paths/ports, Invalid DNS labels
    and normalizes host
    """
    if not isinstance(value, str):
        raise TypeError("target must be a string")
    if not value:
        raise ValueError("target is empty")
    if "\x00" in value:
        raise ValueError("target contains NUL byte")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("target contains control characters")
    if any(ch.isspace() for ch in value):
        raise ValueError("target contains whitespace")
    if "/" in value:
        raise ValueError("CIDR targets shoudl be expanded before Dev4")
    if any(ch in value for ch in "/?#@\\") or "://" in value:
        raise ValueError("expected hostname or IPv4, not URL/path")

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None

    if isinstance(address, ipaddress.IPv6Address):
        raise ValueError("IPv6 is unsupported for now")
    if isinstance(address, ipaddress.IPv4Address):
        return str(address)

    if ":" in value:
        raise ValueError("invalid IPv6 or host:port input")

    # malformed dotted IPv4
    if (all(ch in "0123456789." for ch in value) and value.count(".") == 3):
        raise ValueError("invalid IPv4 address")

    # single trailing DNS root dot accepted
    hostname = value.removesuffix(".")
    if not hostname or len(hostname) > 253:
        raise ValueError("invalid hostname length")

    # ascii-compatible idna form
    try:
        hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid IDNA hostname") from exc

    for label in hostname.split("."):
        if (not label or len(label) > 63 or
            label.startswith("-") or label.endswith("-")
            or any(not (c.isalnum() or c == "-") for c in label)):
            raise ValueError("invalid DNS label")

    return hostname


def _load_scope(scope_file: str | Path) -> tuple[list[ScopeEntry], list[str]]:
    """load and normalize one IPv4/hostname allowlist per line"""

    path = Path(scope_file)
    if not path.is_file():
        raise ScopeError(f"scope file missing or not a file: {path}")

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ScopeError(f"cant read scope file: {exc}") from exc

    entries: list[ScopeEntry] = []
    notes: list[str] = []
    seen: set[tuple[str, str]] = set()

    for line_number, line in enumerate(lines, start=1):

        # full-line and inline comments.
        raw = line.split("#", 1)[0].strip()

        if not raw:
            continue

        # URL entry
        if "://" in raw:
            notes.append(f"scope line {line_number}: URL entry ignored")
            continue

        # CIDR entry
        if "/" in raw:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                notes.append(f"scope line {line_number}: malformed CIDR ignored")
                continue
            if isinstance(network, ipaddress.IPv6Network):
                notes.append(f"scope line {line_number}: IPv6 CIDR ignored")
                continue
            entry = ScopeEntry("cidr", str(network))

        # host entry
        else:
            try:
                address = ipaddress.ip_address(raw)
            except ValueError:
                address = None

            if isinstance(address, ipaddress.IPv6Address):
                notes.append(f"scope line {line_number}: IPv6 address ignored")
                continue

            if isinstance(address, ipaddress.IPv4Address):
                entry = ScopeEntry("host", str(address))

            else:
                try:
                    hostname = normalize_host(raw)
                except ValueError as exc:
                    notes.append(f"scope line {line_number}: invalid entry ignored: {exc}")
                    continue

                entry = ScopeEntry("host", hostname)

        key = (entry.kind, entry.value)
        if key not in seen:
            seen.add(key)
            entries.append(entry)

    # empty scope doesnt mean unrestricted access, right?
    if not entries:
        raise ScopeError("scope contains no usable IPv4/hostname entries")

    return entries, notes

def load_scope(scope_file: str | Path) -> tuple[list[ScopeEntry], list[str]]:
    """public wrapper needed by pipeline when validating discovered URLs"""
    return _load_scope(scope_file)


def is_in_scope(target, scope_entries):
    """target in scope?"""

    host = normalize_host(target)

    try:
        target_ip = ipaddress.IPv4Address(host)
    except ValueError:
        target_ip = None

    for entry in scope_entries:

        if entry.kind == "cidr":
            # restrict membership to IPv4
            if target_ip is None:
                continue
            network = ipaddress.IPv4Network(entry.value, strict=False)
            if target_ip in network:
                # exclude network and broadcast addresses
                if (target_ip == network.network_address or target_ip == network.broadcast_address):
                    continue
                return True
            continue

        # entry.kind == "host"
        try:
            entry_ip = ipaddress.IPv4Address(entry.value)
        except ValueError:
            entry_ip = None

        # ip literal
        if target_ip is not None or entry_ip is not None:
            if (target_ip is not None and entry_ip is not None
                and target_ip == entry_ip):
                return True
            continue
        # dns label
        if (host == entry.value or host.endswith("." + entry.value)):
            return True

    return False


def check_targets(targets, scope_file, mode):
    """
    mode == audit ? Out-of-scope target -> error.
    mode == CTF ? Out-of-scope hostname/IPv4 -> warning and continue.
    both:
        CIDR target -> error.
        IPv6 target -> error.
        Missing or unusable scope -> error.
    return:
        (kept_targets, notes)
    """
    if mode not in {"audit", "ctf"}:
        raise ScopeError(f"unsupported mode: {mode}")

    entries, notes = _load_scope(scope_file)
    kept: list[str] = []
    seen: set[str] = set()

    for index, raw in enumerate(targets, start=1):
        try:
            target = normalize_host(raw)
        except ValueError as exc:
            raise ScopeError(f"invalid target #{index}: {exc}") from exc

        if target in seen:
            notes.append(f"duplicate target ignored: {target}")
            continue
        seen.add(target)

        if is_in_scope(target, entries):
            kept.append(target)
        elif mode == "audit":
            raise ScopeError(f"target out of scope in audit mode: {target}")
        else:
            notes.append(f"CTF scope warning: keeping out-of-scope target: {target}")
            kept.append(target)

    if not kept:
        raise ScopeError("no usable targets to process")

    return kept, notes
