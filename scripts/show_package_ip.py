"""Build and validate IP inventory rows from Check Point object dictionaries."""

import csv
import re
import sys
from bisect import bisect_right
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from operator import itemgetter
from pathlib import Path


IP_FIELDS = (
    "address", "prefix_length", "object_cidr", "reserved",
    "iana_assignment", "lookup_ip", "registry_cidrs", "owner", "asn", "lookup_status",
    "range_first", "range_last", "comment",
)

# Match complete address-shaped tokens within labels such as "Branch-10.2.3.4".
# ipaddress validates the candidate's octets, hextets, family and prefix length.
_IP = r"(?:[0-9]+(?:\.[0-9]+){3}|(?=[0-9a-f]*:[0-9a-f]*:)[0-9a-f:.]+)"
_LEFT = r"(?<![a-z0-9:.%/])"
_RIGHT = r"(?![a-z0-9:.%/])"
_NAME_PATTERNS = {
    kind: re.compile(_LEFT + pattern + _RIGHT, re.IGNORECASE | re.ASCII)
    for kind, pattern in {
        "host": rf"({_IP})(?:\s*-\s*({_IP}|[0-9]+))?",
        "network": rf"({_IP})/([0-9]+)",
        "address-range": rf"({_IP})\s*-\s*({_IP}|[0-9]+)",
    }.items()
}


def _named_fields(kind, first, match):
    """Translate a name convention into expected Check Point field values."""
    version = first.version
    if kind == "host":
        return {f"ipv{version}-address": first}
    if kind == "network":
        net = ip_network((first, int(match[2])), strict=True)
        fields = {f"subnet{version}": first, f"mask-length{version}": net.prefixlen}
        if version == 4:
            fields["subnet-mask"] = net.netmask
        return fields

    end = match[2]
    if version == 4 and end.isdecimal():
        end = str(first).rsplit(".", 1)[0] + "." + end
    last = ip_address(end)
    if first.version != last.version or first > last:
        raise ValueError("expected ordered endpoints of the same address family")
    return {f"ipv{version}-address-first": first, f"ipv{version}-address-last": last}


def _compare_fields(obj, fields):
    comments = []
    for key, expected in fields.items():
        actual = obj.get(key)
        if actual in (None, ""):
            # Check Point can represent an IPv4 mask either way.
            alternate = {"subnet-mask": "mask-length4", "mask-length4": "subnet-mask"}.get(key)
            if alternate and obj.get(alternate) not in (None, ""):
                continue
            actual = "<missing>"
        if isinstance(expected, int):
            matches = str(actual) == str(expected)
        else:
            try:
                matches = isinstance(actual, str) and ip_address(actual) == expected
            except ValueError:
                matches = False
        if not matches:
            comments.append(f"Name implies {key}={expected}, configured {key}={actual}")
    return comments


def _name_comments(obj):
    comments = {4: [], 6: []}
    candidates = {4: [], 6: []}
    name = obj.get("name")
    if not isinstance(name, str):
        return comments
    kind = obj["type"]
    for match in _NAME_PATTERNS[kind].finditer(name):
        try:
            first = ip_address(match[1])
        except ValueError:
            # A dotted quad or CIDR/range expression is identifiable even
            # when an octet is out of bounds. Avoid flagging times in labels.
            if kind != "host" or "." in match[1] or "::" in match[1] or match[1].count(":") >= 7:
                version = 6 if ":" in match[1] else 4
                comments[version].append(f"Invalid IPv{version} address '{match[1]}' in name")
            continue
        if kind == "host" and match[2] is not None:
            comments[first.version].append(f"Ambiguous host name contains range expression '{match[0]}'")
            continue
        try:
            fields = _named_fields(kind, first, match)
        except ValueError as exc:
            comments[first.version].append(f"Invalid {kind} in name '{match[0]}' ({exc})")
            continue
        if fields not in candidates[first.version]:
            candidates[first.version].append(fields)
    for version, choices in candidates.items():
        if len(choices) == 1:
            comments[version].extend(_compare_fields(obj, choices[0]))
        elif len(choices) > 1:
            comments[version].append(f"Ambiguous name contains multiple IPv{version} {kind} values")
    return comments


def _assignment_spans(rules):
    """Split the registry into spans where the most specific assignment is constant."""
    starts = {0}
    for _, first, last, _, _ in rules:
        starts.update((first, last + 1))

    rules.sort(reverse=True)  # More specific prefixes override broader allocations.
    spans = []
    for start in sorted(starts):
        eligible, name = True, ""
        for _, first, last, is_public, assignment in rules:
            if first <= start <= last:
                eligible, name = is_public, assignment
                break
        spans.append((start, eligible, name))
    return tuple(spans)


def compile_assignments(path):
    """Read the registry once for a source run or a PyInstaller build."""
    rules = {4: [], 6: []}
    seen = set()
    with path.open(encoding="utf-8", newline="") as registry:
        reader = csv.reader(registry, strict=True)
        try:
            if next(reader, None) != ["prefix", "lookup_eligible", "assignment"]:
                raise ValueError("expected prefix,lookup_eligible,assignment header")
            for cidr, eligible, name in reader:
                prefix = ip_network(cidr)
                if prefix in seen:
                    raise ValueError(f"duplicate prefix {cidr}")
                seen.add(prefix)
                # Public IPv6 allocations can intentionally have no designation.
                if eligible not in ("yes", "no"):
                    raise ValueError("expected yes or no for lookup_eligible")
                rules[prefix.version].append((
                    prefix.prefixlen, int(prefix.network_address), int(prefix.broadcast_address),
                    eligible == "yes", name,
                ))
            if not all(rules.values()):
                raise ValueError("expected both IPv4 and IPv6 assignments")
        except (ValueError, csv.Error) as exc:
            raise RuntimeError(f"{path}:{reader.line_num}: {exc}") from exc
    return {version: _assignment_spans(entries) for version, entries in rules.items()}


@lru_cache(maxsize=1)
def _assignment_tables():
    if getattr(sys, "frozen", False):
        from _show_package_iana import TABLES
        return TABLES
    return compile_assignments(Path(__file__).with_name("iana_address_assignments.csv"))


def _classify(first_address, last_address):
    first, last = int(first_address), int(last_address)
    spans = _assignment_tables()[first_address.version]
    index = bisect_right(spans, first, key=itemgetter(0)) - 1
    lookup_ip = ""
    includes_reserved = False
    assignments = {}
    for start, eligible, name in spans[index:]:
        if start > last:
            break
        if name:
            assignments[name] = None
        if eligible:
            if not lookup_ip:
                # Use the original address family even for low IPv6 integers.
                lookup_ip = str(type(first_address)(max(first, start)))
        else:
            includes_reserved = True
    names = " | ".join(assignments)
    reserved = "no"
    if includes_reserved:
        reserved = "mixed" if lookup_ip else "yes"
    return {
        "reserved": reserved,
        "iana_assignment": names,
        "lookup_ip": lookup_ip,
        "owner": "" if lookup_ip else names,
        "lookup_status": "" if lookup_ip else "IANA_ONLY",
    }


def _parse_network(obj, version, address):
    network_type = IPv4Network if version == 4 else IPv6Network
    if not isinstance(address, str) or "%" in address:
        raise ValueError("Expected an IP address without a zone identifier")
    if obj["type"] == "host":
        return network_type(ip_address(address))

    length = obj.get(f"mask-length{version}")
    dotted_mask = obj.get("subnet-mask") if version == 4 else None
    mask = length if length not in (None, "") else dotted_mask
    if mask in (None, ""):
        raise ValueError("Missing network mask")
    network = network_type((address, str(mask)), strict=False)
    if dotted_mask not in (None, "") and str(network.netmask) != dotted_mask:
        raise ValueError("Invalid or conflicting subnet mask")
    return network


def _range_fields(obj, version, row):
    endpoints = []
    problems = []
    for side in ("first", "last"):
        key = f"ipv{version}-address-{side}"
        value = obj.get(key)
        if value in (None, ""):
            problems.append(f"Missing {key}")
            continue
        row[f"range_{side}"] = value
        try:
            if not isinstance(value, str) or "%" in value:
                raise ValueError
            endpoint = ip_address(value)
            if endpoint.version != version:
                raise ValueError
        except ValueError:
            problems.append(f"Invalid {key}={value}")
        else:
            endpoints.append(endpoint)
    if problems:
        raise ValueError(". ".join(problems))
    first, last = endpoints
    if first > last:
        raise ValueError(f"Configured IPv{version} range is reversed ({first} through {last})")
    return first, last


def build_ip_rows(obj):
    """Yield one row per configured family, retaining malformed inputs for inspection."""
    kind = obj.get("type")
    if not isinstance(kind, str) or kind not in _NAME_PATTERNS:
        return
    comments = _name_comments(obj)
    rows = {}
    for version in (4, 6):
        address_key = f"ipv{version}-address" if kind == "host" else f"subnet{version}"
        keys = [address_key]
        if kind == "address-range":
            keys = [f"ipv{version}-address-first", f"ipv{version}-address-last"]
        elif kind == "network":
            keys.append(f"mask-length{version}")
            if version == 4:
                keys.append("subnet-mask")
        if all(obj.get(key) in (None, "") for key in keys):
            continue
        row = dict.fromkeys(IP_FIELDS, "")
        row["object_type"] = kind
        rows[version] = row
        try:
            if kind == "address-range":
                first, last = _range_fields(obj, version, row)
            else:
                row["address"] = obj.get(address_key, "")
                network = _parse_network(obj, version, row["address"])
                row.update(prefix_length=network.prefixlen, object_cidr=str(network))
                first, last = network.network_address, network.broadcast_address
        except ValueError as exc:
            row["lookup_status"] = "INVALID_ADDRESS"
            comments[version].append(str(exc))
        else:
            row.update(_classify(first, last))

    if not rows:
        row = dict.fromkeys(IP_FIELDS, "")
        row.update(object_type=kind, lookup_status="INVALID_ADDRESS")
        row["comment"] = ". ".join(comments[4] + comments[6]) or "Missing configured IP address fields"
        yield row
        return
    # If the name advertises an absent family, carry that finding on the existing row.
    for version, row in rows.items():
        other_version = 6 if version == 4 else 4
        notes = list(comments[version])
        if other_version not in rows:
            notes.extend(comments[other_version])
        row["comment"] = ". ".join(notes)
        yield row
