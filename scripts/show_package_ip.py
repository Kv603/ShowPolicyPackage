"""Build host and network inventory rows from Check Point object dictionaries."""

import csv
from bisect import bisect_right
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from operator import itemgetter
from pathlib import Path


IP_FIELDS = (
    "object_type", "address", "prefix_length", "object_cidr", "reserved",
    "iana_assignment", "lookup_ip", "registry_cidrs", "owner", "asn", "lookup_status",
)


@lru_cache(maxsize=2)
def _assignment_spans(version):
    """Split the registry into spans where the most specific assignment is constant."""
    starts = {0}
    rules = []
    with Path(__file__).with_name("iana_address_assignments.csv").open(
        encoding="utf-8", newline=""
    ) as registry:
        for row in csv.DictReader(registry):
            prefix = ip_network(row["prefix"])
            if prefix.version != version:
                continue
            first, last = int(prefix.network_address), int(prefix.broadcast_address)
            starts.update((first, last + 1))
            rules.append((prefix.prefixlen, first, last, row["lookup_eligible"] == "yes", row["assignment"]))

    rules.sort(reverse=True)  # More specific prefixes override broader allocations.
    spans = []
    for start in sorted(starts):
        eligible, name = True, ""
        for _, first, last, is_public, assignment in rules:
            if first <= start <= last:
                eligible, name = is_public, assignment
                break
        spans.append((start, eligible, name))
    return spans


def _classify(network):
    first, last = int(network.network_address), int(network.broadcast_address)
    spans = _assignment_spans(network.version)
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
                lookup_ip = str(type(network.network_address)(max(first, start)))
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


def build_ip_rows(obj):
    """Yield one row per configured family, retaining malformed inputs for inspection."""
    kind = obj.get("type")
    if kind not in ("host", "network"):
        return
    found = False
    for version in (4, 6):
        key = f"ipv{version}-address" if kind == "host" else f"subnet{version}"
        address = obj.get(key)
        if address in (None, ""):
            continue
        found = True
        row = dict.fromkeys(IP_FIELDS, "")
        row.update(object_type=kind, address=address)
        try:
            network = _parse_network(obj, version, address)
        except ValueError:
            row["lookup_status"] = "INVALID_ADDRESS"
        else:
            row.update(prefix_length=network.prefixlen, object_cidr=str(network))
            row.update(_classify(network))
        yield row
    if not found:
        row = dict.fromkeys(IP_FIELDS, "")
        row.update(object_type=kind, lookup_status="INVALID_ADDRESS")
        yield row
