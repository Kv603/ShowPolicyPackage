"""Enrich eligible inventory rows with registration data for their lookup IP."""

import ipaddress
import json
import random
import re
import time
from functools import lru_cache
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen


TIMEOUT = 5
RATE_LIMIT_WAIT = 10


def _fields(cidrs="", owner="", asn="", status=None):
    if status is None:
        if not any((cidrs, owner, asn)):
            status = "ERROR"
        else:
            status = "OK" if all((cidrs, owner, asn)) else "PARTIAL"
    return dict(registry_cidrs=cidrs, owner=owner, asn=asn, lookup_status=status)


def _asns(value):
    """Some ASN services return a space-separated list for multi-origin routes."""
    if not isinstance(value, (list, tuple)):
        value = str(value or "").replace(",", " ").split()
    numbers = []
    for token in value:
        match = re.fullmatch(r"(?:AS)?([0-9]{1,10})", str(token).strip(), re.I)
        if match and 0 < int(match[1]) < 2**32:
            numbers.append(str(int(match[1])))
    return " ".join(dict.fromkeys(numbers))


def _cidrs(values, first, last, address):
    prefixes = []
    for value in values:
        try:
            prefix = ipaddress.ip_network(value)
            if prefix.version == address.version:
                prefixes.append(prefix)
        except ValueError:
            continue
    if not prefixes and first and last:
        try:
            start = ipaddress.ip_address(first)
            end = ipaddress.ip_address(last)
            prefixes = list(ipaddress.summarize_address_range(start, end))
        except (TypeError, ValueError):
            return ""
    if not any(address in prefix for prefix in prefixes):
        return ""
    return " ".join(str(prefix) for prefix in dict.fromkeys(prefixes))


def _library_fields(data, address):
    network = data.get("network") or {}
    values = (network.get("cidr") or "").replace(",", " ").split()
    cidrs = _cidrs(values, network.get("start_address"), network.get("end_address"), address)
    names = []
    objects = data.get("objects") or {}
    for handle in data.get("entities") or []:
        entity = objects.get(handle) or {}
        if "registrant" in (entity.get("roles") or []):
            name = (entity.get("contact") or {}).get("name")
            if isinstance(name, str) and name.strip():
                names.append(name.strip())
    return _fields(cidrs, " | ".join(dict.fromkeys(names)), _asns(data.get("asn")))


def _get_json(url):
    request = Request(url, headers={"Accept": "application/rdap+json, application/json"})
    for attempt in range(2):
        try:
            with urlopen(request, timeout=TIMEOUT) as response:
                return json.load(response)
        except HTTPError as exc:
            # Respect long or date-form Retry-After values by leaving the row
            # rate-limited rather than issuing another request prematurely.
            delay = exc.headers.get("Retry-After", str(RATE_LIMIT_WAIT))
            exc.close()
            if exc.code != 429 or attempt or not delay.isdecimal() or int(delay) > RATE_LIMIT_WAIT:
                raise
            time.sleep(int(delay))


def _bootstrap_services(version):
    bootstrap = _get_json(f"https://data.iana.org/rdap/ipv{version}.json")
    services = []
    for prefixes, urls in bootstrap["services"]:
        endpoint = next((url for url in urls if url.startswith("https://")), None)
        if endpoint:
            services.extend((ipaddress.ip_network(prefix), endpoint) for prefix in prefixes)
    # RFC 9224 specifies longest-prefix matching, irrespective of file order.
    return sorted(services, key=lambda service: service[0].prefixlen, reverse=True)


def _vcard_name(entity):
    card = entity.get("vcardArray") or []
    if not isinstance(card, list) or len(card) != 2 or card[0] != "vcard" or not isinstance(card[1], list):
        return ""
    for key in ("fn", "org"):
        for field in card[1]:
            if isinstance(field, list) and len(field) >= 4 and field[0] == key:
                value = field[3]
                if isinstance(value, list):
                    value = " ".join(part for part in value if isinstance(part, str))
                if isinstance(value, str) and value.strip():
                    return value.strip()
    return ""


def _authoritative_lookup(address, services):
    endpoint = next((url for prefix, url in services(address.version) if address in prefix), None)
    if endpoint is None:
        return _fields(status="ERROR")
    endpoint = endpoint.rstrip("/")
    data = _get_json(f"{endpoint}/ip/{address}")
    prefix_key = "v4prefix" if address.version == 4 else "v6prefix"
    values = [
        f"{block[prefix_key]}/{block['length']}"
        for block in data.get("cidr0_cidrs") or []
        if isinstance(block, dict) and prefix_key in block and "length" in block
    ]
    cidrs = _cidrs(values, data.get("startAddress"), data.get("endAddress"), address)
    names = []
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict) or "registrant" not in (entity.get("roles") or []):
            continue
        name = _vcard_name(entity)
        handle = entity.get("handle")
        if not name and isinstance(handle, str) and handle:
            # Some RIRs return only the registrant's handle in the IP record.
            # Keep the network data even when this extra request fails.
            try:
                contact = _get_json(f"{endpoint}/entity/{quote(handle, safe='')}")
                if isinstance(contact, dict):
                    name = _vcard_name(contact)
            except (OSError, HTTPException, ValueError):
                pass
        if name:
            names.append(name)
    asn = _asns(data.get("arin_originas0_originautnums"))
    return _fields(cidrs, " | ".join(dict.fromkeys(names)), asn)


def _lookup(address, services, ipwhois):
    from dns.exception import DNSException

    errors = ipwhois.exceptions
    try:
        try:
            client = ipwhois.IPWhois(str(address), timeout=TIMEOUT)
            data = client.lookup_rdap(
                depth=0, retry_count=1, rate_limit_timeout=RATE_LIMIT_WAIT,
                inc_nir=False, get_asn_description=False,
            )
        except (
            DNSException, errors.IPDefinedError, errors.ASNLookupError,
            errors.ASNRegistryError, errors.ASNParseError,
        ):
            # ipwhois can reject an IANA global exception at construction, or
            # fail ASN discovery before it ever contacts the address registry.
            return _authoritative_lookup(address, services)
        return _library_fields(data, address)
    except (errors.HTTPRateLimitError, errors.WhoisRateLimitError):
        return _fields(status="RATE_LIMITED")
    except HTTPError as exc:
        return _fields(status="RATE_LIMITED" if exc.code == 429 else "ERROR")
    except (errors.BaseIpwhoisException, OSError, HTTPException, ValueError, TypeError, KeyError, AttributeError):
        return _fields(status="ERROR")


def enrich_registry(rows, *, track=iter):
    """Enrich matching rows in place, looking up unique IPs in shuffled order."""
    rows_by_ip = {}
    for row in rows:
        if row["lookup_ip"]:
            rows_by_ip.setdefault(row["lookup_ip"], []).append(row)
    if not rows_by_ip:
        return
    addresses = list(rows_by_ip)
    random.shuffle(addresses)
    try:
        import ipwhois
        import ipwhois.exceptions
    except ImportError as exc:
        raise RuntimeError("Registry lookups require ipwhois. Install the inventory requirements.") from exc

    services = lru_cache(maxsize=2)(_bootstrap_services)
    for ip in track(addresses):
        result = _lookup(ipaddress.ip_address(ip), services, ipwhois)
        for row in rows_by_ip[ip]:
            row.update(result)
