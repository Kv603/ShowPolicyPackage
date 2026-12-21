"""Report invalid, parked or unverifiable domains from text and exporter CSV files."""

import argparse
import csv
import heapq
import ipaddress
import random
import socket
import sys
import time
from collections import defaultdict
from contextlib import nullcontext
from pathlib import Path
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import idna
import requests
import tldextract
from tqdm import tqdm


BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
# Prefer IANA if a registry publishes an entry or changes its service.
RDAP_FALLBACKS = {
    "ch": "https://rdap.nic.ch/",
    "co": "https://rdap.registry.co/co/",
    "de": "https://rdap.denic.de/",
    "io": "https://rdap.identitydigital.services/rdap/",
    "me": "https://rdap.identitydigital.services/rdap/",
    "sh": "https://rdap.identitydigital.services/rdap/",
    "us": "https://rdap.nic.us/",
    "ws": "https://rdap.website.ws/",
}
WHOIS_SERVERS = {"ug": "whois.co.ug", "eu": "whois.eu"}
REGISTRY_INTERVAL = 1.0
TLD_FILE = Path(__file__).with_name("iana_tlds.txt")
EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), include_psl_private_domains=False)
PARKING = {
    frozenset(("ns1.sedoparking.com", "ns2.sedoparking.com")),
    frozenset(("ns1.afternic.com", "ns2.afternic.com")),
}


def read_names(path):
    source = path.open(encoding="utf-8-sig", newline="") if path else nullcontext(sys.stdin)
    with source as stream:
        first = next(stream, "").removeprefix("\ufeff")
        headers = [s.strip().lower() for s in next(csv.reader([first]))]
        columns = [i for i, field in enumerate(headers) if field in ("dns_name", "hostname")]
        if not columns:
            if path and path.suffix.lower() == ".csv":
                raise ValueError("CSV requires a dns_name or hostname column")
            yield first
            yield from stream
            return
        for row in csv.reader(stream, strict=True):
            for i in columns:
                if i < len(row):
                    yield row[i]


def clean_name(raw):
    name = raw.strip().strip(".").strip().lower()
    if not name or not name.strip("."):
        return ""
    try:
        ipaddress.ip_address(name)
        return ""
    except ValueError:
        pass
    try:
        return idna.encode(name, uts46=True).decode("ascii")
    except idna.IDNAError:
        # Preserve malformed names so an invalid final label gets INVALID_TLD.
        return name


def domain_for(name, tlds):
    labels = name.split(".")
    if labels[-1] not in tlds:
        return ".".join(labels[-2:]), "INVALID_TLD"
    try:
        idna.encode(name)
    except idna.IDNAError:
        return "", "INVALID_NAME"
    domain = EXTRACT(name).top_domain_under_public_suffix
    return (domain, "") if domain else ("", "INVALID_DOMAIN")


def fetch(session, url):
    """Retry a transient transport or server error once. Respect rate limits."""
    for attempt in range(2):
        try:
            response = session.get(url, timeout=8)
            if response.status_code == 429:
                return "REGISTRY_RATE_LIMITED", None
            if response.status_code < 500:
                return "", response
            error = "REGISTRY_UNAVAILABLE"
        except requests.Timeout:
            error = "REGISTRY_TIMEOUT"
        except requests.RequestException:
            error = "REGISTRY_UNAVAILABLE"
        if not attempt:
            time.sleep(0.5)
    return error, None


def registry_directory(session):
    error, response = fetch(session, BOOTSTRAP)
    servers = {}
    if not error and response.status_code == 200:
        try:
            for suffixes, urls in response.json()["services"]:
                base = next((url for url in urls if url.startswith("https://")), None)
                if base:
                    servers.update(dict.fromkeys(suffixes, base))
        except (ValueError, TypeError, KeyError, AttributeError):
            return {}, "REGISTRY_UNAVAILABLE"
        if servers:
            return servers, "REGISTRY_UNSUPPORTED"
    return {}, error or "REGISTRY_UNAVAILABLE"


def whois_registration(domain, tld):
    try:
        with socket.create_connection((WHOIS_SERVERS[tld], 43), timeout=8) as sock:
            sock.sendall((domain + "\r\n").encode("ascii"))
            with sock.makefile("rb") as stream:
                text = stream.read(65536).decode("utf-8", errors="replace").lower()
    except TimeoutError:
        return "REGISTRY_TIMEOUT"
    except OSError:
        return "REGISTRY_UNAVAILABLE"

    # Both registries echo the requested name even on negative responses.
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields.setdefault(key.strip(), value.strip())
    if tld == "eu":
        if fields.get("domain") != domain:
            return "REGISTRY_UNAVAILABLE"
        if fields.get("status") == "available":
            return "UNREGISTERED"
        # EURid redacts registrant data even for active registrations.
        if "registrar" in fields and fields.get("name"):
            return ""
        return "REGISTRY_UNAVAILABLE"
    if fields.get("domain name") != domain:
        return "REGISTRY_UNAVAILABLE"
    if ">>> domain not found" in text:
        return "UNREGISTERED"
    if ">>> this domain violates registry policy" in text:
        return "REGISTRY_POLICY"
    if fields.get("status") and fields.get("registered on"):
        return ""
    return "REGISTRY_UNAVAILABLE"


def rdap_base(domain, servers):
    tld = domain.rsplit(".", 1)[1]
    return servers.get(tld) or RDAP_FALLBACKS.get(tld)


def registration(domain, session, directory):
    servers, missing = directory
    tld = domain.rsplit(".", 1)[1]
    base = rdap_base(domain, servers)
    if not base and tld in WHOIS_SERVERS:
        return whois_registration(domain, tld)
    if not base:
        return missing
    url = base.rstrip("/") + "/domain/" + domain
    error, response = fetch(session, url)
    if error:
        return error
    # These endpoints return non-JSON 404 responses for missing domains.
    if (tld in ("ch", "ws") and base == RDAP_FALLBACKS[tld] and response.status_code == 404
            and response.url == url and response.text.strip() == ("" if tld == "ch" else "404 Not found")):
        return "UNREGISTERED"
    try:
        data = response.json()
        if response.status_code == 404 and data.get("errorCode") == 404:
            return "UNREGISTERED"
        if response.status_code == 200 and data.get("ldhName", "").lower().rstrip(".") == domain:
            return ""
    except (ValueError, AttributeError):
        pass
    return "REGISTRY_UNAVAILABLE"


def dns_check(domain):
    for lifetime in (5, 10):
        try:
            answer = dns.resolver.resolve(domain + ".", "NS", search=False, lifetime=lifetime)
            names = frozenset(str(record.target).lower().rstrip(".") for record in answer)
            return "PARKED" if names in PARKING else ""
        except dns.resolver.NoAnswer:
            # NOERROR with no NS record still establishes DNS presence.
            return ""
        except dns.resolver.NXDOMAIN:
            return "NXDOMAIN"
        except dns.exception.Timeout:
            error = "DNS_TIMEOUT"
        except (dns.exception.DNSException, OSError):
            error = "DNS_UNAVAILABLE"
    return error


def lookup_order(domains, servers):
    """Alternate the largest remaining queues, grouping shared RDAP hosts together."""
    queues = defaultdict(list)
    for domain in domains:
        base = rdap_base(domain, servers)
        host = urlsplit(base).hostname if base else WHOIS_SERVERS.get(domain.rsplit(".", 1)[1], "")
        queues[host].append(domain)
    heap = []
    for host, queue in queues.items():
        random.shuffle(queue)
        heapq.heappush(heap, (-len(queue), random.random(), host))
    previous = None
    while heap or previous:
        count, _, host = heapq.heappop(heap) if heap else previous
        if previous and previous[2] != host:
            heapq.heappush(heap, previous)
        yield host, queues[host].pop()
        previous = (count + 1, random.random(), host) if count < -1 else None


def validate(names, session, *, progress=False, verbose=False):
    tlds = {line.lower() for line in TLD_FILE.read_text(encoding="ascii").splitlines()
            if line and not line.startswith("#")}
    unique = dict.fromkeys(filter(None, map(clean_name, names)))
    groups = defaultdict(list)
    failures = {}
    for name in unique:
        domain, reason = domain_for(name, tlds)
        if reason:
            failures[name] = (domain, reason)
            if verbose:
                tqdm.write(f"{name} -> {domain or '-'} {reason}", file=sys.stderr)
        else:
            groups[domain].append(name)

    directory = registry_directory(session) if groups else ({}, "")
    next_allowed = {}
    limited = set()
    for host, domain in tqdm(lookup_order(groups, directory[0]), total=len(groups),
                             desc="Validating domains", unit="domain", ascii=True,
                             disable=not progress, file=sys.stderr):
        if host in limited:
            status = "REGISTRY_RATE_LIMITED"
        else:
            delay = next_allowed.get(host, 0) - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            if host:
                next_allowed[host] = time.monotonic() + REGISTRY_INTERVAL
            status = registration(domain, session, directory)
            if status == "REGISTRY_RATE_LIMITED" and host:
                limited.add(host)
        reason = "|".join(filter(None, (status, dns_check(domain))))
        for name in groups[domain]:
            if verbose:
                tqdm.write(f"{name} -> {domain} {reason or 'OK'}", file=sys.stderr)
            if reason:
                failures[name] = (domain, reason)

    for name in unique:
        if name in failures:
            yield (name, *failures[name])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path,
                        help="text or CSV with dns_name or hostname (default: stdin)")
    parser.add_argument("-o", "--output_file", type=Path, help="write failure CSV here instead of stdout")
    parser.add_argument("--verbose", action="store_true", help="show individual results on stderr")
    parser.add_argument("--progress", action="store_true", help="show progress on stderr")
    args = parser.parse_args()
    try:
        if args.source and args.output_file and args.output_file.exists() and args.source.samefile(args.output_file):
            parser.error("input and output must be different files")
        names = list(read_names(args.source))
        output = (args.output_file.open("w", encoding="utf-8", newline="")
                  if args.output_file else nullcontext(sys.stdout))
        with output as stream, requests.Session() as session:
            csv.writer(stream, lineterminator="\n").writerows(
                validate(names, session, progress=args.progress, verbose=args.verbose))
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    main()
