"""Extract DNS domain objects and resolve hostnames shared by the CSV reports."""

import re
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from time import monotonic

DEFAULT_DNS_WORKERS = 5
QUERY_TIMEOUT = 5.0
RETRY_TIMEOUT = 15.0
MAX_ALIASES = 16


DNS_FIELDS = ("dns_name", "match_mode", "dns_status", "first_ip", "comment")
_DNS_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")


def normalize_hostname(name):
    """Return the lowercase DNS name without its optional root dot, or an empty string."""
    if not isinstance(name, str):
        return ""
    name = name.removesuffix(".")
    labels = name.split(".")
    if not name.isascii():
        try:
            import idna
        except ImportError as exc:
            raise RuntimeError("Unicode DNS names require the idna package") from exc
        try:
            # Apply IDNA to Unicode labels only. Literal ASCII DNS owner
            # labels may contain underscores (e.g. _service.example).
            labels = [
                label if label.isascii() else idna.encode(label, uts46=True).decode("ascii")
                for label in labels
            ]
        except idna.IDNAError:
            return ""
    ascii_name = ".".join(labels).lower()
    if len(ascii_name) > 253 or not all(_DNS_LABEL.fullmatch(s) for s in ascii_name.split(".")):
        return ""
    return ascii_name


def build_dns_row(obj):
    """Return report-specific columns for one top-level dns-domain object."""
    if obj.get("type") != "dns-domain":
        return None
    flag = obj.get("is-sub-domain", obj.get("is-subdomain"))
    if flag is False:
        mode = "exact"
    elif flag is True:
        mode = "suffix"
    else:
        mode = "unknown"
    name = obj.get("name")
    # A Check Point domain object may start with a dot in either matching mode.
    if isinstance(name, str):
        name = name.removeprefix(".")
    dns_name = normalize_hostname(name)
    return {
        "dns_name": dns_name,
        "match_mode": mode,
        "dns_status": "NOT_REQUESTED",
        "first_ip": "",
        "comment": "" if dns_name else "Object name is missing or is not a valid DNS name.",
    }


def _follow_answer(response, name, types, seen):
    """Only accept records belonging to the requested owner or its alias chain."""
    import dns.name
    import dns.rdataclass
    import dns.rdatatype

    original = owner = dns.name.from_text(name)
    records = {(rr.name, rr.rdtype): rr for rr in response.answer
               if rr.rdclass == dns.rdataclass.IN and rr}
    while True:
        for kind in types:
            addresses = records.get((owner, dns.rdatatype.from_text(kind)))
            if addresses:
                return "OK", addresses[0].address
        aliases = records.get((owner, dns.rdatatype.CNAME))
        if not aliases:
            if owner != original:
                return "ALIAS", owner.to_text()
            return ("NO_ADDRESS" if any(key[0] == owner for key in records) else "NODATA"), ""
        seen.add(owner)
        owner = aliases[0].target
        if owner in seen or len(seen) > MAX_ALIASES:
            return "CNAME_LOOP", ""


def _query(resolver, name, record_type, timeout, seen):
    import dns.exception
    import dns.message
    import dns.rcode
    import dns.resolver

    seen = set(seen)
    try:
        while True:
            try:
                answer = resolver.resolve(name, record_type, search=False, lifetime=timeout)
            except dns.resolver.NoAnswer as exc:
                response = exc.kwargs.get("response")
                if response is None:
                    return "NODATA", ""
                # A recursive resolver may return just the aliases, without the target.
                status, target = _follow_answer(response, name, (record_type,), seen)
                if status == "ALIAS":
                    name = target
                    continue
                return ("NODATA" if status == "NO_ADDRESS" else status), target
            # dnspython follows complete chains within a single answer.
            if seen and isinstance(answer, dns.resolver.Answer):
                for alias in answer.chaining_result.cnames:
                    seen.add(alias.name)
                    if alias[0].target in seen or len(seen) > MAX_ALIASES:
                        return "CNAME_LOOP", ""
            record = next(iter(answer), None)
            return ("OK", record.address) if record is not None else ("NODATA", "")
    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN", ""
    except dns.message.ChainTooLong:
        return "CNAME_LOOP", ""
    except dns.exception.Timeout:
        return "TIMEOUT", ""
    except dns.resolver.NoNameservers as exc:
        # Each nameserver attempt can carry its own response or transport error.
        for attempt in reversed(exc.kwargs.get("errors", ())):
            if isinstance(attempt[3], dns.message.ChainTooLong):
                return "CNAME_LOOP", ""
            response = attempt[4]
            if response is not None and response.rcode() != dns.rcode.NOERROR:
                return dns.rcode.to_text(response.rcode()), ""
        return "NO_NAMESERVERS", ""
    except (dns.exception.DNSException, OSError):
        return "ERROR", ""


def _resolve_name(resolver, name, timeout, seen=()):
    a_result = _query(resolver, name, "A", timeout, seen)
    if a_result[0] in ("OK", "NXDOMAIN", "CNAME_LOOP"):
        return a_result
    aaaa_result = _query(resolver, name, "AAAA", timeout, seen)
    if aaaa_result[0] != "OK" and a_result[0] == "TIMEOUT":
        return a_result
    if aaaa_result[0] == "NODATA":
        return a_result
    return aaaa_result


def _query_any(resolver, name, timeout):
    """Resolver.resolve rejects ANY. Use its configured servers and a shared deadline."""
    import dns.exception
    import dns.message
    import dns.nameserver
    import dns.rcode

    request = dns.message.make_query(name, "ANY")
    deadline = monotonic() + timeout
    failure = "SKIPPED_SUFFIX"
    servers = resolver.nameservers
    for index, server in enumerate(servers):
        if isinstance(server, str):
            port = resolver.nameserver_ports.get(server, resolver.port)
            server = dns.nameserver.Do53Nameserver(server, port)
        try:
            for tcp in (False, True):
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return "TIMEOUT", ""
                try:
                    response = server.query(request, timeout=remaining / (len(servers) - index),
                                            source=None, source_port=0, max_size=tcp)
                    break
                except dns.message.Truncated:
                    if tcp:
                        raise
            if response.rcode() == dns.rcode.NXDOMAIN:
                return "SKIPPED_SUFFIX", ""
            if response.rcode() != dns.rcode.NOERROR:
                continue
            seen = set()
            status, value = _follow_answer(response, name, ("A", "AAAA"), seen)
            if status == "ALIAS":
                status, value = _resolve_name(resolver, value, timeout, seen)
                if status not in ("OK", "TIMEOUT", "CNAME_LOOP"):
                    return "NO_ADDRESS", ""
            return ("SKIPPED_SUFFIX" if status == "NODATA" else status), value
        except dns.exception.Timeout:
            failure = "TIMEOUT"
        except (dns.exception.DNSException, OSError):
            continue
    return failure, ""


def _resolve_group(resolver, name, rows, timeout):
    result = _resolve_name(resolver, name, timeout)
    suffix = result
    if result[0] != "OK" and any(row.get("match_mode") == "suffix" for row in rows):
        suffix = _query_any(resolver, name, timeout)
        if suffix[0] not in ("OK", "TIMEOUT") and result[0] in ("TIMEOUT", "CNAME_LOOP"):
            suffix = result
    for row in rows:
        row["dns_status"], row["first_ip"] = suffix if row.get("match_mode") == "suffix" else result


def _resolve_pass(resolver, groups, timeout, workers):
    """Keep at most one hostname per worker in flight, reporting finished groups."""
    # The configured resolver is read-only and each group owns disjoint rows.
    names = iter(groups)
    active = {}
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dns") as pool:
        def submit_next():
            name = next(names, None)
            if name is not None:
                task = pool.submit(_resolve_group, resolver, name + ".", groups[name], timeout)
                active[task] = name

        for _ in range(min(workers, len(groups))):
            submit_next()
        while active:
            done, _ = wait(active, return_when=FIRST_COMPLETED)
            for task in done:
                task.result()
                name = active.pop(task)
                submit_next()
                yield name, groups[name]


def enrich_dns(rows, resolve_dns, url_rows=(), *, workers=DEFAULT_DNS_WORKERS,
               track=None, track_retries=None, log=None):
    """Share address lookups across reports and defer timeouts to one longer pass."""
    pending = {}
    for row in rows:
        row["first_ip"] = ""
        if not resolve_dns:
            row["dns_status"] = "NOT_REQUESTED"
        elif row["match_mode"] == "unknown":
            row["dns_status"] = "SKIPPED_UNKNOWN_MODE"
        elif not row["dns_name"]:
            row["dns_status"] = "INVALID_NAME"
        else:
            pending.setdefault(row["dns_name"], []).append(row)

    if resolve_dns:
        for row in url_rows:
            if row["dns_status"] == "NOT_REQUESTED":
                pending.setdefault(row["hostname"], []).append(row)

    if not pending:
        return
    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:
        raise RuntimeError("DNS resolution requires the dnspython package") from exc
    try:
        resolver = dns.resolver.Resolver()
    except (dns.exception.DNSException, OSError):
        for group in pending.values():
            for row in group:
                row["dns_status"] = "NO_NAMESERVERS"
        return
    def run_pass(groups, timeout, progress):
        completed = _resolve_pass(resolver, groups, timeout, workers)
        return progress(completed, len(groups)) if progress else completed

    retries = {}
    for name, matching_rows in run_pass(pending, QUERY_TIMEOUT, track):
        timed_out = [row for row in matching_rows if row["dns_status"] == "TIMEOUT"]
        if timed_out:
            retries[name] = timed_out
    if not retries:
        return
    if log:
        log(f"Retrying {len(retries)} DNS names with a {RETRY_TIMEOUT:g}s query timeout")
    recovered = remaining = 0
    for _, group in run_pass(retries, RETRY_TIMEOUT, track_retries):
        recovered += all(row["dns_status"] == "OK" for row in group)
        remaining += any(row["dns_status"] == "TIMEOUT" for row in group)
    if log:
        log(f"DNS retries: {recovered} resolved, {remaining} still timed out, "
            f"{len(retries) - recovered - remaining} other failures")
