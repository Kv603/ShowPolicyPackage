"""Extract DNS domain objects and resolve hostnames shared by the CSV reports."""

import re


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
    flag = obj.get("is-sub-domain")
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


def _query(resolver, name, record_type):
    import dns.exception
    import dns.rcode
    import dns.resolver

    try:
        answer = resolver.resolve(name, record_type, search=False, lifetime=5.0)
        record = next(iter(answer), None)
        if record is not None:
            return "OK", record.address
        return "NODATA", ""
    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN", ""
    except dns.resolver.NoAnswer:
        return "NODATA", ""
    except dns.exception.Timeout:
        return "TIMEOUT", ""
    except dns.resolver.NoNameservers as exc:
        # Each nameserver attempt can carry its own response or transport error.
        for attempt in reversed(exc.kwargs.get("errors", ())):
            response = attempt[4]
            if response is not None and response.rcode() != dns.rcode.NOERROR:
                return dns.rcode.to_text(response.rcode()), ""
        return "NO_NAMESERVERS", ""
    except (dns.exception.DNSException, OSError):
        return "ERROR", ""


def _resolve_name(resolver, name):
    a_result = _query(resolver, name + ".", "A")
    if a_result[0] in ("OK", "NXDOMAIN"):
        return a_result
    aaaa_result = _query(resolver, name + ".", "AAAA")
    if aaaa_result[0] == "NODATA":
        return a_result
    return aaaa_result


def enrich_dns(rows, resolve_dns, url_rows=()):
    """Resolve each distinct eligible hostname once across domain and URL rows."""
    pending = {}
    for row in rows:
        row["first_ip"] = ""
        if not resolve_dns:
            row["dns_status"] = "NOT_REQUESTED"
        elif row["match_mode"] == "suffix":
            row["dns_status"] = "SKIPPED_SUFFIX"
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
        resolver = None
    for name, matching_rows in pending.items():
        result = ("NO_NAMESERVERS", "") if resolver is None else _resolve_name(resolver, name)
        for row in matching_rows:
            row["dns_status"], row["first_ip"] = result
