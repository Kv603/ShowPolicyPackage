"""Extract the literal hosts of Check Point application-site URL list entries."""

import json
import re
from ipaddress import ip_address
from urllib.parse import urlsplit

if __package__:
    from .show_package_dns import normalize_hostname
else:
    from show_package_dns import normalize_hostname


URL_FIELDS = (
    "url_index", "url_value", "urls_defined_as_regular_expression", "hostname",
    "dns_status", "first_ip", "comment",
)
_HTTP_SCHEME = re.compile(r"^https?://", re.IGNORECASE)
_PATTERN = ("", "SKIPPED_PATTERN", "The expression does not identify one literal hostname.")


def _has_outer_alternative(expression):
    """An ungrouped alternation can introduce a second host even after a path."""
    depth = 0
    in_class = escaped = False
    for char in expression:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == "|" and depth == 0:
            return True
    return False


def _extract_host(value, regex_mode):
    if not isinstance(value, str) or not value.strip():
        return "", "INVALID_URL", "Expected a nonempty URL string."
    text = value.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        return "", "INVALID_URL", "URL contains a control character."
    if not regex_mode and any(char.isspace() for char in text):
        return "", "INVALID_URL", "URL contains an unescaped space."
    if regex_mode and "|" in text and _has_outer_alternative(text):
        return _PATTERN
    if regex_mode:
        text = text.removeprefix("^").removesuffix("$")
    # Check Point patterns may start with a single escaped slash before the host.
    escaped_leading_slash = text.startswith(r"\/")
    text = text.replace(r"\/", "/")
    scheme = _HTTP_SCHEME.match(text)
    if scheme:
        text = text[scheme.end():]
    elif regex_mode and text.lower().startswith("https?://"):
        text = text[len("https?://"):]
    elif text.startswith("//"):
        text = text[2:]
    elif escaped_leading_slash:
        text = text[1:]
    elif text.startswith("/") or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        return "", "INVALID_URL", "Expected an HTTP(S) URL or hostname."

    # Inspect only the authority. A domain in a path, query, or fragment must
    # never become the DNS query target.
    authority = re.split(r"[/#?]", text, maxsplit=1)[0]
    if regex_mode and text[len(authority):].startswith("?"):
        if not authority.endswith("\\"):
            return _PATTERN  # A regex '?' can make a character of the host optional.
        authority = authority[:-1]
    authority = authority.replace(r"\.", ".")
    if not authority or any(char.isspace() for char in authority):
        return "", "INVALID_URL", "Missing or malformed URL authority."

    # Bracketed IPv6 is URL syntax, while other square brackets in a host can
    # describe regex character classes. A bare IPv6 address is also an entry.
    host_port = authority.rsplit("@", 1)[-1]
    if "@" in authority and not scheme:
        return "", "INVALID_URL", "User information requires an explicit HTTP(S) URL."
    if ":" in host_port and not scheme and host_port == authority and "%" not in host_port:
        try:
            return str(ip_address(host_port)), "IP_LITERAL", ""
        except ValueError:
            pass
    bracketed_ip = host_port.startswith("[") and ":" in host_port.partition("]")[0]
    if bracketed_ip and not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", host_port):
        return "", "INVALID_URL", "Invalid bracketed IPv6 host or port."
    if not bracketed_ip and any(char in host_port for char in "*+[](){}|^$\\"):
        return _PATTERN
    try:
        parts = urlsplit("//" + authority)
        host = parts.hostname
        # Accessing .port validates both the decimal form and the range.
        if parts.port is None and authority.endswith(":"):
            raise ValueError("Empty port")
    except ValueError:
        return "", "INVALID_URL", "Invalid URL host or port."
    if not host or "%" in host:
        return "", "INVALID_URL", "Invalid URL hostname."
    try:
        return str(ip_address(host)), "IP_LITERAL", ""
    except ValueError:
        pass
    hostname = normalize_hostname(host)
    if not hostname or (not scheme and "." not in hostname) or re.fullmatch(r"[0-9.]+", hostname):
        return "", "INVALID_URL", "Expected a literal DNS hostname."
    return hostname, "NOT_REQUESTED", ""


def build_url_rows(obj):
    """Yield rows in URL-list order, including duplicate and malformed entries."""
    if obj.get("type") != "application-site":
        return
    entries = obj.get("url-list")
    if entries is None:
        return
    flag = obj.get("urls-defined-as-regular-expression")
    valid_list = isinstance(entries, list)
    for index, entry in enumerate(entries if valid_list else [entries], start=1):
        if valid_list:
            hostname, status, comment = _extract_host(entry, flag is True)
        else:
            hostname, status, comment = "", "INVALID_URL", "Expected url-list to be an array."
        yield {
            "url_index": index if valid_list else "",
            "url_value": entry if isinstance(entry, str) else json.dumps(entry, ensure_ascii=False),
            "urls_defined_as_regular_expression": flag if isinstance(flag, bool) else "",
            "hostname": hostname,
            "dns_status": status,
            "first_ip": "",
            "comment": comment,
        }
