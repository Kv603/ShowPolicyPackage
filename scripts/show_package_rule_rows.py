"""Map one enabled Check Point access rule to human-readable worksheet cells."""

import json
import re
from copy import deepcopy
from datetime import datetime, timedelta, timezone

if __package__:
    from .show_package_rule_notes import rule_notes
else:
    from show_package_rule_notes import rule_notes


# Column title, source field, display width. Context fields come from the layer.
CONTEXT = (("Package", 22), ("Domain", 22), ("Layer", 26), ("Section", 28))
FIELDS = (
    ("Rule number", "rule-number", 13), ("Rule name", "name", 32),
    ("Source", "source", 32), ("Destination", "destination", 32),
    ("Service", "service", 27), ("Action", "action", 18),
    ("Rule UID", "uid", 39), ("Enabled", "enabled", 10), ("Rule domain", "domain", 22),
    ("Content", "content", 26), ("Content direction", "content-direction", 18),
    ("VPN", "vpn", 24), ("Time", "time", 24), ("Install on", "install-on", 28),
    ("Inline layer", "inline-layer", 26), ("Service resource", "service-resource", 22),
    ("Tags", "tags", 22), ("Track type", "track.type", 20),
    ("Track per session", "track.per-session", 18), ("Track per connection", "track.per-connection", 22),
    ("Track alert", "track.alert", 18), ("Firewall session", "track.enable-firewall-session", 18),
    ("Accounting", "track.accounting", 14), ("Comments", "comments", 48),
    ("Hits", "hits.value", 14), ("Hit level", "hits.level", 14), ("Hit percentage", "hits.percentage", 16),
    ("First hit", "hits.first-date.iso-8601", 27), ("Last hit", "hits.last-date.iso-8601", 27),
    ("Created by", "meta-info.creator", 20), ("Created", "meta-info.creation-time.iso-8601", 27),
    ("Modified by", "meta-info.last-modifier", 20), ("Modified", "meta-info.last-modify-time.iso-8601", 27),
)
COLUMNS = (*CONTEXT, *((title, width) for title, _, width in FIELDS), ("Our Notes", 64), ("Additional fields", 50))
DATE_COLUMNS = frozenset(title for title, path, _ in FIELDS if path.endswith(".iso-8601"))
REFERENCE_FIELDS = {"source", "destination", "service", "action", "domain", "content", "vpn",
                    "time", "install-on", "inline-layer", "service-resource", "tags", "track.type"}
NEGATABLE = {"source", "destination", "service", "content"}
UUID = re.compile(r"[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}", re.I | re.ASCII)


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(", ", ": "))


def _utc_timestamp(stamp, path, warn):
    """Return a timezone-free UTC datetime for Excel; Check Point POSIX times are milliseconds."""
    if isinstance(stamp, dict):
        millis = stamp.get("posix")
        if millis is not None:
            try:
                if isinstance(millis, str):
                    millis = int(millis)
                if type(millis) not in (int, float):
                    raise ValueError
                utc = datetime(1970, 1, 1) + timedelta(milliseconds=millis)
                if utc.year >= 1900:
                    return utc
            except (ValueError, OverflowError):
                pass
            if warn:
                warn(f"{path}.posix: invalid Excel timestamp; trying iso-8601")
        stamp = stamp.get("iso-8601")
    if stamp is None or stamp == "":
        return None
    if isinstance(stamp, str):
        try:
            # Python 3.10 expects colon-separated offsets and does not accept Z.
            iso = stamp.strip()
            if iso.endswith("Z"):
                iso = iso[:-1] + "+00:00"
            iso = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", iso)
            utc = datetime.fromisoformat(iso)
            if utc.tzinfo is not None:
                utc = utc.astimezone(timezone.utc).replace(tzinfo=None)
            if utc.year >= 1900:
                return utc
        except (ValueError, OverflowError):
            pass
    if warn:
        warn(f"{path}: invalid Excel timestamp; left blank (original in Additional fields)")
    return None


def _take(fields, path, keep_ref_details=False):
    key, _, rest = path.partition(".")
    if not rest:
        if keep_ref_details:
            value = fields.get(key)
            refs = value if isinstance(value, list) else (value,)
            if any(isinstance(ref, dict) and ref.keys() - {"uid", "name"} for ref in refs):
                return value  # Include expanded object attributes in Additional fields.
        return fields.pop(key, None)
    child = fields.get(key)
    if isinstance(child, dict):
        value = _take(child, rest, keep_ref_details)
        if not child:
            fields.pop(key)
        return value
    return None


def _reference(value, path, objects, warn):
    if isinstance(value, list):
        return "\n".join(str(_reference(v, path, objects, warn) or "") for v in value)
    if value is None or value == "":
        return value
    uid = value.get("uid") if isinstance(value, dict) else value
    name = objects.get(uid, {}).get("name") if isinstance(uid, str) else None
    if not name and isinstance(value, dict):
        name = value.get("name")
    if isinstance(name, str) and name:
        return name
    if warn:
        warn(f"{path}: unresolved reference {uid!r}")
    return uid if isinstance(uid, str) else _json(value)


def _additional(value, path, objects, warn):
    # Custom fields and free text can legitimately contain a UUID as text.
    key = path.rsplit(".", 1)[-1]
    if key in {"custom-fields", "name", "comments", "description"}:
        return value
    if isinstance(value, dict):
        mapped = {}
        for k, v in value.items():
            nested = f"{path}.{k}" if path else k
            if k == "uid" and "name" in value:
                mapped[k] = _reference(value, nested, objects, warn)
            else:
                mapped[k] = _additional(v, nested, objects, warn)
        return mapped
    if isinstance(value, list):
        return [_additional(v, path, objects, warn) for v in value]
    if isinstance(value, str) and (key == "uid" or value in objects or UUID.fullmatch(value)):
        return _reference(value, path, objects, warn)
    return value


def rule_row(layer, section, rule, warn=None, *, review=None, empty_inline=None):
    remaining = deepcopy(rule)
    remaining.pop("type", None)  # Selected by the archive reader.
    if isinstance(remaining.get("track"), str):
        remaining["track"] = {"type": remaining["track"]}
    for suffix in ("", "-direction", "-negate"):
        old, new = "data" + suffix, "content" + suffix
        if old in remaining and new not in remaining:
            remaining[new] = remaining.pop(old)

    row = [layer.package, layer.domain, layer.name, section]
    for title, path, _ in FIELDS:
        if title in DATE_COLUMNS:
            group, field, _ = path.split(".")
            section_fields = rule.get(group)
            stamp = section_fields.get(field) if isinstance(section_fields, dict) else None
            row.append(_utc_timestamp(stamp, f"{group}.{field}", warn))
            continue  # Preserve the original timestamp and offset in Additional fields.
        value = _take(remaining, path, keep_ref_details=path in REFERENCE_FIELDS)
        if path in REFERENCE_FIELDS:
            value = _reference(value, path, layer.objects, warn)
        elif path in {"meta-info.creator", "meta-info.last-modifier", "track.alert"}:
            if isinstance(value, dict) or isinstance(value, str) and (value in layer.objects or UUID.fullmatch(value)):
                value = _reference(value, path, layer.objects, warn)
        elif path in {"rule-number", "hits.value"} and isinstance(value, str) and re.fullmatch("[0-9]{1,15}", value):
            value = int(value)
        if path in NEGATABLE and isinstance(remaining.get(path + "-negate"), bool):
            if remaining.pop(path + "-negate"):
                value = f"NOT ({value or ''})"
        if isinstance(value, (list, dict)):
            value = _json(value)
        row.append(value)
    row.append(rule_notes(rule, layer.objects, empty_inline=empty_inline,
                          conflict=review.earlier_conflict(rule) if review else None,
                          duplicate=review.duplicate_name(rule) if review else None))
    extra = _additional(remaining, "", layer.objects, warn) if remaining else None
    row.append(_json(extra) if extra else None)
    return row
