"""Compare enabled rules in the export order of one Access Control layer."""

from collections import defaultdict

if __package__:
    from .show_package_rule_notes import ANY_UID, GENERIC_NAME, _object, reference_uid
else:
    from show_package_rule_notes import ANY_UID, GENERIC_NAME, _object, reference_uid


SELECTORS = ("source", "destination", "service", "vpn", "time", "install-on", "content")
NEGATABLE = ("source", "destination", "service", "content")
NON_MATCH_FIELDS = {
    "type", "uid", "name", "rule-number", "enabled", "track", "action", "inline-layer",
    "comments", "hits", "tags", "meta-info", "custom-fields", "available-actions", "domain",
    "icon", "color", "read-only",
}
KNOWN_FIELDS = (NON_MATCH_FIELDS | set(SELECTORS) | {field + "-negate" for field in NEGATABLE}
                | {"content-direction", "data", "data-negate", "data-direction", "service-resource", "action-settings"})


def _selector(value, objects):
    refs = value if isinstance(value, list) else [value]
    uids = set()
    for ref in refs:
        uid = reference_uid(ref)
        if not uid:
            return None
        if uid.lower() == ANY_UID:
            uid = ANY_UID
        elif uid not in objects and not (isinstance(ref, dict) and isinstance(ref.get("name"), str) and ref["name"]):
            return None
        uids.add(uid)
    return frozenset(uids) if uids else None


def _match_key(rule, objects):
    # A new match-affecting field must never silently disappear from a comparison.
    if rule.keys() - KNOWN_FIELDS:
        return None
    if rule.get("action-settings", {}) not in ({}, {"enable-identity-captive-portal": False}):
        return None
    fields = dict(rule)
    for suffix in ("", "-negate", "-direction"):
        old, new = "data" + suffix, "content" + suffix
        if old in fields:
            if new in fields:
                return None
            fields[new] = fields[old]
    selectors = tuple(_selector(fields.get(field), objects) for field in SELECTORS)
    flags = tuple(fields.get(field + "-negate", False) for field in NEGATABLE)
    direction = fields.get("content-direction")
    if None in selectors or any(type(flag) is not bool for flag in flags):
        return None
    if direction not in ("any", "up", "down"):
        return None
    resource = fields.get("service-resource")
    if resource not in (None, ""):
        resource = _selector(resource, objects)
        if resource is None:
            return None
    domain = reference_uid(fields.get("domain"))
    if "domain" in fields and domain is None:
        return None
    return selectors, flags, direction, resource or None, domain


def _name(rule):
    name = rule.get("name")
    return " ".join(name.split()) if isinstance(name, str) else ""


def _rule_label(rule):
    return f"{rule.get('rule-number', '?')} ({rule['uid']})"


class LayerReview:
    def __init__(self, layer):
        self.objects = layer.objects
        self.names = defaultdict(dict)
        self.earlier = {}
        for _, rule in layer.rules:
            name = _name(rule)
            uid = reference_uid(rule)
            if rule.get("enabled") is True and uid and name and not GENERIC_NAME.fullmatch(name):
                self.names[name.casefold()][uid] = _rule_label(rule)

    def duplicate_name(self, rule):
        name = _name(rule)
        uid = reference_uid(rule)
        matches = self.names.get(name.casefold(), {})
        if uid in matches and len(matches) > 1:
            peers = ", ".join(label for peer, label in matches.items() if peer != uid)
            return (f"The name ‘{name}’ is also used by {peers} in this layer. Add the distinguishing "
                    "traffic or purpose so a change request identifies one rule.")
        return None

    def earlier_conflict(self, rule):
        """Called once per enabled row, in this layer's original order."""
        action = _object(rule.get("action"), self.objects).get("name")
        uid = reference_uid(rule)
        if not uid or rule.get("inline-layer") or action not in ("Drop", "Reject", "Accept"):
            return None
        key = _match_key(rule, self.objects)
        if key is None:
            return None
        decisions = self.earlier.setdefault(key, {})
        allow = action == "Accept"
        decisions.setdefault(allow, (uid, _rule_label(rule), action))
        opposite = decisions.get(not allow)
        if opposite and opposite[0] != uid:
            return (f"Earlier rule {opposite[1]} selects the same traffic on the same targets with action "
                    f"{opposite[2]}. This rule specifies {action}. Confirm which decision is intended "
                    "and correct the criteria or order.")
        return None
