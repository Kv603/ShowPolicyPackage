"""Derive review notes from an access rule and its package objects."""

import re

if __package__:
    from .show_package_archive import ANY_UID
else:
    from show_package_archive import ANY_UID

ALLOW_WORDS = {"allow", "permit", "accept"}
DENY_WORDS = {"deny", "block", "drop", "reject"}
NEGATION = re.compile(r"\b(no|not|never|non|without|except|cannot)\b|n['’]t\b", re.I)
GENERIC_NAME = re.compile(r"rule(?:[\s_#.\-–—]*[0-9]+)?", re.I)
PORT = re.compile(r"([<>]?)\s*([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?")


def reference_uid(ref):
    uid = ref.get("uid") if isinstance(ref, dict) else ref
    return uid if isinstance(uid, str) and uid else None


def _refs(value):
    return value if isinstance(value, list) else [value]


def _object(ref, objects):
    if isinstance(ref, str):
        return objects.get(ref, {"name": ref})
    if isinstance(ref, dict):
        uid = ref.get("uid")
        if isinstance(uid, str) and uid in objects:
            return {**ref, **objects[uid]}
        return ref
    return {}


def _action_note(name, action):
    words = re.findall(r"[^\W_]+", name)
    cues = [word for word in words if word.casefold() in ALLOW_WORDS | DENY_WORDS]
    conflicts = DENY_WORDS if action == "Accept" else ALLOW_WORDS
    if cues and all(word.casefold() in conflicts for word in cues) and not NEGATION.search(name.replace("_", " ")):
        return (f"The name says ‘{cues[0]}’ and the action is {action}. "
                "Confirm the intended behavior and update the name or action.")
    return None


def _group_leaves(refs, objects, group_type):
    """Follow plain static groups, retaining leaf identities and unknown evidence."""
    active = set()
    finished = set()
    stack = [(None, iter(_refs(refs)))]
    while stack:
        group, children = stack[-1]
        try:
            ref = next(children)
        except StopIteration:
            stack.pop()
            if group is not None:
                active.remove(group)
                finished.add(group)
            continue
        obj = _object(ref, objects)
        if obj.get("type") != group_type:
            yield ref, obj
            continue
        members = obj.get("members")
        # Embedded references can carry different detail for the same UID.
        # Only skip a membership list that we have actually walked.
        key = id(members)
        if key in active or not isinstance(members, list):
            yield None, {}
        elif key not in finished:
            active.add(key)
            stack.append((key, iter(members)))


def _port_ranges(value):
    """Yield inclusive destination-port intervals, or None for unknown syntax."""
    for part in str(value).split(","):
        match = PORT.fullmatch(part.strip())
        if match:
            op, first, last = match.groups()
            low, high = int(first), int(last or first)
            if low <= high <= 65535 and not (op and last):
                if op == "<":
                    yield 0, low - 1
                elif op == ">":
                    yield high + 1, 65535
                else:
                    yield low, high
                continue
        yield None


def _udp_only_dns(rule, objects):
    if rule.get("service-negate", False) is not False:
        return False
    explicit_udp = False
    for _, obj in _group_leaves(rule.get("service"), objects, "service-group"):
        kind = obj.get("type")
        if kind == "service-udp":
            if (53, 53) in _port_ranges(obj.get("port")):
                explicit_udp = True
        elif kind == "service-tcp":
            for ports in _port_ranges(obj.get("port")):
                if ports is None or ports[0] <= 53 <= ports[1]:
                    return False
        elif kind not in ("service-icmp", "service-icmp6", "service-sctp"):
            # Any covers TCP/53. Unknown or opaque services cannot rule it out.
            return False
    return explicit_udp


def _selects_any(rule, field, objects):
    if rule.get(field + "-negate", False) is not False:
        return False
    for ref in _refs(rule.get(field)):
        uid = reference_uid(ref)
        obj = _object(ref, objects)
        if (uid and uid.lower() == ANY_UID) or (obj.get("type") == "CpmiAnyObject" and obj.get("name") == "Any"):
            return True
    return False


def _admin_ports(rule, objects):
    ports = set()
    if rule.get("service-negate", False) is False:
        for _, obj in _group_leaves(rule.get("service"), objects, "service-group"):
            if obj.get("type") == "service-tcp":
                for interval in _port_ranges(obj.get("port")):
                    if interval in ((22, 22), (3389, 3389)):
                        ports.add(interval[0])
    return ", ".join(f"TCP/{port}" for port in sorted(ports))


def _tracking_off(rule, objects):
    track = rule.get("track")
    ref = track.get("type") if isinstance(track, dict) else track
    obj = _object(ref, objects)
    return (obj.get("name") == "None"
            and obj.get("type") in (None, "Track", "track", "CpmiAnyObject"))


def _label(ref, obj):
    return " ".join(str(obj.get("name") or reference_uid(ref) or "(unnamed group)").split())


def _group_notes(rule, objects):
    empty_notes, repeated_notes = [], []
    for field in ("source", "destination", "service"):
        if rule.get(field + "-negate", False) is not False:
            continue
        refs = _refs(rule.get(field))
        group_type = "service-group" if field == "service" else "group"
        groups, direct = [], {}
        for ref in refs:
            obj = _object(ref, objects)
            if obj.get("type") == group_type:
                groups.append((ref, _label(ref, obj)))
            elif field != "service" and obj.get("type") in ("host", "network") and reference_uid(ref):
                direct[reference_uid(ref)] = _label(ref, obj)
        all_empty = bool(groups) and len(groups) == len(refs)
        for group, label in groups:
            if not direct and not all_empty:
                break
            for leaf, _ in _group_leaves([group], objects, group_type):
                all_empty = False
                if not direct:
                    break
                uid = reference_uid(leaf)
                if uid in direct:
                    repeated_notes.append(
                        f"{field.title()} selects {direct[uid]} directly and through {label}. Removing it "
                        "from the group alone would leave the direct selection in place. Confirm whether "
                        "that exception is intentional.")
        if all_empty:
            labels = ", ".join(dict.fromkeys(label for _, label in groups))
            empty_notes.append(f"{field.title()} contains only empty static groups ({labels}). Restore "
                               "the intended members or retire the rule if the selection is obsolete.")
    return empty_notes, list(dict.fromkeys(repeated_notes))


def rule_notes(rule, objects, *, conflict=None, empty_inline=None, duplicate=None):
    notes = []
    name = rule.get("name")
    name = name.strip() if isinstance(name, str) else ""
    action = _object(rule.get("action"), objects).get("name")
    if not rule.get("inline-layer") and action in ("Accept", "Drop", "Reject"):
        mismatch = _action_note(name, action)
        if mismatch:
            notes.append(mismatch)
        if action == "Accept" and _udp_only_dns(rule, objects):
            notes.append("This rule allows UDP/53 without TCP/53. Verify that a companion rule "
                         "permits TCP/53 where needed, or document the UDP-only intent.")
    if not name:
        notes.append("Give this rule a name that identifies the traffic and its purpose.")
    elif GENERIC_NAME.fullmatch(name):
        notes.append(f"Rename ‘{name}’ to identify the traffic and its purpose.")
    if not rule.get("inline-layer"):
        if action == "Accept" and _selects_any(rule, "source", objects):
            if _selects_any(rule, "destination", objects) and _selects_any(rule, "service", objects):
                notes.append("Source, Destination, and Service are all Any on this Accept rule. Narrow "
                             "the intended traffic or document which other control supplies the restriction.")
            ports = _admin_ports(rule, objects)
            if ports:
                notes.append(f"This rule accepts {ports} from Any source. Confirm which clients need "
                             "administrative access and restrict the source to those clients where appropriate.")
        elif action in ("Drop", "Reject") and _tracking_off(rule, objects):
            notes.append(f"This {action} rule has tracking set to None. Enable logging if responders "
                         "need to trace these denials, or document why suppressing the logs is intentional.")
    if conflict:
        notes.append(conflict)
    empty, repeated = _group_notes(rule, objects)
    notes.extend(empty)
    if empty_inline:
        layer_label = " ".join(str(empty_inline).split())
        notes.append(f"Inline layer {layer_label} contains no enabled Access Control rules. Confirm that "
                     "its cleanup behavior is intended for this traffic, or correct the handoff.")
    notes.extend(repeated)
    if duplicate:
        notes.append(duplicate)
    return "\n".join(notes) or None
