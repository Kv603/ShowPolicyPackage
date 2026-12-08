"""Derive rule-local review notes from an access rule and its package objects."""

import re


ALLOW_WORDS = {"allow", "permit", "accept"}
DENY_WORDS = {"deny", "block", "drop", "reject"}
NEGATION = re.compile(r"\b(no|not|never|non|without|except|cannot)\b|n['’]t\b", re.I)
GENERIC_NAME = re.compile(r"rule(?:[\s_#.\-–—]*[0-9]+)?", re.I)
PORT = re.compile(r"([<>]?)\s*([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?")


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


def _services(refs, objects):
    """Walk nested groups, yielding an unknown service for a broken link or cycle."""
    active = set()
    finished = set()
    stack = [(None, iter(refs if isinstance(refs, list) else [refs]))]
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
        if obj.get("type") != "service-group":
            yield obj
            continue
        members = obj.get("members")
        # Embedded references can carry different detail for the same UID.
        # Only skip a membership list that we have actually walked.
        key = id(members)
        if key in active or not isinstance(members, list):
            yield {}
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
    for obj in _services(rule.get("service"), objects):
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


def rule_notes(rule, objects):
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
    return "\n".join(notes) or None
