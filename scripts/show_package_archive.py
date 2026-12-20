"""Read package object dictionaries and access rules from a Show Package export."""

import gzip
import hashlib
import json
import re
import tarfile
import zlib
from collections import defaultdict, deque
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

ANY_UID = "97aeb369-9aea-11d5-bd16-0090272ccb30"


class ArchiveError(ValueError):
    """The export could not be read or its package dictionaries are ambiguous."""


def _sanitized_stem(stem):
    # Keep this in sync with the exporter's FileNameUtils.sanitizeFileName.
    name = re.sub(r'[<>:"/\\|?*\s]+', "_", stem, flags=re.ASCII)
    name = re.sub(r"_{2,}", "_", name).strip("._") or "unnamed"
    utf16 = name.encode("utf-16-le")
    if len(utf16) <= 400:  # Java String.length counts UTF-16 code units.
        return name
    prefix = utf16[:300].decode("utf-16-le", errors="surrogatepass")
    prefix = prefix.encode("utf-8", errors="replace").decode("utf-8")
    digest = hashlib.md5(stem.encode("utf-8"), usedforsecurity=False).hexdigest()
    return prefix + "_" + digest[:8]


def _read_json(open_member, member, json_reader=None):
    try:
        with open_member(member) as stream:
            if json_reader is not None:
                return json_reader(stream.read(), member.name)
            return json.load(stream)
    except ArchiveError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ArchiveError(f"Invalid JSON in {member.name!r}: {exc}") from exc


def _find_member(members, names, description):
    matches = [member for name in sorted(names) for member in members.get(name, ())]
    if not matches:
        raise ArchiveError(f"Missing {description}; expected {' or '.join(sorted(names))}")
    if len(matches) != 1:
        raise ArchiveError(f"Ambiguous {description}: {', '.join(m.name for m in matches)}")
    member = matches[0]
    regular = (member.is_file() and not member.is_symlink()
               if isinstance(member, Path) else member.isfile())
    if not regular:
        raise ArchiveError(f"{description} is not a regular file: {member.name!r}")
    return member


def _other_reports(package):
    # The exporter lists a gateway filename even when it writes no gateway report.
    if package.get("gatewayAndServerList"):
        stem = package["packageName"] + "_gateway_objects"
        yield _sanitized_stem(stem) + ".json", "gateway"
        filename = package.get("htmlGatewaysFileName", stem + ".html")
        if isinstance(filename, str) and filename.endswith(".html"):
            yield filename[:-5] + ".json", "gateway"
    for key in ("accessLayers", "threatLayers", "httpsLayers", "natLayer"):
        layers = package.get(key, [])
        if isinstance(layers, dict):  # natLayer is a single object or an empty array.
            layers = [layers]
        if isinstance(layers, list):
            for layer in layers:
                filename = layer.get("htmlFileName") if isinstance(layer, dict) else None
                if isinstance(filename, str) and filename.endswith(".html"):
                    yield filename[:-5] + ".json", "layer"


def _package_dictionaries(index, members, allow_plain_objects=False):
    if not isinstance(index, dict) or not isinstance(index.get("policyPackages"), list):
        raise ArchiveError("index.json must contain a policyPackages array")
    selections = {}
    other_reports = {}
    for package in index["policyPackages"]:
        name = package.get("packageName") if isinstance(package, dict) else None
        if not isinstance(name, str) or not name:
            raise ArchiveError("Missing or invalid packageName in index.json")
        metadata = package.get("objects", {})
        if not isinstance(metadata, dict):
            raise ArchiveError(f"Invalid objects metadata for package {name!r}")
        html_name = metadata.get("htmlObjectsFileName", name + "_objects.html")
        if not isinstance(html_name, str) or not html_name.endswith(".html"):
            raise ArchiveError(f"Invalid htmlObjectsFileName for package {name!r}")
        stem = html_name[:-5]
        candidates = {_sanitized_stem(name + "_objects") + ".json"}
        if "/" not in stem and "\\" not in stem:
            candidates.add(stem + ".json")
        if (allow_plain_objects and len(index["policyPackages"]) == 1
                and "htmlObjectsFileName" not in metadata and not candidates.intersection(members)):
            candidates.add("objects.json")
        member = _find_member(members, candidates, f"object dictionary for package {name!r}")
        if member in selections:
            raise ArchiveError(
                f"Ambiguous dictionary {member.name!r} for packages "
                f"{selections[member]!r} and {name!r}"
            )
        selections[member] = name
        for filename, kind in _other_reports(package):
            other_reports[filename] = f"{kind} report for package {name!r}"
    for member, name in selections.items():
        claim = other_reports.get(member.name.removeprefix("./"))
        if claim:
            raise ArchiveError(f"Ambiguous dictionary {member.name!r} for package {name!r}: also a {claim}")
    return selections


@contextmanager
def _report_files(archive_path, extracted):
    path = Path(archive_path)
    if extracted and (path.is_dir() or path.name == "index.json"):
        directory = path if path.is_dir() else path.parent
        members = {p.name: [p] for p in directory.iterdir() if p.suffix in (".json", ".html")}
        yield lambda member: member.open("rb"), members
        return
    try:
        with gzip.open(archive_path, "rb") as compressed, tarfile.open(
            fileobj=compressed, mode="r:"
        ) as archive:
            members = defaultdict(list)
            for member in archive:
                name = member.name.removeprefix("./")
                if "/" not in name and "\\" not in name and name.endswith((".json", ".html")):
                    members[name].append(member)
            # Reading through the gzip trailer verifies the CRC even when all
            # selected members precede damage elsewhere in the archive.
            while compressed.read(1024 * 1024):
                pass

            yield archive.extractfile, members
    except (OSError, EOFError, tarfile.TarError, zlib.error) as exc:
        raise ArchiveError(f"Cannot read archive {str(archive_path)!r}: {exc}") from exc


@contextmanager
def _open_package(path, json_reader=None, *, extracted=False):
    with _report_files(path, extracted) as (open_member, members):
        index = _read_json(open_member, _find_member(members, {"index.json"}, "package index"), json_reader)
        yield open_member, members, index, _package_dictionaries(index, members, allow_plain_objects=extracted)


def _object_entries(records, member):
    if not isinstance(records, list):
        raise ArchiveError(f"{member.name!r} must contain an array of objects")
    for position, obj in enumerate(records, start=1):
        if not isinstance(obj, dict):
            raise ArchiveError(f"Entry {position} in {member.name!r} is not an object")
        yield obj


def iter_package_objects(archive_path):
    """Yield (package name, object) from an archive or a standalone object dictionary."""
    path = Path(archive_path)
    if path.suffix.lower() == ".json":
        # Standalone dictionaries have no index. Keep any filename prefix verbatim.
        suffix = "_objects"
        package = path.stem[:-len(suffix)] if path.stem.lower().endswith(suffix) else ""
        records = _read_json(lambda member: member.open("rb"), path)
        for obj in _object_entries(records, path):
            yield package, obj
        return

    with _open_package(archive_path) as (open_member, members, index, selections):
        domain = index.get("domain")
        if isinstance(domain, str) and domain:
            domain = {"name": domain}
        # Tar member offsets avoid a gzip rewind for every policy package.
        for member in sorted(selections, key=lambda entry: entry.offset_data):
            for obj in _object_entries(_read_json(open_member, member), member):
                if obj.get("domain") is None and isinstance(domain, dict):
                    obj["domain"] = domain
                yield selections[member], obj


def _layer_domain(value):
    if isinstance(value, dict):
        value = value.get("name")
    if not isinstance(value, str):
        return ""
    return "Management server" if value.casefold() == "smc user" else value


def _layer_filename(layer, domain):
    filename = layer.get("htmlFileName")
    if filename is None and isinstance(layer.get("name"), str) and domain:
        filename = _sanitized_stem(layer["name"] + "-" + domain) + ".html"
    if (not isinstance(filename, str) or not filename.endswith(".html")
            or "/" in filename or "\\" in filename):
        raise ArchiveError(f"Cannot determine access layer file for {layer.get('uid') or layer.get('name')!r}")
    return filename


_HEADER_LINE = re.compile(rb"^\s*var\s+(rulebase|failed_creating_layer|inline_layer_uid_to_file_name|data)\s*=\s*")


def _layer_header(open_member, members, filename, json_reader=None, json_warning=None):
    # HtmlUtils writes one declaration per line before the rule data. Read only
    # those JSON literals. Skip the potentially large UID table in bounded chunks.
    details, links = {}, {}
    if filename not in members:
        return details, links
    member = _find_member(members, {filename}, "access layer HTML")
    with open_member(member) as stream:
        while prefix := stream.readline(512):
            match = _HEADER_LINE.match(prefix)
            if not match:
                while prefix and not prefix.endswith(b"\n"):
                    prefix = stream.readline(65536)
                continue
            key = match[1]
            if key == b"data":
                break
            line = prefix if prefix.endswith(b"\n") else prefix + stream.readline()
            try:
                literal = line[match.end():].strip().removesuffix(b";")
                value = (json_reader(literal, f"{filename} ({key.decode()})")
                         if json_reader else json.loads(literal))
            except (ValueError, RecursionError) as exc:
                # The exporter hand-formats the display labels in rulebase;
                # names containing quotes may make these optional labels invalid.
                if key == b"rulebase":
                    if json_warning:
                        json_warning(f"Invalid optional JSON label in {filename!r}: {exc}")
                    continue
                raise ArchiveError(f"Invalid {key.decode()} in {filename!r}: {exc}") from exc
            if key == b"failed_creating_layer":
                if value is not False:
                    raise ArchiveError(f"Exporter reported a failed access layer in {filename!r}")
            elif key == b"inline_layer_uid_to_file_name":
                if not isinstance(value, dict):
                    raise ArchiveError(f"Invalid inline layer file map in {filename!r}")
                links = value
            elif isinstance(value, dict):
                details = value
    return details, links


def _rule_entries(records, member, parent_section=""):
    section = parent_section
    end = None
    for obj in _object_entries(records, member):
        kind = obj.get("type")
        if kind == "access-section":
            name = obj.get("name")
            label = " / ".join(filter(None, (parent_section, name if isinstance(name, str) else "")))
            if "rulebase" in obj:
                yield from _rule_entries(obj["rulebase"], member, label)
                section, end = parent_section, None
            else:
                section, end = label, obj.get("to")
        elif kind in ("access-rule", "place-holder"):
            number = obj.get("rule-number")
            if isinstance(end, int) and isinstance(number, int) and number > end:
                section, end = parent_section, None
            yield section, obj
        else:
            yield section, obj  # An unrecognized record prevents proving this layer empty.


@dataclass
class AccessRuleLayer:
    package: str
    name: str
    domain: str
    objects: dict[str, dict]
    rules: list[tuple[str, dict]]  # (section name, access rule) in export order
    open_inline: Callable[[object], "AccessRuleLayer | None"] | None = None
    empty_inline_names: dict[str, str] | None = None


def _inline_target(child, member, objects, indexed, links):
    reference = child if isinstance(child, dict) else {"uid": child}
    uid = reference.get("uid")
    if not isinstance(uid, str) or not uid:
        raise ArchiveError(f"Invalid inline layer reference in {member.name!r}")
    # The index may describe this target as an ordered layer as well.
    target = {**objects.get(uid, {}), **indexed.get(uid, {}), **reference}
    if uid in links:
        target["htmlFileName"] = links[uid]
    return target


def _package_access_layers(open_member, members, package, index_domain, objects, json_reader, json_warning,
                           defer_inline):
    package_name = package["packageName"]
    pending = deque()
    indexed = {}
    visited_uids = set()
    seen_files = {}
    empty_by_uid = {}
    empty_by_file = {}
    for layer in package["accessLayers"]:
        if not isinstance(layer, dict):
            raise ArchiveError(f"Invalid access layer in package {package_name!r}")
        uid = layer.get("uid")
        if isinstance(uid, str):
            indexed[uid] = layer
        pending.append((layer, index_domain))
    queued_uids = set(indexed)

    def read_layer(layer, parent_domain):
        uid = layer.get("uid")
        if defer_inline and isinstance(uid, str):
            if uid in visited_uids:
                return None
            visited_uids.add(uid)
        domain = _layer_domain(layer.get("domain")) or parent_domain
        filename = _layer_filename(layer, domain)
        if filename in seen_files:
            if uid and seen_files[filename] and uid != seen_files[filename]:
                raise ArchiveError(f"Access layers in package {package_name!r} share file {filename!r}")
            if defer_inline and uid:
                seen_files[filename] = uid
                if filename in empty_by_file:
                    empty_by_uid[uid] = empty_by_file[filename]
            return None
        seen_files[filename] = uid
        details, links = _layer_header(open_member, members, filename, json_reader, json_warning)
        name = layer.get("name") or details.get("layer") or uid or filename[:-5]
        domain = _layer_domain(layer.get("domain")) or _layer_domain(details.get("domain")) or parent_domain
        member = _find_member(members, {filename[:-5] + ".json"}, f"access layer {name!r} in {package_name!r}")

        def open_inline(child):
            return read_layer(_inline_target(child, member, objects, indexed, links), domain)

        rules = []
        confirmed_empty = True
        for section, rule in _rule_entries(_read_json(open_member, member, json_reader), member):
            if rule.get("type") != "access-rule" or rule.get("enabled") is not False:
                confirmed_empty = False
            if rule.get("type") not in ("access-rule", "place-holder"):
                continue
            child = rule.get("inline-layer")
            if not defer_inline and child is not None:
                target = _inline_target(child, member, objects, indexed, links)
                if target["uid"] not in queued_uids:
                    pending.append((target, domain))
                    queued_uids.add(target["uid"])
            if rule.get("type") == "access-rule":
                rules.append((section, rule))
        if defer_inline and confirmed_empty:
            empty_by_file[filename] = name
            if isinstance(uid, str):
                empty_by_uid[uid] = name
        return AccessRuleLayer(package_name, name, domain, objects, rules, open_inline if defer_inline else None,
                               empty_by_uid if defer_inline else None)

    while pending:
        layer = read_layer(*pending.popleft())
        if layer is not None:
            yield layer


def iter_access_layers(path, *, json_reader=None, json_warning=None, extracted=False, defer_inline=False):
    """Yield all layers breadth-first by default.

    With defer_inline, yield indexed roots. While iterating, call the layer's
    open_inline(ref) to read a child. Each layer is returned once per package.
    """
    with _open_package(path, json_reader, extracted=extracted) as (open_member, members, index, selections):
        dictionaries = {name: member for member, name in selections.items()}
        domain = _layer_domain(index.get("domain"))
        for package in index["policyPackages"]:
            layers = package.get("accessLayers", [])
            if not isinstance(layers, list):
                raise ArchiveError(f"Invalid accessLayers in package {package['packageName']!r}")
            if layers:
                member = dictionaries[package["packageName"]]
                objects = {obj["uid"]: obj for obj in _object_entries(_read_json(open_member, member, json_reader), member)
                           if isinstance(obj.get("uid"), str)}
                yield from _package_access_layers(open_member, members, package, domain, objects,
                                                  json_reader, json_warning, defer_inline)
                del objects


def iter_access_rules(archive_path):
    """Yield (package, layer, domain, rule, objects by UID) for every reachable access rule."""
    for layer in iter_access_layers(archive_path):
        for _, rule in layer.rules:
            yield layer.package, layer.name, layer.domain, rule, layer.objects
