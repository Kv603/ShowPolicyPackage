"""Read package object dictionaries from a Show Package export."""

import gzip
import hashlib
import json
import re
import tarfile
import zlib
from collections import defaultdict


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


def _read_json(archive, member):
    try:
        with archive.extractfile(member) as stream:
            return json.load(stream)
    except (ValueError, RecursionError) as exc:
        raise ArchiveError(f"Invalid JSON in {member.name!r}: {exc}") from exc


def _find_member(members, names, description):
    matches = [member for name in sorted(names) for member in members.get(name, ())]
    if not matches:
        raise ArchiveError(f"Missing {description}; expected {' or '.join(sorted(names))}")
    if len(matches) != 1:
        raise ArchiveError(f"Ambiguous {description}: {', '.join(m.name for m in matches)}")
    member = matches[0]
    if not member.isfile():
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


def _package_dictionaries(index, members):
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


def iter_package_objects(archive_path):
    """Yield (original package name, object dict), inheriting a missing domain from the index."""
    try:
        with gzip.open(archive_path, "rb") as compressed, tarfile.open(
            fileobj=compressed, mode="r:"
        ) as archive:
            members = defaultdict(list)
            for member in archive:
                name = member.name.removeprefix("./")
                if "/" not in name and "\\" not in name and name.endswith(".json"):
                    members[name].append(member)
            # Reading through the gzip trailer verifies the CRC even when all
            # selected members precede damage elsewhere in the archive.
            while compressed.read(1024 * 1024):
                pass

            index_member = _find_member(members, {"index.json"}, "package index")
            index = _read_json(archive, index_member)
            selections = _package_dictionaries(index, members)
            domain = index.get("domain")
            if isinstance(domain, str) and domain:
                domain = {"name": domain}
            # Tar member offsets avoid a gzip rewind for every policy package.
            for member in sorted(selections, key=lambda entry: entry.offset_data):
                objects = _read_json(archive, member)
                if not isinstance(objects, list):
                    raise ArchiveError(f"{member.name!r} must contain an array of objects")
                for position, obj in enumerate(objects, start=1):
                    if not isinstance(obj, dict):
                        raise ArchiveError(f"Entry {position} in {member.name!r} is not an object")
                    if obj.get("domain") is None and isinstance(domain, dict):
                        obj["domain"] = domain
                    yield selections[member], obj
                del objects
    except (OSError, EOFError, tarfile.TarError, zlib.error) as exc:
        raise ArchiveError(f"Cannot read archive {str(archive_path)!r}: {exc}") from exc
