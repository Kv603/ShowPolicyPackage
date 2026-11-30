"""List Access Control rules containing Any in source, destination, and service."""

import argparse
import csv
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

from show_package_archive import ArchiveError, iter_access_rules


ANY_UID = "97aeb369-9aea-11d5-bd16-0090272ccb30"
HEADERS = ("package", "domain", "layer", "rule_number", "rule_uid", "rule_name",
           "enabled", "action", "source", "destination", "destination_port")


def _reference(value, objects):
    """Return the display name and whether this direct object reference denotes Any."""
    if isinstance(value, str):
        uid = value
        obj = objects.get(uid, {})
    elif isinstance(value, dict):
        uid = value.get("uid")
        known = objects.get(uid, {}) if isinstance(uid, str) else {}
        obj = {**value, **known}
    else:
        return "", False

    if isinstance(uid, str) and uid.lower() == ANY_UID:
        return "Any", True
    name = obj.get("name") or uid
    if not isinstance(name, str):
        return "", False
    # Other built-ins (including None) also use CpmiAnyObject. A custom
    # object with a different type can likewise have "Any" as its name.
    if name.casefold() == "any" and obj.get("type") in (None, "", "CpmiAnyObject"):
        return "Any", True
    return name, False


def _matching_cell(rule, field, objects):
    values = rule.get(field)
    if not isinstance(values, list):
        values = [values]
    refs = [_reference(value, objects) for value in values]
    if not any(is_any for _, is_any in refs):
        return None
    labels = " | ".join(name for name, _ in refs if name)
    if rule.get(f"{field}-negate") is True:
        return f"NOT ({labels})" if len(refs) > 1 else f"NOT {labels}"
    return labels


def matching_rules(archive):
    for package, layer, domain, rule, objects in iter_access_rules(archive):
        cells = [_matching_cell(rule, field, objects) for field in ("source", "destination", "service")]
        if None in cells:
            continue
        enabled = rule.get("enabled")
        action, _ = _reference(rule.get("action"), objects)
        yield (package, domain, layer, rule.get("rule-number"), rule.get("uid"), rule.get("name"),
               str(enabled).lower() if isinstance(enabled, bool) else "", action, *cells)


def _write_csv(stream, rows):
    writer = csv.writer(stream)
    writer.writerow(HEADERS)
    writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Show Package .tar.gz archive")
    parser.add_argument("-o", "--output", type=Path, help="write UTF-8 CSV to this file (default: stdout)")
    args = parser.parse_args()
    temporary = None
    try:
        rows = matching_rules(args.archive)
        if args.output is None:
            # Finish reading the archive before presenting a report on stdout.
            rows = list(rows)
            sys.stdout.reconfigure(encoding="utf-8", newline="")
            _write_csv(sys.stdout, rows)
        else:
            if args.output.resolve() == args.archive.resolve():
                parser.error("The output path must differ from the input archive")
            with NamedTemporaryFile(mode="w", encoding="utf-8", newline="",
                                    dir=args.output.parent, delete=False) as stream:
                temporary = Path(stream.name)
                _write_csv(stream, rows)
            temporary.replace(args.output)
    except (ArchiveError, OSError, csv.Error) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
