"""Export DNS domains, IP objects, and application-site URLs from a Show Package archive."""

import argparse
import csv
import shutil
import sys
from pathlib import Path

from show_package_archive import ArchiveError, iter_package_objects
from show_package_dns import DNS_FIELDS, build_dns_row, enrich_dns
from show_package_ip import IP_FIELDS, build_ip_rows
from show_package_rdap import enrich_registry
from show_package_urls import URL_FIELDS, build_url_rows


COMMON_FIELDS = ("package", "domain", "uid", "name", "object_type")
DNS_REPORT = "fqdn_objects.csv"
IP_REPORT = "ip_network_objects.csv"
URL_REPORT = "application_site_urls.csv"


def _write_reports(directory, reports):
    directory.mkdir(parents=True, exist_ok=True)
    # Finish writing every CSV before publication. Only one exporter can
    # publish to a given directory at a time.
    stage = directory / ".show-package-csv-stage"
    try:
        stage.mkdir()
    except FileExistsError as exc:
        raise OSError(f"Report staging directory already exists: {stage}. "
                      "Check for an active or interrupted export.") from exc
    backups = stage / "previous"
    published = []
    restore_errors = []
    try:
        backups.mkdir()
        for filename, fields, rows in reports:
            with (stage / filename).open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=COMMON_FIELDS + fields)
                writer.writeheader()
                writer.writerows(rows)
        for filename, _, _ in reports:
            target = directory / filename
            if target.exists() or target.is_symlink():
                shutil.copy2(target, backups / filename, follow_symlinks=False)
            (stage / filename).replace(target)
            published.append(filename)
    except OSError as exc:
        for filename in reversed(published):
            previous, target = backups / filename, directory / filename
            try:
                if previous.exists() or previous.is_symlink():
                    previous.replace(target)
                else:
                    target.unlink()
            except OSError:
                restore_errors.append(filename)
        if restore_errors:
            raise OSError(f"Could not restore {', '.join(restore_errors)}. "
                          f"Previous reports are in {backups}") from exc
        raise
    finally:
        if not restore_errors:
            shutil.rmtree(stage)


def export(archive, output_dir, resolve_dns=False):
    dns_rows, ip_rows, url_rows = [], [], []
    for package, obj in iter_package_objects(archive):
        domain = obj.get("domain")
        if isinstance(domain, dict):
            domain = domain.get("name")
        common = {"package": package, "domain": domain or "", "uid": obj.get("uid") or "",
                  "name": obj.get("name") or "", "object_type": obj.get("type")}
        if common["object_type"] == "dns-domain":
            dns_rows.append({**common, **build_dns_row(obj)})
        elif common["object_type"] == "application-site":
            url_rows.extend({**common, **row} for row in build_url_rows(obj))
        else:
            ip_rows.extend({**common, **row} for row in build_ip_rows(obj))

    enrich_dns(dns_rows, resolve_dns, url_rows)
    enrich_registry(ip_rows)
    _write_reports(output_dir, (
        (DNS_REPORT, DNS_FIELDS, dns_rows),
        (IP_REPORT, IP_FIELDS, ip_rows),
        (URL_REPORT, URL_FIELDS, url_rows),
    ))
    return len(dns_rows), len(ip_rows), len(url_rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="show_package .tar.gz archive")
    parser.add_argument("--output-dir", type=Path, default=Path("."),
                        help="directory for the three CSV reports (default: current directory)")
    parser.add_argument("--resolve-dns", action="store_true",
                        help="resolve exact DNS names and application-site hostnames")
    args = parser.parse_args()
    try:
        dns_count, ip_count, url_count = export(args.archive, args.output_dir, args.resolve_dns)
    except (ArchiveError, OSError, RuntimeError, csv.Error) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(f"{args.output_dir / DNS_REPORT} ({dns_count} rows)")
    print(f"{args.output_dir / IP_REPORT} ({ip_count} rows)")
    print(f"{args.output_dir / URL_REPORT} ({url_count} rows)")


if __name__ == "__main__":
    sys.exit(main())
