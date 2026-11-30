"""Export DNS domain, host, and network objects from a Show Package archive."""

import argparse
import csv
import shutil
import sys
from pathlib import Path

from show_package_archive import ArchiveError, iter_package_objects
from show_package_dns import DNS_FIELDS, build_dns_row, enrich_dns
from show_package_ip import IP_FIELDS, build_ip_rows
from show_package_rdap import enrich_registry


COMMON_FIELDS = ("package", "domain", "uid", "name")
DNS_REPORT = "fqdn_objects.csv"
IP_REPORT = "ip_network_objects.csv"


def _write_reports(directory, dns_rows, ip_rows):
    directory.mkdir(parents=True, exist_ok=True)
    # Stage both reports before replacing either. The exclusive staging directory
    # also prevents two exporters from interleaving updates to the same pair.
    stage = directory / ".show-package-csv-stage"
    try:
        stage.mkdir()
    except FileExistsError as exc:
        raise OSError(f"Report staging directory already exists: {stage}. "
                      "Check for an active or interrupted export.") from exc
    staged_dns, staged_ip = stage / DNS_REPORT, stage / IP_REPORT
    target_dns, target_ip = directory / DNS_REPORT, directory / IP_REPORT
    previous_dns = stage / "previous_dns.csv"
    keep_backup = False
    try:
        for path, fields, rows in (
            (staged_dns, DNS_FIELDS, dns_rows), (staged_ip, IP_FIELDS, ip_rows),
        ):
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=COMMON_FIELDS + fields)
                writer.writeheader()
                writer.writerows(rows)
        if target_dns.exists():
            shutil.copy2(target_dns, previous_dns)
        staged_dns.replace(target_dns)
        try:
            staged_ip.replace(target_ip)
        except OSError:
            if previous_dns.exists():
                try:
                    previous_dns.replace(target_dns)
                except OSError as exc:
                    keep_backup = True
                    raise OSError(f"Could not restore the previous DNS report. "
                                  f"Its backup is at {previous_dns}") from exc
            else:
                target_dns.unlink()
            raise
    finally:
        if not keep_backup:
            shutil.rmtree(stage)


def export(archive, output_dir, resolve_dns=False):
    dns_rows, ip_rows = [], []
    for package, obj in iter_package_objects(archive):
        domain = obj.get("domain")
        if isinstance(domain, dict):
            domain = domain.get("name")
        common = {"package": package, "domain": domain or "",
                  "uid": obj.get("uid") or "", "name": obj.get("name") or ""}
        dns_row = build_dns_row(obj)
        if dns_row is not None:
            dns_rows.append({**common, **dns_row})
        else:
            ip_rows.extend({**common, **row} for row in build_ip_rows(obj))

    enrich_dns(dns_rows, resolve_dns)
    enrich_registry(ip_rows)
    _write_reports(output_dir, dns_rows, ip_rows)
    return len(dns_rows), len(ip_rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="show_package .tar.gz archive")
    parser.add_argument("--output-dir", type=Path, default=Path("."),
                        help="directory for both CSV reports (default: current directory)")
    parser.add_argument("--resolve-dns", action="store_true",
                        help="resolve exact DNS names using the configured resolver")
    args = parser.parse_args()
    try:
        dns_count, ip_count = export(args.archive, args.output_dir, args.resolve_dns)
    except (ArchiveError, OSError, RuntimeError, csv.Error) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(f"{args.output_dir / DNS_REPORT} ({dns_count} rows)")
    print(f"{args.output_dir / IP_REPORT} ({ip_count} rows)")


if __name__ == "__main__":
    sys.exit(main())
