"""Export DNS domains, IP objects, and application-site URLs from a Show Package archive or objects JSON file."""

import argparse
import csv
import sys
from collections import Counter
from contextlib import contextmanager
from itertools import chain
from pathlib import Path

from show_package_archive import ArchiveError, iter_package_objects
from show_package_dns import DEFAULT_DNS_WORKERS, DNS_FIELDS, build_dns_row, enrich_dns
from show_package_ip import IP_FIELDS, build_ip_rows
from show_package_rdap import enrich_registry
from show_package_urls import URL_FIELDS, build_url_rows


COMMON_FIELDS = ("package", "domain", "uid", "name", "object_type")
DNS_REPORT = "fqdn_objects.csv"
IP_REPORT = "ip_network_objects.csv"
URL_REPORT = "application_site_urls.csv"


@contextmanager
def _report_stage(directory):
    directory.mkdir(parents=True, exist_ok=True)
    # Hold the directory lock across lookups so concurrent runs cannot mix reports.
    stage = directory / ".show-package-csv-stage"
    try:
        stage.mkdir()
    except FileExistsError as exc:
        raise OSError(f"Report staging directory already exists: {stage}. "
                      "Check for an active or interrupted export.") from exc
    try:
        yield stage
    finally:
        stage.rmdir()


def _write_report(stage, filename, fields, rows):
    temporary = stage / filename
    try:
        with temporary.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=COMMON_FIELDS + fields)
            writer.writeheader()
            writer.writerows(rows)
        temporary.replace(stage.parent / filename)
    finally:
        temporary.unlink(missing_ok=True)


def export(archive, output_dir, resolve_dns=False, *, verbose=False, progress=False,
           registry=True, on_report=None, dns_workers=DEFAULT_DNS_WORKERS):
    if progress:
        try:
            from tqdm import tqdm
        except ImportError as exc:
            raise RuntimeError("--progress requires tqdm. Install scripts/requirements.txt.") from exc

    def log(message):
        if verbose:
            print(message, file=sys.stderr, flush=True)

    def track(items, label, unit, total=None):
        if not progress:
            return items
        return tqdm(items, desc=label, unit=unit, total=total, ascii=True, file=sys.stderr)

    def statuses(rows, field):
        counts = Counter(row[field] for row in rows)
        return ", ".join(f"{status}={count}" for status, count in sorted(counts.items())) or "none"

    log(f"Reading input {archive}")
    dns_rows, ip_rows, url_rows = [], [], []
    for package, obj in track(iter_package_objects(archive), "Scanning objects", "obj"):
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

    log(f"Collected {len(dns_rows)} DNS rows, {len(ip_rows)} IP rows and {len(url_rows)} URL rows")
    log(f"Resolving DNS names with up to {dns_workers} workers" if resolve_dns else "DNS resolution disabled")
    enrich_dns(dns_rows, resolve_dns, url_rows, workers=dns_workers, log=log,
               track=lambda items, total: track(items, "DNS lookups", "name", total),
               track_retries=lambda items, total: track(items, "DNS timeout retries", "name", total))
    if verbose and resolve_dns:
        log("DNS row statuses: " + statuses(chain(dns_rows, url_rows), "dns_status"))

    with _report_stage(output_dir) as stage:
        def publish(filename, fields, rows):
            _write_report(stage, filename, fields, rows)
            if on_report:
                on_report(output_dir / filename, len(rows))

        publish(DNS_REPORT, DNS_FIELDS, dns_rows)
        publish(URL_REPORT, URL_FIELDS, url_rows)
        if registry:
            log("Checking registry assignments for eligible addresses")
            enrich_registry(ip_rows, track=lambda items: track(items, "Registry lookups", "IP"))
        else:
            log("Registry lookups disabled")
            for row in ip_rows:
                if row["lookup_ip"]:
                    row["lookup_status"] = "NOT_REQUESTED"
        if verbose:
            log("IP row statuses: " + statuses(ip_rows, "lookup_status"))
        publish(IP_REPORT, IP_FIELDS, ip_rows)
    return len(dns_rows), len(ip_rows), len(url_rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Show Package .tar.gz archive or standalone objects.json file")
    parser.add_argument("--output-dir", type=Path, default=Path("."),
                        help="directory for the three CSV reports (default: current directory)")
    parser.add_argument("--resolve-dns", action="store_true",
                        help="resolve exact and suffix domains and URL hosts, retrying timeouts once")
    parser.add_argument("--dns-workers", type=int, default=DEFAULT_DNS_WORKERS,
                        help="maximum concurrent DNS lookups with --resolve-dns (default: %(default)s)")
    parser.add_argument("--no-registry", action="store_true",
                        help="skip online IP registry lookups and keep local IANA classification")
    parser.add_argument("--verbose", action="store_true",
                        help="print export stages, row counts and lookup summaries to stderr")
    parser.add_argument("--progress", action="store_true",
                        help="show object scanning and lookup progress on stderr")
    args = parser.parse_args()
    if args.dns_workers < 1:
        parser.error("--dns-workers must be a positive integer")
    try:
        export(args.source, args.output_dir, args.resolve_dns, registry=not args.no_registry,
               verbose=args.verbose, progress=args.progress, dns_workers=args.dns_workers,
               on_report=lambda path, count: print(f"{path} ({count} rows)", flush=True))
    except (ArchiveError, OSError, RuntimeError, csv.Error) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    sys.exit(main())
