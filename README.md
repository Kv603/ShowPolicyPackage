# ShowPolicyPackage
 
## Background
The Show Package Tool allows the Security Policy as well as objects in the objects database to be exported 
into a readable format. This exported information represents a snapshot of the database.

## Output
The tool generates a compressed file (.tar.gz) containing the following files:

• HTML files - The objects and rules presented as html files. The "index.html" acts as a starting point and  
lists all the available items to display.
	
• JSON files - The objects and rules exported as multiple JSON files.
	
• Log file (e.g. show_package-yyyy-mm-dd_HH-MM-ss.elg) - A log file containing debug information.

## Export enabled Access Control rules to Excel

Run the offline exporter with Python 3.10 or later. It accepts a Show Package `.tar.gz`, an extracted package directory, or the directory's `index.json`.

```sh
python -m pip install -r scripts/requirements-excel.txt
python scripts/export_access_rules_excel.py show_package.tar.gz -o rules.xls
python scripts/export_access_rules_excel.py ./extracted-package/index.json --xlsm -o rules.xlsm --progress --warnings
```

Each row on a **Rules** sheet represents an Access Control rule with its own `enabled` flag set to JSON `true`. The exporter includes zero-hit and time-restricted rules. At the first enabled rule that calls an inner layer, the sheet lists that rule, then the inner layer's enabled rules, before resuming the parent layer. This also applies to nested inner layers. Disabled rules are skipped and their references do not count as a use. Each layer expands once per package, including when several rules call it. Distinct layers with the same display name are tracked by UID.

The report includes the package, layer, section, rule number and UID, matching criteria, action, tracking, comments, hits, and audit information. Child rules retain their own layer, section and rule number. Other fields appear as JSON in **Additional fields**. Object names come from the package dictionary or the name embedded in a reference. An unresolved UID stays visible. Multiple objects appear on separate lines in their original order, and negated criteria are marked `NOT (...)`.

**Our Notes** lists review observations for each rule, one per line. It flags clear conflicts between the rule name and action, missing or generic names such as `Rule 42`, and allow rules that explicitly select UDP/53 without TCP/53. The DNS check follows nested service groups within the rule. Negated selections and incomplete service data can leave DNS coverage indeterminate, in which case the exporter omits that observation. A companion rule may permit TCP/53 elsewhere.

The report also flags Accept rules with Any in source, destination, and service, explicit TCP/22 or TCP/3389 allowances from Any source, and Drop or Reject rules with tracking explicitly set to None. It identifies fields containing only empty static groups, addresses selected both directly and through a static group, and calls to inline layers confirmed to contain no enabled rules.

Within each layer, the report identifies enabled rules sharing a descriptive name. When two enabled rules have opposite decisions, identical known match criteria, and the same installation targets, the later rule cites the earlier one. Unknown match fields suppress that comparison. An inline rule's observations describe its own selectors. The calling rule can further restrict the traffic that reaches it.

**First hit**, **Last hit**, **Created**, and **Modified** contain native Excel date/time values in UTC. Excel's built-in date/time format displays them to the minute. The stored values retain seconds and available milliseconds for sorting and calculations. The exporter uses the source POSIX milliseconds when available, otherwise it converts the ISO timestamp to UTC. ISO timestamps without an offset are treated as UTC. Missing or unusable timestamps leave the cell blank. The source timestamp is retained in **Additional fields**.

The default output is `access_rules.xls` in the working directory. The `--xlsm` flag selects a macro-enabled workbook with no bundled VBA code. Both formats preserve formula-like names and comments as literal text. When a sheet fills up, the next **Rules** sheet repeats the header. A cell that exceeds Excel's text or line-break limits points to the **Long values** sheets. Match the rules sheet, Excel row, and field, then concatenate the text parts in part-number order.

`--progress` displays a progress bar per layer on STDERR. `--warnings` adds diagnostics for unresolved references and missing or invalid enabled flags. JSON format diagnostics always go to STDERR. The reader recognizes byte-order marks and repairs trailing commas outside quoted strings. Ambiguous duplicate keys, truncated JSON, and missing layer exports produce a nonzero exit and preserve any existing workbook. Successful runs print counts of enabled, disabled, and unclassifiable rules.

To run the complete Python test suite, including workbook read-back tests, install the test requirements and run discovery.

```sh
python -m pip install -r tests/requirements.txt
python -m unittest discover -s tests
```

## List Access Control rules with Any in all three fields

Run this offline Python 3.10+ parser against a Show Package archive to list rules where **source, destination, and destination port** each explicitly contain the Check Point `Any` object. Check Point stores the destination-port criterion in the rule's `service` field.

```sh
python scripts/list_any_access_rules.py show_package.tar.gz
python scripts/list_any_access_rules.py show_package.tar.gz --output any_access_rules.csv
```

The first command prints UTF-8 CSV to standard output. The second writes it to a file. Each matching row identifies the package, domain, layer, rule number, UID, name, enabled state, and action. The parser follows inline layers and lists shared rules once for each package that uses them.

A rule with `Any / Any / HTTPS` is omitted because only two fields contain `Any`. A disabled cleanup rule with `Any / Any / Any` is included with its actual action and enabled state. A negated field that contains `Any` is shown as `NOT Any`. A header-only report means the exported Access Control layers contained no matches.

## Export DNS domains, IP objects, and application-site URLs to CSV

With Python 3.10 or later, install the dependencies from the repository root and choose either an archive or a standalone object dictionary. No management server login is required.

```sh
python -m pip install -r scripts/requirements.txt
python scripts/export_objects.py show_package.tar.gz --output-dir reports
python scripts/export_objects.py "C:\Exports\objects.json" --output-dir reports --no-registry
```

For a standalone `.json` file, supply the Show Package array of objects directly. The exporter reads only that file and needs no `index.json`. A filename such as `Sales_EU_objects.json` supplies `Sales_EU` for the `package` column. For plain `objects.json` or any filename without the `_objects` suffix, that column is blank. Missing object domains remain blank. Use the archive to retain original package names and inherited domains.

Add `--resolve-dns` to query exact domains, suffix domains, and application-site hostnames through the workstation's configured resolver. The output directory defaults to the current directory. Each run writes three UTF-8 CSVs with headers, including empty reports. Every row identifies its source by `package`, `domain`, `uid`, `name`, and `object_type`. Objects used in multiple packages appear in each package. The exporter validates values on every run and writes findings in `comment`.

With `--resolve-dns`, the exporter resolves up to 5 distinct hostnames concurrently. Use `--dns-workers 10` to increase the limit or `--dns-workers 1` for sequential lookups. The same limit applies to timeout retries. CSV rows retain their input order. Registry lookups remain sequential.

Use `--no-registry` to skip all online IP registry lookups. Local IANA classification still runs. Eligible rows retain `lookup_ip` and show `lookup_status=NOT_REQUESTED` with empty registry CIDRs, owner, and ASN. Reserved and invalid rows keep their usual statuses. DNS resolution is independent. For a fully offline export, use `--no-registry` without `--resolve-dns`.

After the shared DNS step, the exporter closes and publishes `fqdn_objects.csv` and then `application_site_urls.csv` before starting registry lookups. It publishes `ip_network_objects.csv` last. Each completed report replaces its previous file independently. If a later step fails, completed reports remain available and unfinished reports may still contain data from a previous run.

Use `--verbose` for export stages, row counts, and lookup status summaries. Use `--progress` for a running object count and progress bars for distinct DNS names and registry IPs when lookups are needed. Both options write to stderr and can be combined. The exporter prints each report path and row count to stdout as soon as the file is ready.

| Report | Contents |
| --- | --- |
| `fqdn_objects.csv` | Every `dns-domain` object, its normalized `dns_name`, its `match_mode` (exact, suffix, or unknown), `dns_status`, and `first_ip`. |
| `ip_network_objects.csv` | Hosts, networks, and address ranges by address family. Includes the configured address or inclusive `range_first` and `range_last`, reservation status, and registry details. Networks include the prefix length and object CIDR. |
| `application_site_urls.csv` | One row per `url-list` entry, in source order, including duplicates. Shows the original `url_value`, one-based `url_index`, the object's regex flag, extracted `hostname`, `dns_status`, and `first_ip`. |

**IP name checks.** A name containing an unambiguous IP address, range, or CIDR is compared with that object's configured fields. A mismatch comment identifies the field and gives the expected and configured values. Matching values and descriptive names have a blank comment when the configuration is valid.

- A host named `Printer-10.11.12.130` is checked against `ipv4-address`.
- A range named `Tweety-10.11.12.128-131` implies `10.11.12.128` through `10.11.12.131`, inclusive. A configured last address of `10.11.12.132` stays in the CSV and is flagged in the comment.
- A network named `Tender-192.168.252.0/25` should have `subnet4=192.168.252.0`. Either `mask-length4=25` or `subnet-mask=255.255.255.128` is sufficient. If both are present, both are checked. A configured subnet of `192.168.252.1` is flagged even though masking it yields the named network.

**Application-site URLs.** For a list entry such as `\/api.wise-sandbox\.com` or `https://api.wise-sandbox.com:8443/v1`, the DNS query uses only `api.wise-sandbox.com`. A path pattern on an otherwise literal host can still be resolved. Wildcards and alternatives in the host produce `SKIPPED_PATTERN`. An IP literal produces `IP_LITERAL`. Malformed entries retain their position and a diagnostic. An empty or absent list contributes zero rows.

**DNS results.** With resolution enabled, the exporter removes Check Point's leading dot and queries the absolute name for A records, falling back to AAAA. It follows CNAMEs for up to 16 hops. Cycles and excessive chains produce `CNAME_LOOP`. Exact domains and URL hosts share address lookups with suffix domains. An address gives `OK` and populates `first_ip`. For ordinary lookups, `NXDOMAIN` indicates a missing name and `NODATA` indicates no address records. Unknown match modes remain skipped. With resolution disabled, eligible names say `NOT_REQUESTED`.

If a suffix domain has no address, the exporter also queries its base name for `ANY` records. It follows relevant aliases and prefers IPv4. Only suffix rows use this fallback. A reply with relevant records but no usable address gives `NO_ADDRESS`. Empty or refused replies give `SKIPPED_SUFFIX`. DNS servers may limit ANY responses. The exporter does not enumerate subdomains.

After the first pass, the exporter retries timed-out names once with a 15-second query limit instead of 5 seconds. Persistent timeouts remain `TIMEOUT`. Both DNS-dependent reports wait for this pass. Use `--progress` to see a separate retry bar and `--verbose` for retry totals.

**Registration results.** A wholly non-public object has `reserved=yes`, an IANA designation such as `Private-Use` in `owner`, and `lookup_status=IANA_ONLY`. Public addresses and globally reachable special assignments are eligible for registry lookup. A subnet or range containing both public and reserved space has `reserved=mixed`. The exporter selects the lowest eligible IP in the configured subnet or range, shuffles the unique addresses, and queries them sequentially with bounded retries. The registry CIDRs, registrant, and ASN describe the address in `lookup_ip`. A large object can span other registrations. Multiple registry CIDRs are space-separated.

`lookup_status` is `OK` for a complete registry response or `PARTIAL` when some fields were available. `RATE_LIMITED` and `ERROR` record unsuccessful lookups. Malformed address or mask fields produce an `INVALID_ADDRESS` row. Unavailable fields are empty. The exporter uses `ipwhois` for registry enrichment and can query the authoritative RDAP service when ASN discovery fails or the library declines an eligible special assignment.

**IANA data.** The bundled prefix table is a snapshot retrieved on 2026-11-30. Within special-purpose space, the most specific designation wins. Only entries explicitly marked globally reachable are eligible, so conditional transition prefixes such as Teredo use their local designation. The table also covers multicast and IPv6 space reserved for future allocation. [IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/) · [IPv6 special-purpose registry](https://www.iana.org/assignments/iana-ipv6-special-registry/) · [IPv4 address space](https://www.iana.org/assignments/ipv4-address-space/) · [IPv6 address space](https://www.iana.org/assignments/ipv6-address-space/) · [IPv6 global unicast allocations](https://www.iana.org/assignments/ipv6-unicast-address-assignments/)

### Build a standalone Windows object exporter

From the repository root on Windows, use Python 3.10 or later in a virtual environment and run

```powershell
python -m pip install -r scripts/requirements-build.txt
python -m PyInstaller --clean --noconfirm export_objects.spec
```

Copy only `dist\export_objects.exe` to the destination Windows computer. It needs neither Python nor a separate CSV. Example PowerShell commands include

```powershell
.\export_objects.exe show_package.tar.gz --output-dir reports --no-registry
.\export_objects.exe "C:\Exports\objects.json" --output-dir reports --no-registry
.\export_objects.exe show_package.tar.gz --output-dir reports --resolve-dns --dns-workers 10 --verbose --progress
```

Relative paths use the current working directory. Registry enrichment for eligible addresses and optional DNS resolution still require network access.

The spec compiles `scripts/iana_address_assignments.csv` into IPv4 and IPv6 lookup tables during each build. Rebuild and redistribute the executable after updating the CSV. Running the Python script directly reads the current CSV on each new run.

## Validate domains from text or exporter CSV files

Install `scripts/requirements.txt` and supply one name per line or a CSV with a `dns_name` or `hostname` column. Omit the filename to read either format from stdin. Blank entries and IP addresses are skipped.

```powershell
python scripts/validate_domains.py names.txt
Get-Content reports/application_site_urls.csv | python scripts/validate_domains.py
python scripts/validate_domains.py reports/fqdn_objects.csv --progress --verbose -o failures.csv
```

The script writes one headerless CSV row per distinct failed hostname in input order. Each row contains the cleaned hostname, registrable domain and reasons separated by `|`. Successful names produce no rows. Use `-o` or `--output_file` to replace a file instead of printing to stdout. Progress and verbose diagnostics go to stderr.

The validator checks the local [IANA TLD snapshot](https://data.iana.org/TLD/tlds-alpha-by-domain.txt) first. Refresh `scripts/iana_tlds.txt` from this source when delegations change. It uses the public suffix rules bundled with `tldextract` to check each registrable domain once. For example, `mail.example.co.uk` and `www.example.co.uk` both use `example.co.uk`. An invalid TLD yields a row such as `www.example.com_fake,example.com_fake,INVALID_TLD` without a network request.

The script sends registrable domains to DNS and the registration services listed in [IANA's RDAP directory](https://data.iana.org/rdap/dns.json), with a [DENIC fallback](https://www.denic.de/en/services/whois-service/rdap-service/) for `.de`. A missing NS record alone is acceptable. Only an exact match to the parking nameservers of [Sedo](https://sedo.com/us/park-domains/) or [Afternic](https://www.afternic.com/domain-parking) produces `PARKED`. No websites are visited. A passing result does not verify individual subdomains. Timeouts, rate limits and unsupported or unavailable services appear separately from `UNREGISTERED` and `NXDOMAIN`.

When IANA has no RDAP entry, the validator uses direct RDAP lookups for `.ch`, `.co`, `.de`, `.io`, `.me`, `.sh`, `.us` and `.ws`. For `.eu` and `.ug` it uses plaintext WHOIS on TCP port 43 at `whois.eu` and `whois.co.ug`, respectively. A blocked WHOIS connection produces an inconclusive result. A Ugandan registry policy rejection produces `REGISTRY_POLICY`.

The validator shuffles domains within each registry and alternates between servers when possible. It spaces checks to the same server at least one second apart. After an HTTP 429 it skips further registration requests to that server for this run and reports `REGISTRY_RATE_LIMITED`. DNS checks continue. Verbose messages follow lookup order. Failure rows are buffered until all checks finish and written in first-seen hostname order to stdout or the output file.

### Build a standalone Windows domain validator

Run these commands from the repository root on Windows with Python 3.10 or later.

```powershell
python -m pip install -r scripts/requirements-build.txt
python -m PyInstaller --noconfirm validate_domains.spec
```

Copy only `dist\validate_domains.exe` to a compatible Windows computer. The executable includes Python, the IANA TLD list and the Public Suffix List snapshot from `tldextract`. Registration and DNS checks still need network access. Rebuild after updating either list.

```powershell
.\validate_domains.exe fqdn_objects.csv --progress -o failures.csv
Get-Content names.txt | .\validate_domains.exe
```

## Usage Syntax

To use the tool you have to obtain `web_api_show_package-jar-with-dependencies.jar` artifact by downloading it from the **Releases** tab or by building it from the sources (see **Build Instructions** below).

Then you run:

```java -jar web_api_show_package-jar-with-dependencies.jar [-m server-ip] [-d domain-name] [-k package-name] [-v] [-c] [--show-rule-uid] [-n port-number] [-o path] [--show-membership (true|false)] [--dereference-group-members (true|false)]```
      
Where:

• [-m server-ip] (Optional): Management server ip address. Default value is 127.0.0.1.

• [-u username] (Optional): Management administrator user name.

• [-p password] (Optional): Management administrator password.

• [--api-key] (Optional): Management administrator API key.

• [--cloud-mgmt-id] (Optional): Smart-1 Cloud management UID.

• [-d domain-name] (Optional): The name or uid of the Security Management Server domain.  
When running the command on a Multi domain server the default domain is the "MDS".

• [-v] (Optional): List the existing policy packages.

• [-c] (Optional): Retrieve access policy rules' hit count.

• [--show-rule-uid] (Optional): Show each rule's UID.

• [-k package-name] (Optional): The package name or the uid of the policy package to show.  
When a package-name is not provided, the tool will provide details on all the policy-packages  
that are being used (the ones that were installed on the security gateways).

• [-n port-number] (Optional): The port of WebAPI server on Security Management Server.  
Default value is 443.

• [-tls tls-version] (Optional): The TLS protocol version used to connect to the Management server.
Default value is 'TLSv1.2'.(e.g. -tls TLSv1.3)

• [-o path] (Optional): The output path. The location in which to save the resulting .tar.gz file.  
The parameter can also be the full path (including the .tar.gz filename).   
The default is the current directory.  

• [--show-membership (true|false)] (Optional): Whether to calculate groups membership for the objects ("groups" field).
This flag is supported from R80.10 Jumbo HF take 70
        
• [--dereference-group-members (true|false)] (Optional): Whether to dereference group members.
This flag is supported from R80.10 Jumbo HF take 70

• [--query-limit limit] (Optional): The objects query limit. No more than that many results will be returned.  
Minimum value is 1, maximum value is 500. Default value is 10.

• [--show-access-policy (true|false)] (Optional): Indicates whether to show access policy as part of policy package. Default value is True.

• [--show-threat-policy (true|false)] (Optional): Indicates whether to show threat policy as part of policy package. Default value is True.

• [--show-nat-policy (true|false)] (Optional): Indicates whether to show nat policy as part of policy package. Default value is True.

• [--show-https-policy (true|false)] (Optional): Indicates whether to show https policy as part of policy package. Default value is True.

Use "--version" option to print the version of the tool

Use "-h" option in order to see the full list of options to configure the tool  

## Examples
• Running the tool on a Security Management server:  
`java -jar web_api_show_package-jar-with-dependencies.jar`  

• Running the tool on a Security Management server for a specific policy package:  
`java -jar web_api_show_package-jar-with-dependencies.jar -k <PACKAGE NAME>`  

• Running the tool on a Multi-Domain Server for specific domain and a specific policy package:  
`java -jar web_api_show_package-jar-with-dependencies.jar -k <PACKAGE NAME> -d <DOMAIN NAME>`  
  
• Running the tool on a side server to export the policy packages from the Security Management server running on 198.51.100.5:  
`java -jar web_api_show_package-jar-with-dependencies.jar -m 198.51.100.5 -v`

• Running the tool on a side server to export the policy packages from Smart-1 Cloud over proxy server 192.168.10.10 port 3128:

`java -jar web_api_show_package-jar-with-dependencies.jar -m MyTenant.maas.checkpoint.com --cloud-mgmt-id <UUID> --api-key <API_KEY> -x 192.168.10.10:3128`

## Build Instructions

Follow the steps below in order to build "Show Package Tool" project:   
  
1. build 'java sdk':   
* download directory `cp-mgmt-api-java-sdk-master` from [Check Point API Java SDK](https://github.com/CheckPoint-APIs-Team/cp-mgmt-api-java-sdk)   
* run `mvn clean install`.    
The target directory `cp-mgmt-api-java-sdk-master\mgmt_api_lib\target` should now contain `mgmt_api_library_java-1.0.1.jar`.   
2. build "Show Package Tool":      
* download the 'show package tool' folder .     
* run `mvn clean install`.   
The target directory should now contain `web_api_show_package-jar-with-dependencies.jar`.     
   
Follow the steps below in order to use the new jar of "Show Package Tool" on your Check Point Security Management server:    
  
(BEFORE: Please backup all the original files to have an ability to rollback)  
  
1. Copy `web_api_show_package-jar-with-dependencies.jar` from `target` directory into `$MDS_FWDIR/api/samples/lib`   
2. Copy `web_api_show_package.sh` from `script` directory into `$MDS_FWDIR/scripts/` 

## Note

This tool is already installed on Check Point Security Management servers running version R80 with Jumbo-HF and above.

The Check Point Management Server also has a wrapper script so the tool can be run as `$MDS_FWDIR/scripts/web_api_show_package.sh` which in turn executes `java -jar $MDS_FWDIR/api/samples/lib/web_api_show_package-jar-with-dependencies.jar` 
