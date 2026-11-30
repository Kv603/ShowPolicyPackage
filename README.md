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

## Export DNS and IP objects to CSV

With Python 3.10 or later, run the following from the repository root. The archive can be processed on a workstation with access to the registries. No management server login is required.

```sh
python -m pip install -r scripts/requirements.txt
python scripts/export_objects.py show_package.tar.gz --output-dir reports
```

Add `--resolve-dns` to query exact DNS names through the workstation's configured resolver. The output directory defaults to the current directory. Each run replaces the two reports. Both are UTF-8 CSVs with headers, including when a report has zero rows. The `package`, `domain`, `uid`, and `name` columns identify each source object. Objects used in multiple packages appear in each package.

| Report | Contents |
| --- | --- |
| `fqdn_objects.csv` | Every `dns-domain` object, its normalized `dns_name`, its `match_mode` (exact, suffix, or unknown), `dns_status`, and `first_ip`. |
| `ip_network_objects.csv` | One row per IPv4 or IPv6 address family on a `host` or `network` object. Includes the configured address, prefix length, object CIDR, reservation status, IANA assignment, queried IP, registration CIDRs, owner, ASN, and lookup status. |

**DNS results.** The original Check Point name is preserved in `name`. With resolution enabled, the exporter removes Check Point's leading dot, queries the absolute name, and takes the first A answer, falling back to AAAA. It queries each distinct exact name once per run. `NXDOMAIN` indicates that the name does not exist. `NODATA` indicates that the resolver returned no address records. Timeouts and resolver errors have separate statuses. Suffix and unknown modes are marked as skipped. With resolution disabled, all DNS rows say `NOT_REQUESTED`.

**Registration results.** A wholly non-public object has `reserved=yes`, an IANA designation such as `Private-Use` in `owner`, and `lookup_status=IANA_ONLY`. Public addresses and globally reachable special assignments are eligible for registry lookup. A subnet containing both public and reserved space has `reserved=mixed`. The exporter selects the lowest eligible IP in each object, shuffles the unique addresses, and queries them sequentially with bounded retries. The registry CIDRs, registrant, and ASN describe the address in `lookup_ip`. A large object can span other registrations. Multiple registry CIDRs are space-separated.

`lookup_status` is `OK` for a complete registry response or `PARTIAL` when some fields were available. `RATE_LIMITED` and `ERROR` record unsuccessful lookups. Malformed address or mask fields produce an `INVALID_ADDRESS` row. Unavailable fields are empty. The exporter uses `ipwhois` for registry enrichment and can query the authoritative RDAP service when ASN discovery fails or the library declines an eligible special assignment.

**IANA data.** The bundled prefix table is a snapshot retrieved on 2026-11-30. Within special-purpose space, the most specific designation wins. Only entries explicitly marked globally reachable are eligible, so conditional transition prefixes such as Teredo use their local designation. The table also covers multicast and IPv6 space reserved for future allocation. [IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/) · [IPv6 special-purpose registry](https://www.iana.org/assignments/iana-ipv6-special-registry/) · [IPv4 address space](https://www.iana.org/assignments/ipv4-address-space/) · [IPv6 address space](https://www.iana.org/assignments/ipv6-address-space/) · [IPv6 global unicast allocations](https://www.iana.org/assignments/ipv6-unicast-address-assignments/)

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
