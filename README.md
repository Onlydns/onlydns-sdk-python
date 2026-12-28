# OnlyDNS Python SDK

Official Python SDK and CLI for [OnlyDNS](https://www.onlydns.com) to programmatically manage authoritative Anycast DNS zones, records, 1-click DNSSEC, and RFC 2136 TSIG keys. Learn more in the [OnlyDNS Technical How-To Guides](https://www.onlydns.com/howto/).

```bash
pip install onlydns-sdk
```

**Authentication Environment Variable:** `ONLYDNS_API_TOKEN`.

## Features

- **Full OpenAPI Coverage**: Direct mapping to all DNS zones, records, and TSIG key operations.
- **High-Level Atomic Helpers**: Convenient `add_record`, `remove_record`, `update_record`, and `find_records` methods that simplify record manipulation for human developers and autonomous AI agents.
- **Strong Typing**: Comprehensive type hints and dataclasses for reliable IDE autocompletion and runtime validation.
- **Zero Heavy Dependencies**: Built on standard library `urllib` for lightweight execution across all Python environments.
- **Environment Aware**: Automatically resolves authentication from `ONLYDNS_API_TOKEN`.

## Installation

### From Local Source (development / testing)

When installing from the local repository directory:

```bash
# Navigate to the python SDK directory
cd onlydns-sdk/python

# Install the CLI application globally into an isolated environment using pipx
pipx install .

# Or for editable development mode
pipx install --editable .

# Alternatively, using standard pip
pip install .
```

### Direct install from Github
```bash
pipx install git+https://github.com/Onlydns/onlydns-sdk-python
```

### From PyPI (once published)

```bash
pip install onlydns-sdk
# or via pipx for CLI usage
pipx install onlydns-sdk
```

## Command Line Interface (CLI)

The Python SDK includes a built-in CLI tool (`onlydns` or `python -m onlydns`) for testing and daily DNS record management.

### 1. Authentication & Configuration

The CLI resolves API tokens from the `ONLYDNS_API_TOKEN` environment variable, or from stored credentials in `~/.config/onlydns/config.json`.

```bash
# Save your API key to ~/.config/onlydns/config.json
onlydns login your_api_bearer_token
# or
onlydns config set-key your_api_bearer_token

# Check current configuration status
onlydns config get-key

# Check config file path
onlydns config path

# Clear saved credentials
onlydns config clear
```

Alternatively, use an environment variable or the `-k` / `--api-key` flag:

```bash
export ONLYDNS_API_TOKEN="your_api_bearer_token"
# or
onlydns -k your_api_bearer_token domains list
```

### 2. Managing Domains

```bash
# List all domains
onlydns domains list

# Create a new domain
onlydns domains create mydomain.com

# Output JSON
onlydns --json domains list
```

### 3. Managing DNS Records

```bash
# List all records in a domain
onlydns records list example.com

# Add a record (or append values)
onlydns records add example.com --name api --type A --value 192.0.2.1 --ttl 300

# Update / replace all values for a record
onlydns records update example.com --name www --type CNAME --value example.com --ttl 600

# Remove a specific value or the entire record
onlydns records remove example.com --name api --type A --value 192.0.2.1
onlydns records remove example.com --name api --type A

# Find records matching name, type, and/or target value
onlydns records find example.com --name api
onlydns records find example.com --type A
onlydns records find example.com --value 192.0.2.1
onlydns records find example.com --name api --type A --value 192.0.2.1

# Create, modify and delete several records in one all-or-nothing request.
# The file is a JSON array of changes; use --file - to read standard input.
onlydns records patch example.com --file changes.json
```

`changes.json`:

```json
[
  {"action": "create", "name": "api.example.com.", "type": "A", "ttl": 300, "records": ["192.0.2.1"]},
  {"action": "modify", "name": "www.example.com.", "type": "A", "ttl": 60},
  {"action": "delete", "name": "old.example.com.", "type": "CNAME"}
]
```

### 4. Zone History

A version of a zone is saved each time its SOA serial changes.

```bash
# List saved versions, newest first
onlydns history list example.com --limit 20

# Show the records of one version
onlydns history show example.com 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b

# What changed since that version, and what restoring it would do:
# added since (restoring deletes them), deleted since (restoring adds them back),
# changed since (restoring changes them back)
onlydns history diff example.com 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
# ...or the changes from one version to another
onlydns history diff example.com 0193a1b2-... --against 0193a1b3-...

# Restore it: prints the changes it undoes and asks for confirmation.
# Without a terminal (scripts, CI) it refuses unless --yes is given.
onlydns history restore example.com 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
onlydns history restore example.com 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b --yes
```

### 5. DNSSEC Management

```bash
# Get DNSSEC status and DS keys
onlydns dnssec status example.com

# Enable DNSSEC
onlydns dnssec enable example.com

# Disable DNSSEC
onlydns dnssec disable example.com
```

### 6. TSIG Key Management

```bash
# List TSIG keys
onlydns tsig list

# Create a new TSIG key (key name is generated automatically)
onlydns tsig create --algo hmac-sha256

# Get TSIG key details
onlydns tsig get <key_name>

# View TSIG keys and permissions configured on a domain
onlydns tsig get-domain example.com

# Set domain TSIG permissions for whole zone
onlydns tsig set-permissions example.com <key_name> --transfer --update

# Restrict Dynamic DNS Updates to specific subdomain(s) (e.g. ACME DNS-01 challenges)
onlydns tsig set-permissions example.com <key_name> --update --subdomain _acme-challenge
onlydns tsig set-permissions example.com <key_name> -s _acme-challenge -s staging

# Clear domain TSIG keys
onlydns tsig clear example.com
```

## Quick Start (Python SDK)

```python
from onlydns import OnlyDNSClient, RecordType

# Initialize client (uses ONLYDNS_API_TOKEN from environment if not provided)
client = OnlyDNSClient(api_token="your_api_bearer_token")

# 1. List Domains
domains = client.list_domains()
print(f"Managed Domains: {domains}")

# 2. Get DNS Records
records = client.get_records("example.com")
for record in records:
    print(f"{record.name} ({record.type}): {record.records} [TTL {record.ttl}]")

# 3. High-Level Helper: Add an A Record
client.add_record(
    domain_name="example.com",
    name="api",
    type=RecordType.A,
    records=["192.0.2.1"],
    ttl=300
)

# 4. High-Level Helper: Update / Upsert Records
client.update_record(
    domain_name="example.com",
    name="www",
    type=RecordType.CNAME,
    records=["example.com"],
    ttl=600
)

# 5. High-Level Helper: Remove Specific Value or Record
client.remove_record(
    domain_name="example.com",
    name="api",
    type=RecordType.A
)

# 6. High-Level Helper: Find / Filter Records
matches = client.find_records(
    domain_name="example.com",
    name="api",
    type=RecordType.A,
    value="192.0.2.1"
)
```

## Changing Individual Records

`patch_records()` creates, modifies and deletes record sets in one request. All changes are
applied, or none. Record sets you don't name are left alone. The add, update
and remove helpers above use the same request for the record sets they change.

```python
from onlydns import DNSRecordChange, RecordAction, RecordType

client.patch_records("example.com", [
    DNSRecordChange(RecordAction.CREATE, "api.example.com.", RecordType.A, ttl=300, records=["192.0.2.1"]),
    DNSRecordChange(RecordAction.MODIFY, "www.example.com.", RecordType.A, ttl=60),
    DNSRecordChange(RecordAction.DELETE, "old.example.com.", RecordType.CNAME),
])
```

- **create** needs a TTL and records; the record set must not exist yet.
- **modify** takes a TTL, records or both; what you leave out keeps its value.
  Records replace *all* values of the record set.
- **delete** removes the whole record set and takes no TTL or records. To remove
  one value, use modify with the values to keep.
- Deletes are applied first, so a `CNAME` can be replaced by an `A` record in
  one call. Each name and type can be used once per call.
- Names can be relative (`www`, `@` for the domain itself) or full (`www.example.com.`).

| Status | Error | Meaning |
|---|---|---|
| 400 | `ValidationError` | Invalid change, for example a name outside the zone, or the record contents were refused |
| 403 | `APIError` | The token lacks the `records:write` scope, the account is suspended, or the package's record limit would be exceeded |
| 404 | `NotFoundError` | Domain not found, or a record set to modify or delete does not exist |
| 409 | `APIError` | A record set to create already exists, or conflicts with an `A`, `URL` or `PROXY` record of the same name |

## TSIG Key Management

```python
from onlydns import OnlyDNSClient, TsigAlgorithm

client = OnlyDNSClient()

# List TSIG keys
keys = client.get_tsig_keys()

# Create a new TSIG key
new_key = client.create_tsig_key(algorithm=TsigAlgorithm.HMAC_SHA256)
print(f"Created TSIG key: {new_key.name}")

# Inspect TSIG permissions on a domain
domain_tsig = client.get_domain_tsig("example.com")
print(f"Configured TSIG keys for domain: {domain_tsig}")

# Configure domain TSIG permissions across zone
client.update_domain_tsig(
    domain_name="example.com",
    key_name=new_key.name,
    allow_axfr=True,
    allow_dns_update=True
)

# Restrict Dynamic DNS Updates to specific subdomains
client.update_domain_tsig(
    domain_name="example.com",
    key_name=new_key.name,
    allow_axfr=False,
    allow_dns_update=True,
    subdomains=["_acme-challenge", "staging"]
)

# Delete domain TSIG keys
client.delete_domain_tsig("example.com")
```

## DNSSEC & Domain Creation

```python
# Create a new domain
client.create_domain("my-new-domain.com")

# Get DNSSEC status & DS keys
dnssec = client.get_dnssec_status("my-new-domain.com")
print(f"DNSSEC Enabled: {dnssec.enabled}")
for key in dnssec.keys:
    print(f"KeyTag: {key.key_tag}, Digest: {key.digest}")

# Enable DNSSEC
client.enable_dnssec("my-new-domain.com")

# Disable DNSSEC
client.disable_dnssec("my-new-domain.com")
```

## DNS Statistics & Traffic Spikes

```python
from onlydns import OnlyDNSClient, StatsStep

client = OnlyDNSClient()

# 1. Fetch traffic time series by response code bucket
traffic = client.get_stats_traffic(
    "example.com",
    from_time="2026-12-03T00:00:00Z",
    to_time="2026-12-03T23:59:59Z",
    step=StatsStep.ONE_HOUR,
    include_referrals=False,
)
for point in traffic:
    print(f"{point.time}: {point.queries} queries (NOERROR: {point.noerror}, NXDOMAIN: {point.nxdomain})")

# 2. Query type and response code distributions
qtypes = client.get_stats_qtypes("example.com")
rcodes = client.get_stats_rcodes("example.com")

# 3. Top queried subdomains and time series
top_subs = client.get_stats_subdomains("example.com", limit=10)
sub_series = client.get_stats_subdomain_series("example.com", subdomains=["www", "@"], step="5m")

# 4. Investigate NXDOMAIN query floods
nxdomains = client.get_stats_nxdomain("example.com", limit=20)

# 5. Geographical metrics and country time series
countries = client.get_stats_countries("example.com", limit=10)
country_series = client.get_stats_country_series("example.com", top=5, step="1h")

# 6. Monitor account-wide traffic spikes (>= 3x 7-day median baseline)
spikes = client.get_traffic_spikes()
for spike in spikes:
    print(f"Spike alert in zone {spike.zone}: ratio {spike.ratio}x (recent: {spike.recent_queries}, baseline: {spike.baseline_queries})")
```

## Zone History

```python
from onlydns import OnlyDNSClient, diff_records

client = OnlyDNSClient()

# 1. Versions, newest first (offset/limit; default limit 200, maximum 1000)
versions = client.list_history("example.com", limit=20)
# [DNSHistoryPoint(history_id='0193a1b2-...', serial=2026121001, created_at='2026-12-10T08:00:00.000Z'), ...]

# 2. Records of one version, in the same form as get_records()
old = client.get_history_records("example.com", versions[1].history_id)

# 3. What changed since that version (restoring it undoes these changes)
diff = diff_records(old, client.get_records("example.com"))
# diff.added: added since (a restore deletes them)
# diff.removed: deleted since (a restore adds them back)
# diff.changed: RecordSetChange with .before (in the version) and .after (now)

# 4. Restore it (needs the records:write scope). The restore is saved as a
#    new version, so it can be undone the same way.
client.restore_history("example.com", versions[1].history_id)
```

`diff_records(before, after)` matches record sets by name (case and trailing
dot ignored) and type; a set is changed when its TTL or its values differ
(value order ignored).

How many versions and how many days are kept depends on the billing package
(`features.zone_history_changes` and `features.zone_history_retention_days`
from `get_account()`; `-1` means unlimited). A restore is never blocked by
the daily change limit, so a broken zone can always be put back.

Errors (`status_code` on the exception):

| Status | Exception | Meaning |
|---|---|---|
| 403 | `APIError` | Zone history is not in the package, the version is outside the package limits, the token lacks the scope, or the account is suspended |
| 404 | `NotFoundError` | Domain or version not found |
| 409 | `APIError` | The version has no records, so it cannot be restored |

## AI Agent Integration Example

```python
# Example tool function definition for LLM tool calling (OpenAI / LangChain / CrewAI)
def set_dns_endpoint(subdomain: str, ip_address: str, domain: str = "example.com") -> str:
    """Creates or updates a DNS A record for the specified subdomain."""
    client = OnlyDNSClient()
    client.add_record(
        domain_name=domain,
        name=subdomain,
        type="A",
        records=[ip_address],
        ttl=300
    )
    return f"Successfully configured {subdomain}.{domain} -> {ip_address}"
```

## License

MIT License.
