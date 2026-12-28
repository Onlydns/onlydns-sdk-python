"""Client implementation for OnlyDNS API."""

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Union

from .config import get_api_key, load_config
from .exceptions import (
    APIError,
    AuthenticationError,
    NotFoundError,
    OnlyDNSError,
    ValidationError,
)
from .models import (
    AccountInfo,
    AccountMetricsResponse,
    AccountOidcConfig,
    AccountOidcTestResponse,
    BillingStatusResponse,
    DNSHistoryPoint,
    DNSRecord,
    DNSRecordChange,
    DNSSECStatus,
    DomainTsigPermissions,
    RecordAction,
    RecordType,
    StatsCountryPoint,
    StatsCountryRow,
    StatsNxdomainRow,
    StatsQtypeRow,
    StatsRcodeRow,
    StatsSpikeRow,
    StatsStep,
    StatsSubdomainPoint,
    StatsSubdomainRow,
    StatsTrafficPoint,
    TsigAlgorithm,
    TsigKey,
)


def _normalize_domain(domain: str) -> str:
    """Normalize a domain name by stripping whitespace, trailing dots, and lowercasing."""
    return domain.strip().rstrip(".").lower()


def _full_record_name(name: str, domain_name: str) -> str:
    """Complete a relative name ('www', '@') to a full host name in the domain.

    Names that are empty, or end with a dot but are outside the domain, are left
    for the API to refuse.
    """
    domain = _normalize_domain(domain_name)
    trimmed = name.strip().lower()
    clean = trimmed.rstrip(".")
    if trimmed == "@":
        return f"{domain}."
    if clean == domain or clean.endswith(f".{domain}"):
        return f"{clean}."
    if not trimmed or trimmed.endswith("."):
        return trimmed
    return f"{clean}.{domain}."


def _type_str(record: DNSRecord) -> str:
    return (record.type.value if isinstance(record.type, RecordType) else str(record.type)).upper()


def _find_record_set(
    records: List[DNSRecord], domain_name: str, name: str, rtype: str
) -> Optional[DNSRecord]:
    full_name = _full_record_name(name, domain_name)
    for r in records:
        if _full_record_name(r.name, domain_name) == full_name and _type_str(r) == rtype:
            return r
    return None


class OnlyDNSClient:
    """Client for interacting with OnlyDNS REST API.

    Designed for human developers and autonomous AI agents.
    Provides direct API mappings and high-level atomic helper methods.
    """

    DEFAULT_BASE_URL = "https://api.onlydns.com/v1"

    def __init__(
        self,
        api_token: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 30.0,
    ):
        """Initialize OnlyDNSClient.

        Args:
            api_token: OnlyDNS API bearer token. If omitted, checks
                       `ONLYDNS_API_TOKEN` environment variable,
                       or stored credentials in `~/.config/onlydns/config.json`.
            base_url: Base API URL (defaults to https://api.onlydns.com/v1).
            timeout: HTTP request timeout in seconds.
        """
        token = api_token or get_api_key()
        if not token:
            raise AuthenticationError(
                "API token is required. Pass api_token, set ONLYDNS_API_TOKEN environment variable, "
                "or configure it with `onlydns config set-key <KEY>`."
            )
        resolved_base_url = (
            base_url
            or os.environ.get("ONLYDNS_BASE_URL")
            or load_config().get("base_url")
            or self.DEFAULT_BASE_URL
        )
        self.api_token = token
        self.base_url = resolved_base_url.rstrip("/")
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        body: Optional[Any] = None,
    ) -> Any:
        """Send HTTP request to OnlyDNS API and parse response."""
        url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            filtered_params = {k: v for k, v in params.items() if v is not None}
            if filtered_params:
                url += f"?{urllib.parse.urlencode(filtered_params)}"

        headers = {
            "Authorization": f"Bearer {self.api_token}",
            "Accept": "application/json",
            "User-Agent": "OnlyDNS-Python-SDK/1.3.0",
        }

        data_bytes = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data_bytes = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            url=url,
            data=data_bytes,
            headers=headers,
            method=method.upper(),
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                status = response.status
                resp_bytes = response.read()
                if status == 204 or not resp_bytes:
                    return None
                try:
                    return json.loads(resp_bytes.decode("utf-8"))
                except json.JSONDecodeError:
                    return resp_bytes.decode("utf-8")
        except urllib.error.HTTPError as e:
            status = e.code
            error_details = []
            error_title = ""
            try:
                err_data = json.loads(e.read().decode("utf-8"))
                if isinstance(err_data, dict):
                    error_title = err_data.get("title", "")
                    desc = err_data.get("description", [])
                    if isinstance(desc, list):
                        error_details = desc
                    elif isinstance(desc, str):
                        error_details = [desc]
            except Exception:
                pass

            msg = error_title or f"HTTP {status} {e.reason}"
            if status == 400:
                raise ValidationError(msg, status_code=status, details=error_details) from e
            elif status == 401:
                raise AuthenticationError(msg or "Access token is missing or invalid", status_code=status, details=error_details) from e
            elif status == 404:
                raise NotFoundError(msg or "Resource not found", status_code=status, details=error_details) from e
            else:
                raise APIError(msg, status_code=status, details=error_details) from e
        except urllib.error.URLError as e:
            raise OnlyDNSError(f"Network error: {e.reason}") from e

    # --------------------------------------------------------------------------
    # Domain & Record API Methods
    # --------------------------------------------------------------------------

    def create_domain(self, domain: str) -> None:
        """Create a new DNS domain.

        Args:
            domain: Domain name to create (e.g. 'example.com').
        """
        self._request("POST", "/dns", body={"domain": domain})

    def list_domains(self, offset: int = 0, limit: int = 200) -> List[str]:
        """List all domains in the account.

        Args:
            offset: Pagination offset.
            limit: Maximum number of domains per page (max 1000).

        Returns:
            List of domain names (e.g. ['example.com', 'example.net']).
        """
        res = self._request("GET", "/dns", params={"offset": offset, "limit": limit})
        return res if isinstance(res, list) else []

    def get_records(self, domain_name: str) -> List[DNSRecord]:
        """Get all DNS records for a domain.

        Args:
            domain_name: Domain name (e.g. 'example.com').

        Returns:
            List of DNSRecord objects.
        """
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        res = self._request("GET", f"/dns/{encoded_domain}/records")
        if not isinstance(res, list):
            return []
        return [DNSRecord.from_dict(item) for item in res]

    def replace_records(
        self,
        domain_name: str,
        records: List[Union[DNSRecord, Dict[str, Any]]],
    ) -> None:
        """Replace all DNS records on a domain (atomic bulk replace).

        Args:
            domain_name: Domain name.
            records: Complete list of DNS records to set.
        """
        payload = [
            r.to_dict() if isinstance(r, DNSRecord) else r
            for r in records
        ]
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        self._request("PUT", f"/dns/{encoded_domain}/records", body=payload)

    def patch_records(
        self,
        domain_name: str,
        changes: List[Union[DNSRecordChange, Dict[str, Any]]],
    ) -> None:
        """Create, modify and delete individual record sets.

        All changes are applied, or none. Record sets that are not named are
        left alone. Requires the records:write scope.

        Args:
            domain_name: Domain name.
            changes: List of changes, each matched to a record set by name and type.

        Raises:
            NotFoundError: a record set to modify or delete does not exist.
            APIError: status 409 when a record set to create already exists.
        """
        payload = [
            c.to_dict() if isinstance(c, DNSRecordChange) else dict(c)
            for c in changes
        ]
        for change in payload:
            if isinstance(change.get("name"), str):
                change["name"] = _full_record_name(change["name"], domain_name)
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        self._request("PATCH", f"/dns/{encoded_domain}/records", body=payload)

    # --------------------------------------------------------------------------
    # Zone History
    # --------------------------------------------------------------------------

    def list_history(
        self,
        domain_name: str,
        offset: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> List[DNSHistoryPoint]:
        """List the saved versions of a zone, newest first.

        A version is saved each time the zone's SOA serial changes. How many
        versions and how many days are available depends on the billing package.

        Args:
            domain_name: Domain name (e.g. 'example.com').
            offset: Number of versions to skip.
            limit: Maximum number of versions (default 200, maximum 1000).

        Raises:
            APIError: status 403 when the package includes no zone history.
        """
        encoded = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        res = self._request("GET", f"/dns/{encoded}/history", params={"offset": offset, "limit": limit})
        if not isinstance(res, list):
            return []
        return [DNSHistoryPoint.from_dict(item) for item in res if isinstance(item, dict)]

    def get_history_records(self, domain_name: str, history_id: str) -> List[DNSRecord]:
        """Get the records of a saved zone version, in the same form as
        get_records(), so the two can be compared with diff_records().
        """
        encoded = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        hid = urllib.parse.quote(history_id, safe="")
        res = self._request("GET", f"/dns/{encoded}/history/{hid}/records")
        if not isinstance(res, list):
            return []
        return [DNSRecord.from_dict(item) for item in res if isinstance(item, dict)]

    def restore_history(self, domain_name: str, history_id: str) -> None:
        """Replace the zone's current records with those of a saved version.

        The restore is itself saved as a new version, so it can be undone. It is
        never blocked by the daily change limit. Requires the records:write scope.

        Raises:
            APIError: status 403 (outside the package limits, suspended account
                or missing scope) or 409 (the version has no records).
        """
        encoded = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        hid = urllib.parse.quote(history_id, safe="")
        self._request("POST", f"/dns/{encoded}/history/{hid}/restore")

    # --------------------------------------------------------------------------
    # High-Level Atomic Record Helpers (Optimized for AI Agents and Developers)
    # --------------------------------------------------------------------------

    def add_record(
        self,
        domain_name: str,
        name: str,
        type: Union[RecordType, str],
        records: Union[str, List[str]],
        ttl: Optional[int] = 300,
    ) -> List[DNSRecord]:
        """Add or merge DNS record(s) on a domain.

        If a record with matching name and type already exists, appends new values
        and updates TTL. Otherwise, appends a new DNSRecord entry.

        Args:
            domain_name: Domain name.
            name: Hostname (e.g. '@', 'www', 'subdomain').
            type: Record type (e.g. 'A', 'CNAME', 'TXT').
            records: Single value string or list of values.
            ttl: Time-To-Live in seconds. None keeps the current TTL (300 for a new record).

        Returns:
            Updated list of all DNSRecord objects on the domain.
        """
        rtype_str = type.value if isinstance(type, RecordType) else str(type).upper()
        values = [records] if isinstance(records, str) else list(records)

        current_records = self.get_records(domain_name)
        record = _find_record_set(current_records, domain_name, name, rtype_str)

        if record is None:
            record = DNSRecord(
                name=_full_record_name(name, domain_name),
                type=RecordType(rtype_str) if rtype_str in RecordType._value2member_map_ else rtype_str,  # type: ignore[arg-type]
                ttl=ttl if ttl is not None else 300,
                records=values,
            )
            self.patch_records(
                domain_name,
                [DNSRecordChange(RecordAction.CREATE, record.name, record.type, record.ttl, values)],
            )
            current_records.append(record)
            return current_records

        record.records.extend(v for v in dict.fromkeys(values) if v not in record.records)
        if ttl is not None:
            record.ttl = ttl
        self.patch_records(
            domain_name,
            [DNSRecordChange(RecordAction.MODIFY, record.name, record.type, ttl, record.records)],
        )
        return current_records

    def remove_record(
        self,
        domain_name: str,
        name: str,
        type: Optional[Union[RecordType, str]] = None,
        value: Optional[str] = None,
    ) -> List[DNSRecord]:
        """Remove matching record(s) or a specific record value from a domain.

        Args:
            domain_name: Domain name.
            name: Hostname to match.
            type: Optional record type filter.
            value: Optional specific value to remove. If omitted, removes entire record entry.

        Returns:
            Updated list of all DNSRecord objects on the domain.
        """
        rtype_str = (type.value if isinstance(type, RecordType) else str(type).upper()) if type else None
        full_name = _full_record_name(name, domain_name)

        updated_records: List[DNSRecord] = []
        changes: List[Union[DNSRecordChange, Dict[str, Any]]] = []
        for r in self.get_records(domain_name):
            name_matches = _full_record_name(r.name, domain_name) == full_name
            type_matches = rtype_str is None or _type_str(r) == rtype_str
            if not name_matches or not type_matches or (value is not None and value not in r.records):
                updated_records.append(r)
                continue

            remaining = [v for v in r.records if v != value] if value is not None else []
            if not remaining:
                changes.append(DNSRecordChange(RecordAction.DELETE, r.name, r.type))
                continue
            r.records = remaining
            changes.append(DNSRecordChange(RecordAction.MODIFY, r.name, r.type, records=remaining))
            updated_records.append(r)

        if changes:
            self.patch_records(domain_name, changes)
        return updated_records

    def update_record(
        self,
        domain_name: str,
        name: str,
        type: Union[RecordType, str],
        records: Union[str, List[str]],
        ttl: Optional[int] = None,
    ) -> List[DNSRecord]:
        """Replace all values for a specific hostname + type combination.

        Args:
            domain_name: Domain name.
            name: Hostname.
            type: Record type.
            records: New record value(s).
            ttl: Optional new TTL. If omitted, retains existing TTL or defaults to 300.

        Returns:
            Updated list of all DNSRecord objects on the domain.
        """
        rtype_str = type.value if isinstance(type, RecordType) else str(type).upper()
        values = [records] if isinstance(records, str) else list(records)

        current_records = self.get_records(domain_name)
        record = _find_record_set(current_records, domain_name, name, rtype_str)

        if record is None:
            record = DNSRecord(
                name=_full_record_name(name, domain_name),
                type=RecordType(rtype_str) if rtype_str in RecordType._value2member_map_ else rtype_str,  # type: ignore[arg-type]
                ttl=ttl if ttl is not None else 300,
                records=values,
            )
            self.patch_records(
                domain_name,
                [DNSRecordChange(RecordAction.CREATE, record.name, record.type, record.ttl, values)],
            )
            current_records.append(record)
            return current_records

        record.records = values
        if ttl is not None:
            record.ttl = ttl
        self.patch_records(
            domain_name,
            [DNSRecordChange(RecordAction.MODIFY, record.name, record.type, ttl, record.records)],
        )
        return current_records

    def find_records(
        self,
        domain_name: str,
        name: Optional[str] = None,
        type: Optional[Union[RecordType, str]] = None,
        value: Optional[str] = None,
    ) -> List[DNSRecord]:
        """Query and filter DNS records by name, type, and/or value without altering them.

        Args:
            domain_name: Domain name.
            name: Optional name filter (case-insensitive substring match).
            type: Optional record type filter.
            value: Optional record value filter (case-insensitive substring match).

        Returns:
            Filtered list of DNSRecord objects.
        """
        records = self.get_records(domain_name)
        rtype_str = (type.value if isinstance(type, RecordType) else str(type).upper()) if type else None
        name_lower = name.strip().lower() if name is not None else None
        val_lower = value.strip().lower() if value is not None else None

        filtered = []
        for r in records:
            current_type_str = r.type.value if isinstance(r.type, RecordType) else str(r.type)
            if name_lower is not None and name_lower not in r.name.lower():
                continue
            if rtype_str is not None and current_type_str.upper() != rtype_str:
                continue
            if val_lower is not None:
                if not any(val_lower in v.lower() for v in r.records):
                    continue
            filtered.append(r)
        return filtered

    # --------------------------------------------------------------------------
    # TSIG Key Management Methods
    # --------------------------------------------------------------------------

    def get_tsig_keys(self) -> List[TsigKey]:
        """Get all DNS TSIG keys for the account."""
        res = self._request("GET", "/dns/tsig")
        if isinstance(res, dict) and "tsigKeys" in res:
            return [TsigKey.from_dict(k) for k in res["tsigKeys"]]
        return []

    def create_tsig_key(
        self,
        algorithm: Optional[Union[TsigAlgorithm, str]] = None,
    ) -> TsigKey:
        """Create a new TSIG key for the account.

        Args:
            algorithm: Optional TSIG algorithm (e.g. 'hmac-sha256').

        Returns:
            Created TsigKey object.
        """
        body = {}
        if algorithm:
            alg_str = algorithm.value if isinstance(algorithm, TsigAlgorithm) else str(algorithm)
            body["algorithm"] = alg_str

        res = self._request("POST", "/dns/tsig", body=body if body else None)
        return TsigKey.from_dict(res)

    def get_tsig_key(self, key_name: str) -> TsigKey:
        """Get details for a specific TSIG key by name.

        Args:
            key_name: TSIG key name.

        Returns:
            TsigKey object.
        """
        encoded_key = urllib.parse.quote(key_name, safe="")
        res = self._request("GET", f"/dns/tsig/{encoded_key}")
        return TsigKey.from_dict(res)

    def get_domain_tsig(self, domain_name: str) -> Dict[str, DomainTsigPermissions]:
        """Get all TSIG keys and permissions associated with a domain.

        Args:
            domain_name: Domain name.

        Returns:
            Dictionary mapping TSIG key names to DomainTsigPermissions.
        """
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        res = self._request("GET", f"/dns/{encoded_domain}/tsig")
        if isinstance(res, dict):
            return {
                k: DomainTsigPermissions.from_dict(v if isinstance(v, dict) else {})
                for k, v in res.items()
            }
        return {}

    def delete_domain_tsig(self, domain_name: str) -> None:
        """Delete all TSIG keys associated with a domain.

        Args:
            domain_name: Domain name.
        """
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        self._request("DELETE", f"/dns/{encoded_domain}/tsig")

    def update_domain_tsig(
        self,
        domain_name: str,
        key_name: str,
        allow_axfr: bool,
        allow_dns_update: bool,
        subdomains: Optional[List[str]] = None,
    ) -> None:
        """Update the TSIG key access settings on a domain.

        Args:
            domain_name: Domain name.
            key_name: TSIG key name.
            allow_axfr: Whether to allow AXFR zone transfers.
            allow_dns_update: Whether to allow dynamic DNS updates.
            subdomains: Optional list of subdomains to restrict dynamic DNS updates to.
        """
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        encoded_key = urllib.parse.quote(key_name, safe="")
        body: Dict[str, Any] = {
            "allowAxfr": bool(allow_axfr),
            "allowDnsUpdate": bool(allow_dns_update),
        }
        if subdomains is not None:
            body["subdomains"] = list(subdomains)
        self._request("PATCH", f"/dns/{encoded_domain}/tsig/{encoded_key}", body=body)

    # --------------------------------------------------------------------------
    # DNSSEC Management Methods
    # --------------------------------------------------------------------------

    def get_dnssec_status(self, domain_name: str) -> DNSSECStatus:
        """Get DNSSEC status and DS keys for a domain.

        Args:
            domain_name: Domain name.

        Returns:
            DNSSECStatus object.
        """
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        res = self._request("GET", f"/dns/{encoded_domain}/dnssec")
        return DNSSECStatus.from_dict(res if isinstance(res, dict) else {})

    def enable_dnssec(self, domain_name: str) -> None:
        """Enable DNSSEC for a domain.

        Args:
            domain_name: Domain name.
        """
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        self._request("POST", f"/dns/{encoded_domain}/dnssec")

    def disable_dnssec(self, domain_name: str) -> None:
        """Disable DNSSEC for a domain.

        Args:
            domain_name: Domain name.
        """
        encoded_domain = urllib.parse.quote(domain_name, safe="")
        self._request("DELETE", f"/dns/{encoded_domain}/dnssec")

    # --------------------------------------------------------------------------
    # Account & Custom OIDC SSO Methods
    # --------------------------------------------------------------------------

    def get_account(self) -> AccountInfo:
        """Retrieve account metadata, contact details, and billing package feature entitlements.

        Returns:
            AccountInfo object.
        """
        res = self._request("GET", "/account")
        return AccountInfo.from_dict(res if isinstance(res, dict) else {})

    def get_account_billing(self) -> BillingStatusResponse:
        """Retrieve account billing status, balances, and non-payment suspension state.

        Returns:
            BillingStatusResponse object.
        """
        res = self._request("GET", "/account/billing")
        return BillingStatusResponse.from_dict(res if isinstance(res, dict) else {})

    def get_account_metrics(self) -> AccountMetricsResponse:
        """Retrieve real-time account resource usage and plan feature limits.

        Returns:
            AccountMetricsResponse object.
        """
        res = self._request("GET", "/account/metrics")
        return AccountMetricsResponse.from_dict(res if isinstance(res, dict) else {})

    def get_account_oidc(self) -> AccountOidcConfig:
        """Retrieve custom OIDC Single Sign-On configuration, enforcement policy, and non-compliant users.

        Returns:
            AccountOidcConfig object.
        """
        res = self._request("GET", "/account/oidc")
        return AccountOidcConfig.from_dict(res if isinstance(res, dict) else {})

    def save_account_oidc(
        self,
        discovery_url: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        enforce_sso: Optional[bool] = None,
    ) -> AccountOidcConfig:
        """Create or update custom OIDC Single Sign-On configuration and enforcement settings.

        Args:
            discovery_url: OIDC Discovery URL.
            client_id: OIDC Client ID.
            client_secret: OIDC Client Secret.
            enforce_sso: Whether to enforce SSO login policy.

        Returns:
            AccountOidcConfig object.
        """
        body: Dict[str, Any] = {}
        if discovery_url is not None:
            body["discoveryUrl"] = discovery_url
        if client_id is not None:
            body["clientId"] = client_id
        if client_secret is not None:
            body["clientSecret"] = client_secret
        if enforce_sso is not None:
            body["enforceSso"] = enforce_sso

        res = self._request("POST", "/account/oidc", body=body)
        return AccountOidcConfig.from_dict(res if isinstance(res, dict) else {})

    def delete_account_oidc(self) -> Dict[str, Any]:
        """Remove custom OIDC Single Sign-On configuration from the account.

        Returns:
            Dictionary with deletion status and message.
        """
        res = self._request("DELETE", "/account/oidc")
        return res if isinstance(res, dict) else {"success": True}

    def test_account_oidc(
        self,
        discovery_url: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
    ) -> AccountOidcTestResponse:
        """Test OIDC discovery URL reachability and retrieve identity provider endpoint metadata.

        Args:
            discovery_url: Optional discovery URL to test (defaults to configured URL if omitted).
            client_id: Optional client ID to validate.
            client_secret: Optional client secret to validate.

        Returns:
            AccountOidcTestResponse object.
        """
        body: Dict[str, Any] = {}
        if discovery_url is not None:
            body["discoveryUrl"] = discovery_url
        if client_id is not None:
            body["clientId"] = client_id
        if client_secret is not None:
            body["clientSecret"] = client_secret
        res = self._request("POST", "/account/oidc/test", body=body if body else None)
        return AccountOidcTestResponse.from_dict(res if isinstance(res, dict) else {})

    # --------------------------------------------------------------------------
    # DNS Statistics & Traffic Spikes API
    # --------------------------------------------------------------------------

    def get_stats_traffic(
        self,
        domain_name: str,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        step: Optional[Union[StatsStep, str]] = None,
        include_referrals: Optional[bool] = None,
    ) -> List[StatsTrafficPoint]:
        """Retrieve traffic time series for a zone, split by response code bucket.

        Args:
            domain_name: Domain name (e.g. 'example.com').
            from_time: Start of the range (inclusive), UTC date-time string.
            to_time: End of the range (exclusive), UTC date-time string.
            step: Bucket size (e.g. '1m', '5m', '15m', '1h', '1d').
            include_referrals: Include queries answered with referrals to child zones.

        Returns:
            List of StatsTrafficPoint objects.
        """
        encoded_domain = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        params: Dict[str, Any] = {}
        if from_time is not None:
            params["from"] = from_time
        if to_time is not None:
            params["to"] = to_time
        if step is not None:
            params["step"] = step.value if isinstance(step, StatsStep) else str(step)
        if include_referrals is not None:
            params["includeReferrals"] = "true" if include_referrals else "false"

        res = self._request("GET", f"/dns/{encoded_domain}/stats/traffic", params=params)
        if not isinstance(res, list):
            return []
        return [StatsTrafficPoint.from_dict(item) for item in res]

    def get_stats_qtypes(
        self,
        domain_name: str,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        include_referrals: Optional[bool] = None,
    ) -> List[StatsQtypeRow]:
        """Retrieve query distribution by DNS query type (RR type) for a zone.

        Args:
            domain_name: Domain name.
            from_time: Start of range, UTC.
            to_time: End of range, UTC.
            include_referrals: Include queries answered with referrals.

        Returns:
            List of StatsQtypeRow objects.
        """
        encoded_domain = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        params: Dict[str, Any] = {}
        if from_time is not None:
            params["from"] = from_time
        if to_time is not None:
            params["to"] = to_time
        if include_referrals is not None:
            params["includeReferrals"] = "true" if include_referrals else "false"

        res = self._request("GET", f"/dns/{encoded_domain}/stats/qtypes", params=params)
        if not isinstance(res, list):
            return []
        return [StatsQtypeRow.from_dict(item) for item in res]

    def get_stats_rcodes(
        self,
        domain_name: str,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        include_referrals: Optional[bool] = None,
    ) -> List[StatsRcodeRow]:
        """Retrieve query distribution by DNS response code (RCODE) for a zone.

        Args:
            domain_name: Domain name.
            from_time: Start of range, UTC.
            to_time: End of range, UTC.
            include_referrals: Include queries answered with referrals.

        Returns:
            List of StatsRcodeRow objects.
        """
        encoded_domain = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        params: Dict[str, Any] = {}
        if from_time is not None:
            params["from"] = from_time
        if to_time is not None:
            params["to"] = to_time
        if include_referrals is not None:
            params["includeReferrals"] = "true" if include_referrals else "false"

        res = self._request("GET", f"/dns/{encoded_domain}/stats/rcodes", params=params)
        if not isinstance(res, list):
            return []
        return [StatsRcodeRow.from_dict(item) for item in res]

    def get_stats_subdomains(
        self,
        domain_name: str,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        limit: Optional[int] = None,
        include_referrals: Optional[bool] = None,
    ) -> List[StatsSubdomainRow]:
        """Retrieve top queried subdomains with NXDOMAIN counts for a zone.

        Args:
            domain_name: Domain name.
            from_time: Start of range, UTC.
            to_time: End of range, UTC.
            limit: Number of rows (default 20, max 1000).
            include_referrals: Include queries answered with referrals.

        Returns:
            List of StatsSubdomainRow objects.
        """
        encoded_domain = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        params: Dict[str, Any] = {}
        if from_time is not None:
            params["from"] = from_time
        if to_time is not None:
            params["to"] = to_time
        if limit is not None:
            params["limit"] = limit
        if include_referrals is not None:
            params["includeReferrals"] = "true" if include_referrals else "false"

        res = self._request("GET", f"/dns/{encoded_domain}/stats/subdomains", params=params)
        if not isinstance(res, list):
            return []
        return [StatsSubdomainRow.from_dict(item) for item in res]

    def get_stats_subdomain_series(
        self,
        domain_name: str,
        subdomains: Union[str, List[str]],
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        step: Optional[Union[StatsStep, str]] = None,
        include_referrals: Optional[bool] = None,
    ) -> List[StatsSubdomainPoint]:
        """Retrieve traffic time series for selected subdomains of a zone.

        Args:
            domain_name: Domain name.
            subdomains: Subdomain label string or list of subdomains (e.g. ['www', '@']).
            from_time: Start of range, UTC.
            to_time: End of range, UTC.
            step: Bucket size.
            include_referrals: Include queries answered with referrals.

        Returns:
            List of StatsSubdomainPoint objects.
        """
        encoded_domain = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        sub_str = ",".join(subdomains) if isinstance(subdomains, (list, tuple)) else str(subdomains)
        params: Dict[str, Any] = {"subdomains": sub_str}
        if from_time is not None:
            params["from"] = from_time
        if to_time is not None:
            params["to"] = to_time
        if step is not None:
            params["step"] = step.value if isinstance(step, StatsStep) else str(step)
        if include_referrals is not None:
            params["includeReferrals"] = "true" if include_referrals else "false"

        res = self._request("GET", f"/dns/{encoded_domain}/stats/subdomains/series", params=params)
        if not isinstance(res, list):
            return []
        return [StatsSubdomainPoint.from_dict(item) for item in res]

    def get_stats_nxdomain(
        self,
        domain_name: str,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[StatsNxdomainRow]:
        """Retrieve top queried non-existent domain names for a zone.

        Args:
            domain_name: Domain name.
            from_time: Start of range, UTC.
            to_time: End of range, UTC.
            limit: Number of rows (default 20, max 1000).

        Returns:
            List of StatsNxdomainRow objects.
        """
        encoded_domain = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        params: Dict[str, Any] = {}
        if from_time is not None:
            params["from"] = from_time
        if to_time is not None:
            params["to"] = to_time
        if limit is not None:
            params["limit"] = limit

        res = self._request("GET", f"/dns/{encoded_domain}/stats/nxdomain", params=params)
        if not isinstance(res, list):
            return []
        return [StatsNxdomainRow.from_dict(item) for item in res]

    def get_stats_countries(
        self,
        domain_name: str,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        limit: Optional[int] = None,
        include_referrals: Optional[bool] = None,
    ) -> List[StatsCountryRow]:
        """Retrieve query distribution by client/resolver country for a zone.

        Args:
            domain_name: Domain name.
            from_time: Start of range, UTC.
            to_time: End of range, UTC.
            limit: Number of rows (default 20, max 1000).
            include_referrals: Include queries answered with referrals.

        Returns:
            List of StatsCountryRow objects.
        """
        encoded_domain = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        params: Dict[str, Any] = {}
        if from_time is not None:
            params["from"] = from_time
        if to_time is not None:
            params["to"] = to_time
        if limit is not None:
            params["limit"] = limit
        if include_referrals is not None:
            params["includeReferrals"] = "true" if include_referrals else "false"

        res = self._request("GET", f"/dns/{encoded_domain}/stats/countries", params=params)
        if not isinstance(res, list):
            return []
        return [StatsCountryRow.from_dict(item) for item in res]

    def get_stats_country_series(
        self,
        domain_name: str,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        step: Optional[Union[StatsStep, str]] = None,
        top: Optional[int] = None,
        include_referrals: Optional[bool] = None,
    ) -> List[StatsCountryPoint]:
        """Retrieve traffic time series for top countries for a zone.

        Args:
            domain_name: Domain name.
            from_time: Start of range, UTC.
            to_time: End of range, UTC.
            step: Bucket size.
            top: Number of countries returned as their own series (1-10, default 5).
            include_referrals: Include queries answered with referrals.

        Returns:
            List of StatsCountryPoint objects.
        """
        encoded_domain = urllib.parse.quote(_normalize_domain(domain_name), safe="")
        params: Dict[str, Any] = {}
        if from_time is not None:
            params["from"] = from_time
        if to_time is not None:
            params["to"] = to_time
        if step is not None:
            params["step"] = step.value if isinstance(step, StatsStep) else str(step)
        if top is not None:
            params["top"] = top
        if include_referrals is not None:
            params["includeReferrals"] = "true" if include_referrals else "false"

        res = self._request("GET", f"/dns/{encoded_domain}/stats/countries/series", params=params)
        if not isinstance(res, list):
            return []
        return [StatsCountryPoint.from_dict(item) for item in res]

    def get_traffic_spikes(self) -> List[StatsSpikeRow]:
        """Retrieve zones exhibiting unusual traffic surges across all zones in the account.

        Returns:
            List of StatsSpikeRow objects.
        """
        res = self._request("GET", "/dns/spikeStats")
        if not isinstance(res, list):
            return []
        return [StatsSpikeRow.from_dict(item) for item in res]
