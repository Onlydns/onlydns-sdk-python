"""Unit tests for OnlyDNS Python SDK."""

import json
import unittest
from unittest.mock import MagicMock, patch
import urllib.error

from onlydns import (
    OnlyDNSClient,
    AuthenticationError,
    NotFoundError,
    ValidationError,
    APIError,
    DNSRecord,
    DNSRecordChange,
    RecordAction,
    RecordType,
    TsigKey,
    TsigAlgorithm,
    DNSSECStatus,
    DNSSECDsKey,
    DNSSECKeyAlgorithm,
    DNSSECKeyDigestType,
    StatsStep,
    StatsTrafficPoint,
    StatsQtypeRow,
    StatsRcodeRow,
    StatsSubdomainRow,
    StatsSubdomainPoint,
    StatsNxdomainRow,
    StatsCountryRow,
    StatsCountryPoint,
    StatsSpikeRow,
    DNSHistoryPoint,
    BillingPackageFeatures,
    diff_records,
)


class TestOnlyDNSClient(unittest.TestCase):

    def setUp(self):
        self.client = OnlyDNSClient(api_token="test_token_123")

    @patch("urllib.request.urlopen")
    def test_list_domains(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(["example.com", "example.net"]).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        domains = self.client.list_domains()
        self.assertEqual(domains, ["example.com", "example.net"])
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.full_url, "https://api.onlydns.com/v1/dns?offset=0&limit=200")

    @patch("urllib.request.urlopen")
    def test_get_records(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps([
            {"name": "@", "type": "A", "ttl": 300, "records": ["192.0.2.1"]},
            {"name": "www", "type": "CNAME", "ttl": 600, "records": ["example.com"]},
        ]).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        records = self.client.get_records("example.com")
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].name, "@")
        self.assertEqual(records[0].type, RecordType.A)
        self.assertEqual(records[0].records, ["192.0.2.1"])
        self.assertEqual(records[1].type, RecordType.CNAME)

    @patch("urllib.request.urlopen")
    def test_add_record_helper_merges_existing(self, mock_urlopen):
        mock_get_resp = MagicMock()
        mock_get_resp.status = 200
        mock_get_resp.read.return_value = json.dumps([
            {"name": "mail", "type": "A", "ttl": 300, "records": ["192.0.2.10"]}
        ]).encode("utf-8")

        mock_patch_resp = MagicMock()
        mock_patch_resp.status = 204
        mock_patch_resp.read.return_value = b""

        mock_urlopen.return_value.__enter__.side_effect = [mock_get_resp, mock_patch_resp]

        updated = self.client.add_record("example.com", "mail", RecordType.A, "192.0.2.11", ttl=300)
        self.assertEqual(len(updated), 1)
        self.assertEqual(updated[0].records, ["192.0.2.10", "192.0.2.11"])

    @patch("urllib.request.urlopen")
    def test_patch_records(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 204
        mock_resp.read.return_value = b""
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        self.client.patch_records("example.com", [
            DNSRecordChange(RecordAction.CREATE, "api.example.com.", RecordType.A, ttl=300, records=["192.0.2.1"]),
            DNSRecordChange("modify", "www.example.com.", "A", ttl=0),
            {"action": "delete", "name": "old.example.com.", "type": "CNAME"},
        ])
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_method(), "PATCH")
        self.assertEqual(req.full_url, "https://api.onlydns.com/v1/dns/example.com/records")
        self.assertEqual(json.loads(req.data), [
            {"action": "create", "name": "api.example.com.", "type": "A", "ttl": 300, "records": ["192.0.2.1"]},
            {"action": "modify", "name": "www.example.com.", "type": "A", "ttl": 0},
            {"action": "delete", "name": "old.example.com.", "type": "CNAME"},
        ])

    @patch("urllib.request.urlopen")
    def test_remove_record_helper(self, mock_urlopen):
        mock_get_resp = MagicMock()
        mock_get_resp.status = 200
        mock_get_resp.read.return_value = json.dumps([
            {"name": "api", "type": "A", "ttl": 300, "records": ["1.1.1.1", "2.2.2.2"]},
            {"name": "web", "type": "A", "ttl": 300, "records": ["3.3.3.3"]}
        ]).encode("utf-8")

        mock_patch_resp = MagicMock()
        mock_patch_resp.status = 204
        mock_patch_resp.read.return_value = b""

        mock_urlopen.return_value.__enter__.side_effect = [mock_get_resp, mock_patch_resp]

        # Remove single value from 'api'
        updated = self.client.remove_record("example.com", "api", RecordType.A, value="1.1.1.1")
        self.assertEqual(len(updated), 2)
        self.assertEqual(updated[0].records, ["2.2.2.2"])

    def test_record_helpers_change_only_their_record_sets(self):
        zone = [
            {"name": "www.example.com.", "type": "A", "ttl": 300, "records": ["192.0.2.1"]},
            {"name": "www.example.com.", "type": "TXT", "ttl": 300, "records": ['"x"']},
            {"name": "other.example.com.", "type": "A", "ttl": 300, "records": ["192.0.2.9"]},
        ]
        www = {"name": "www.example.com.", "type": "A"}
        new = {"name": "new.example.com.", "type": "A"}
        five = {"records": ["192.0.2.5"]}
        c = self.client
        cases = [
            (lambda: c.add_record("example.com", "new", "A", "192.0.2.5"), [{"action": "create", **new, "ttl": 300, **five}], 4),
            (lambda: c.add_record("example.com", "new", "A", "192.0.2.5", ttl=None), [{"action": "create", **new, "ttl": 300, **five}], 4),
            (lambda: c.add_record("example.com", "www", "A", "192.0.2.5", ttl=None),
             [{"action": "modify", **www, "records": ["192.0.2.1", "192.0.2.5"]}], 3),
            (lambda: c.update_record("example.com", "www", "A", "192.0.2.5"), [{"action": "modify", **www, **five}], 3),
            (lambda: c.update_record("example.com", "new", "A", "192.0.2.5", ttl=60), [{"action": "create", **new, "ttl": 60, **five}], 4),
            (lambda: c.remove_record("example.com", "www"),
             [{"action": "delete", **www}, {"action": "delete", **www, "type": "TXT"}], 1),
            (lambda: c.remove_record("example.com", "www", "A", "192.0.2.1"), [{"action": "delete", **www}], 2),
            (lambda: c.remove_record("example.com", "www", "A", "192.0.2.77"), None, 3),
        ]
        for i, (run, sent, count) in enumerate(cases):
            with self.subTest(case=i), patch.object(c, "_request", side_effect=[json.loads(json.dumps(zone)), None]) as request:
                self.assertEqual(len(run()), count)
                if sent is None:
                    self.assertEqual(request.call_count, 1)
                else:
                    request.assert_called_with("PATCH", "/dns/example.com/records", body=sent)

    @patch("urllib.request.urlopen")
    def test_find_records_filters(self, mock_urlopen):
        mock_get_resp = MagicMock()
        mock_get_resp.status = 200
        mock_get_resp.read.return_value = json.dumps([
            {"name": "api.example.com.", "type": "A", "ttl": 300, "records": ["192.0.2.1"]},
            {"name": "mail.example.com.", "type": "A", "ttl": 300, "records": ["192.0.2.25"]},
            {"name": "www.example.com.", "type": "CNAME", "ttl": 600, "records": ["example.com."]},
            {"name": "example.com.", "type": "TXT", "ttl": 300, "records": ["v=spf1 include:_spf.example.com ~all"]},
        ]).encode("utf-8")

        mock_urlopen.return_value.__enter__.return_value = mock_get_resp

        # Filter by name substring
        res_name = self.client.find_records("example.com", name="api")
        self.assertEqual(len(res_name), 1)
        self.assertEqual(res_name[0].name, "api.example.com.")

        # Filter by broader name substring
        res_name_all = self.client.find_records("example.com", name="example.com")
        self.assertEqual(len(res_name_all), 4)

        # Filter by type
        res_type = self.client.find_records("example.com", type=RecordType.A)
        self.assertEqual(len(res_type), 2)

        # Filter by value
        res_val = self.client.find_records("example.com", value="192.0.2.25")
        self.assertEqual(len(res_val), 1)
        self.assertEqual(res_val[0].name, "mail.example.com.")

        # Filter by value substring
        res_sub = self.client.find_records("example.com", value="spf")
        self.assertEqual(len(res_sub), 1)
        self.assertEqual(res_sub[0].type, RecordType.TXT)

        # Filter by name, type, and value combined
        res_comb = self.client.find_records("example.com", name="www", type="CNAME", value="example.com")
        self.assertEqual(len(res_comb), 1)
        self.assertEqual(res_comb[0].name, "www.example.com.")

    @patch("urllib.request.urlopen")
    def test_tsig_key_operations(self, mock_urlopen):
        # Create TSIG Key
        mock_create = MagicMock()
        mock_create.status = 200
        mock_create.read.return_value = json.dumps({
            "name": "key-test-1",
            "algorithm": "hmac-sha256",
            "key": "secretbase64=="
        }).encode("utf-8")

        mock_urlopen.return_value.__enter__.return_value = mock_create
        key = self.client.create_tsig_key(TsigAlgorithm.HMAC_SHA256)
        self.assertEqual(key.name, "key-test-1")
        self.assertEqual(key.algorithm, TsigAlgorithm.HMAC_SHA256)
        self.assertEqual(key.key, "secretbase64==")

        # Get Domain TSIG
        mock_get_domain = MagicMock()
        mock_get_domain.status = 200
        mock_get_domain.read.return_value = json.dumps({
            "key-test-1": {
                "allowAxfr": True,
                "allowDnsUpdate": True,
                "subdomains": ["_acme-challenge", "staging"],
            }
        }).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_get_domain

        domain_perms = self.client.get_domain_tsig("example.com")
        self.assertIn("key-test-1", domain_perms)
        self.assertTrue(domain_perms["key-test-1"].allow_axfr)
        self.assertTrue(domain_perms["key-test-1"].allow_dns_update)
        self.assertEqual(domain_perms["key-test-1"].subdomains, ["_acme-challenge", "staging"])

        # Update Domain TSIG with subdomains
        mock_patch = MagicMock()
        mock_patch.status = 200
        mock_patch.read.return_value = b"{}"
        mock_urlopen.return_value.__enter__.return_value = mock_patch

        self.client.update_domain_tsig("example.com", "key-test-1", True, True, subdomains=["_acme-challenge"])
        self.assertTrue(mock_urlopen.called)

    @patch("urllib.request.urlopen")
    def test_create_domain(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 201
        mock_resp.read.return_value = b""
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        self.client.create_domain("newdomain.com")
        self.assertTrue(mock_urlopen.called)

    @patch("urllib.request.urlopen")
    def test_dnssec_operations(self, mock_urlopen):
        # get status
        mock_get = MagicMock()
        mock_get.status = 200
        mock_get.read.return_value = json.dumps({
            "enabled": True,
            "nsec3param": "1 0 10 12345678",
            "keys": [
                {
                    "keyTag": 2371,
                    "algorithm": 13,
                    "digestType": 2,
                    "digest": "abc123def456"
                }
            ]
        }).encode("utf-8")

        mock_urlopen.return_value.__enter__.return_value = mock_get
        status = self.client.get_dnssec_status("example.com")
        self.assertTrue(status.enabled)
        self.assertEqual(status.nsec3param, "1 0 10 12345678")
        self.assertEqual(len(status.keys), 1)
        self.assertEqual(status.keys[0].key_tag, 2371)
        self.assertEqual(status.keys[0].algorithm, DNSSECKeyAlgorithm.ECDSA_P256_SHA256)
        self.assertEqual(status.keys[0].digest_type, DNSSECKeyDigestType.SHA256)
        self.assertEqual(status.keys[0].digest, "abc123def456")

        # enable DNSSEC
        mock_enable = MagicMock()
        mock_enable.status = 201
        mock_enable.read.return_value = b""
        mock_urlopen.return_value.__enter__.return_value = mock_enable
        self.client.enable_dnssec("example.com")

        # disable DNSSEC
        mock_disable = MagicMock()
        mock_disable.status = 204
        mock_disable.read.return_value = b""
        mock_urlopen.return_value.__enter__.return_value = mock_disable
        self.client.disable_dnssec("example.com")

    @patch("urllib.request.urlopen")
    def test_account_operations(self, mock_urlopen):
        # 1. get_account
        mock_get_acc = MagicMock()
        mock_get_acc.status = 200
        mock_get_acc.read.return_value = json.dumps({
            "accountId": "018f1234-5678-7000-8000-000000000001",
            "activeAt": "2024-01-01T00:00:00+00:00",
            "companyName": "Acme Corporation",
            "firstName": "Jane",
            "lastName": "Doe",
            "address": {
                "street1": "123 Innovation Way",
                "city": "Austin",
                "state": "TX",
                "countryId": "US",
                "postalCode": "78701",
            },
            "package": {
                "id": "018f1234-5678-7000-8000-000000000002",
                "description": "Enterprise Tier",
                "amount": 49.99,
                "features": {
                    "domains": 50,
                    "records": 5000,
                    "queries": 1000000,
                    "dnssec": True,
                    "tsig": True,
                    "proxy": True,
                    "customSSO": True,
                },
            },
        }).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_get_acc

        info = self.client.get_account()
        self.assertEqual(info.account_id, "018f1234-5678-7000-8000-000000000001")
        self.assertEqual(info.company_name, "Acme Corporation")
        self.assertIsNotNone(info.package)
        self.assertTrue(info.package.features.custom_sso)

        # 2. get_account_oidc
        mock_get_oidc = MagicMock()
        mock_get_oidc.status = 200
        mock_get_oidc.read.return_value = json.dumps({
            "configured": True,
            "accountId": "018f1234-5678-7000-8000-000000000001",
            "discoveryUrl": "https://idp.example.com/.well-known/openid-configuration",
            "clientId": "client-123",
            "clientSecretMasked": "secr*****",
            "enforceSso": False,
            "breakGlassAdminsCount": 1,
            "canEnforceSso": True,
            "nonCompliantUsers": [],
        }).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_get_oidc

        oidc = self.client.get_account_oidc()
        self.assertTrue(oidc.configured)
        self.assertEqual(oidc.client_id, "client-123")

        # 3. save_account_oidc
        mock_save_oidc = MagicMock()
        mock_save_oidc.status = 200
        mock_save_oidc.read.return_value = json.dumps({
            "configured": True,
            "discoveryUrl": "https://idp.example.com/.well-known/openid-configuration",
            "clientId": "client-123",
            "enforceSso": True,
        }).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_save_oidc

        saved = self.client.save_account_oidc(
            discovery_url="https://idp.example.com/.well-known/openid-configuration",
            client_id="client-123",
            client_secret="secret123",
            enforce_sso=True,
        )
        self.assertTrue(saved.enforce_sso)

        # 4. test_account_oidc
        mock_test_oidc = MagicMock()
        mock_test_oidc.status = 200
        mock_test_oidc.read.return_value = json.dumps({
            "success": True,
            "issuer": "https://idp.example.com",
        }).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_test_oidc

        test_res = self.client.test_account_oidc("https://idp.example.com/.well-known/openid-configuration")
        self.assertTrue(test_res.success)
        self.assertEqual(test_res.issuer, "https://idp.example.com")

        # 5. delete_account_oidc
        mock_del_oidc = MagicMock()
        mock_del_oidc.status = 200
        mock_del_oidc.read.return_value = json.dumps({
            "success": True,
            "message": "OIDC configuration removed successfully",
        }).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_del_oidc

        del_res = self.client.delete_account_oidc()
        self.assertTrue(del_res["success"])

    @patch("urllib.request.urlopen")
    def test_error_handling_401(self, mock_urlopen):
        mock_urlopen.side_effect = urllib.error.HTTPError(
            url="https://api.onlydns.com/v1/dns",
            code=401,
            msg="Unauthorized",
            hdrs={},
            fp=None
        )
        with self.assertRaises(AuthenticationError):
            self.client.list_domains()

    @patch("urllib.request.urlopen")
    def test_statistics_endpoints(self, mock_urlopen):
        # 1. get_stats_traffic
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps([
            {
                "time": "2026-12-03T14:00:00Z",
                "queries": 61234,
                "noerror": 57012,
                "nxdomain": 3981,
                "otherRcode": 241,
                "responseBytes": 8712233,
            }
        ]).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        traffic = self.client.get_stats_traffic(
            "EXAMPLE.COM.",
            from_time="2026-12-03T00:00:00Z",
            to_time="2026-12-03T23:59:59Z",
            step=StatsStep.ONE_HOUR,
            include_referrals=False,
        )
        self.assertEqual(len(traffic), 1)
        self.assertEqual(traffic[0].queries, 61234)
        self.assertEqual(traffic[0].other_rcode, 241)
        self.assertEqual(traffic[0].response_bytes, 8712233)
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/dns/example.com/stats/traffic?", req.full_url)
        self.assertIn("step=1h", req.full_url)
        self.assertIn("includeReferrals=false", req.full_url)

        # 2. get_stats_qtypes
        mock_resp.read.return_value = json.dumps([
            {"qtype": 1, "queries": 40000},
            {"qtype": 28, "queries": 20000},
        ]).encode("utf-8")
        qtypes = self.client.get_stats_qtypes("example.com", include_referrals=True)
        self.assertEqual(len(qtypes), 2)
        self.assertEqual(qtypes[0].qtype, 1)
        self.assertEqual(qtypes[0].queries, 40000)
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/dns/example.com/stats/qtypes?includeReferrals=true", req.full_url)

        # 3. get_stats_rcodes
        mock_resp.read.return_value = json.dumps([
            {"rcode": 0, "queries": 57012},
            {"rcode": 3, "queries": 3981},
        ]).encode("utf-8")
        rcodes = self.client.get_stats_rcodes("example.com")
        self.assertEqual(len(rcodes), 2)
        self.assertEqual(rcodes[0].rcode, 0)
        self.assertEqual(rcodes[0].queries, 57012)
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.full_url, "https://api.onlydns.com/v1/dns/example.com/stats/rcodes")

        # 4. get_stats_subdomains
        mock_resp.read.return_value = json.dumps([
            {"subdomain": "www", "queries": 25000, "nxdomain": 0},
            {"subdomain": "@", "queries": 15000, "nxdomain": 10},
        ]).encode("utf-8")
        subdomains = self.client.get_stats_subdomains("example.com", limit=10)
        self.assertEqual(len(subdomains), 2)
        self.assertEqual(subdomains[0].subdomain, "www")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/dns/example.com/stats/subdomains?limit=10", req.full_url)

        # 5. get_stats_subdomain_series
        mock_resp.read.return_value = json.dumps([
            {"time": "2026-12-03T14:00:00Z", "subdomain": "www", "queries": 25000},
            {"time": "2026-12-03T14:00:00Z", "subdomain": "@", "queries": 15000},
        ]).encode("utf-8")
        series = self.client.get_stats_subdomain_series(
            "example.com",
            subdomains=["www", "@", "shop"],
            step="5m",
        )
        self.assertEqual(len(series), 2)
        self.assertEqual(series[0].subdomain, "www")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/dns/example.com/stats/subdomains/series?", req.full_url)
        self.assertIn("subdomains=www%2C%40%2Cshop", req.full_url)
        self.assertIn("step=5m", req.full_url)

        # 6. get_stats_nxdomain
        mock_resp.read.return_value = json.dumps([
            {"name": "rand123.example.com", "queries": 500},
        ]).encode("utf-8")
        nxdomain = self.client.get_stats_nxdomain("example.com", limit=5)
        self.assertEqual(len(nxdomain), 1)
        self.assertEqual(nxdomain[0].name, "rand123.example.com")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/dns/example.com/stats/nxdomain?limit=5", req.full_url)

        # 7. get_stats_countries
        mock_resp.read.return_value = json.dumps([
            {"country": "US", "queries": 30000, "nxdomain": 1200},
            {"country": "DE", "queries": 10000, "nxdomain": 300},
        ]).encode("utf-8")
        countries = self.client.get_stats_countries("example.com", limit=20)
        self.assertEqual(len(countries), 2)
        self.assertEqual(countries[0].country, "US")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/dns/example.com/stats/countries?limit=20", req.full_url)

        # 8. get_stats_country_series
        mock_resp.read.return_value = json.dumps([
            {"time": "2026-12-03T14:00:00Z", "country": "US", "queries": 30000},
            {"time": "2026-12-03T14:00:00Z", "country": "DE", "queries": 10000},
        ]).encode("utf-8")
        c_series = self.client.get_stats_country_series("example.com", top=3, step="15m")
        self.assertEqual(len(c_series), 2)
        self.assertEqual(c_series[0].country, "US")
        req = mock_urlopen.call_args[0][0]
        self.assertIn("/dns/example.com/stats/countries/series?", req.full_url)
        self.assertIn("top=3", req.full_url)
        self.assertIn("step=15m", req.full_url)

        # 9. get_traffic_spikes
        mock_resp.read.return_value = json.dumps([
            {
                "zone": "attacked-domain.com",
                "recentQueries": 150000,
                "baselineQueries": 5000,
                "ratio": 30.0,
            }
        ]).encode("utf-8")
        spikes = self.client.get_traffic_spikes()
        self.assertEqual(len(spikes), 1)
        self.assertEqual(spikes[0].zone, "attacked-domain.com")
        self.assertEqual(spikes[0].recent_queries, 150000)
        self.assertEqual(spikes[0].baseline_queries, 5000)
        self.assertEqual(spikes[0].ratio, 30.0)
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.full_url, "https://api.onlydns.com/v1/dns/spikeStats")

    @patch("urllib.request.urlopen")
    def test_get_traffic_spikes_empty(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps([]).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        spikes = self.client.get_traffic_spikes()
        self.assertEqual(spikes, [])


    def _respond(self, mock_urlopen, payload, status=200):
        mock_resp = MagicMock()
        mock_resp.status = status
        mock_resp.read.return_value = b"" if payload is None else json.dumps(payload).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_resp

    @patch("urllib.request.urlopen")
    def test_list_history(self, mock_urlopen):
        hid = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
        self._respond(mock_urlopen, [{"historyId": hid, "serial": 2026121001, "createdAt": "2026-12-10T08:00:00.000Z"}])
        points = self.client.list_history("Example.COM.", offset=10, limit=5)
        self.assertEqual(points, [DNSHistoryPoint(history_id=hid, serial=2026121001, created_at="2026-12-10T08:00:00.000Z")])
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_method(), "GET")
        self.assertEqual(req.full_url, "https://api.onlydns.com/v1/dns/example.com/history?offset=10&limit=5")

        self.client.list_history("example.com")
        self.assertEqual(mock_urlopen.call_args[0][0].full_url, "https://api.onlydns.com/v1/dns/example.com/history")

    @patch("urllib.request.urlopen")
    def test_get_history_records(self, mock_urlopen):
        self._respond(mock_urlopen, [{"name": "www.example.com.", "type": "A", "ttl": 300, "records": ["192.0.2.1"]}])
        records = self.client.get_history_records("example.com", "a/b")
        self.assertEqual(records[0].type, RecordType.A)
        self.assertEqual(records[0].records, ["192.0.2.1"])
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.full_url, "https://api.onlydns.com/v1/dns/example.com/history/a%2Fb/records")

    @patch("urllib.request.urlopen")
    def test_restore_history(self, mock_urlopen):
        self._respond(mock_urlopen, None, status=204)
        self.assertIsNone(self.client.restore_history("example.com.", "abc"))
        req = mock_urlopen.call_args[0][0]
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(req.full_url, "https://api.onlydns.com/v1/dns/example.com/history/abc/restore")
        self.assertIsNone(req.data)
        self.assertNotIn("Content-type", req.headers)

    @patch("urllib.request.urlopen")
    def test_history_errors(self, mock_urlopen):
        for code, exc in ((403, APIError), (404, NotFoundError), (409, APIError)):
            mock_urlopen.side_effect = urllib.error.HTTPError(
                url="https://api.onlydns.com/v1/dns/example.com/history/x/restore",
                code=code, msg="Error", hdrs={}, fp=None,
            )
            with self.assertRaises(exc) as ctx:
                self.client.restore_history("example.com", "x")
            self.assertEqual(ctx.exception.status_code, code)

    def test_billing_features_history_fields(self):
        f = BillingPackageFeatures.from_dict({"zoneHistoryChanges": -1, "zoneHistoryRetentionDays": 30})
        self.assertEqual((f.zone_history_changes, f.zone_history_retention_days), (-1, 30))
        self.assertEqual(f.to_dict()["zoneHistoryRetentionDays"], 30)

    def test_diff_records(self):
        before = [
            DNSRecord(name="example.com.", type=RecordType.MX, ttl=3600, records=["10 a.example.com.", "20 b.example.com."]),
            DNSRecord(name="www.example.com.", type=RecordType.A, ttl=300, records=["192.0.2.1"]),
            DNSRecord(name="old.example.com.", type=RecordType.A, ttl=300, records=["192.0.2.9"]),
            {"name": "ttl.example.com.", "type": "TXT", "ttl": 300, "records": ['"x"']},
        ]
        after = [
            DNSRecord(name="EXAMPLE.COM", type="mx", ttl=3600, records=["20 b.example.com.", "10 a.example.com."]),
            DNSRecord(name="www.example.com.", type=RecordType.A, ttl=300, records=["192.0.2.2"]),
            DNSRecord(name="new.example.com.", type=RecordType.AAAA, ttl=300, records=["2001:db8::1"]),
            DNSRecord(name="ttl.example.com.", type=RecordType.TXT, ttl=600, records=['"x"']),
        ]
        diff = diff_records(before, after)
        self.assertEqual([r.name for r in diff.added], ["new.example.com."])
        self.assertEqual([r.name for r in diff.removed], ["old.example.com."])
        self.assertEqual([c.after.name for c in diff.changed], ["ttl.example.com.", "www.example.com."])
        self.assertEqual(diff.changed[1].before.records, ["192.0.2.1"])
        self.assertTrue(diff_records([], []).is_empty())
        self.assertEqual(diff.to_dict()["added"][0]["type"], "AAAA")


if __name__ == "__main__":
    unittest.main()
