"""Unit tests for OnlyDNS CLI and configuration manager."""

import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from onlydns.cli import build_parser, main
from onlydns.config import (
    clear_config,
    get_api_key,
    get_config_dir,
    get_config_file_path,
    load_config,
    save_config,
    set_api_key,
)
from onlydns.exceptions import APIError, AuthenticationError, NotFoundError
from onlydns.models import DNSRecord, DNSSECStatus, DomainTsigPermissions, RecordType, TsigAlgorithm, TsigKey


class TestConfig(unittest.TestCase):
    """Test configuration storage and credential resolution."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.orig_xdg = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = self.test_dir
        self.orig_api_token = os.environ.pop("ONLYDNS_API_TOKEN", None)

    def tearDown(self):
        if self.orig_xdg is not None:
            os.environ["XDG_CONFIG_HOME"] = self.orig_xdg
        else:
            os.environ.pop("XDG_CONFIG_HOME", None)

        if self.orig_api_token:
            os.environ["ONLYDNS_API_TOKEN"] = self.orig_api_token

        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_save_and_load_config(self):
        cfg_path = set_api_key("test_secret_key_123")
        self.assertTrue(cfg_path.is_file())
        self.assertEqual(get_api_key(), "test_secret_key_123")

        data = load_config()
        self.assertEqual(data.get("api_key"), "test_secret_key_123")

    def test_env_var_priority_over_config(self):
        set_api_key("stored_key_456")
        self.assertEqual(get_api_key(), "stored_key_456")

        os.environ["ONLYDNS_API_TOKEN"] = "env_key_789"
        self.assertEqual(get_api_key(), "env_key_789")

    def test_clear_config(self):
        set_api_key("key_to_clear")
        self.assertTrue(clear_config())
        self.assertIsNone(get_api_key())
        self.assertFalse(clear_config())


class TestCLI(unittest.TestCase):
    """Test CLI commands and dispatching."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.orig_xdg = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = self.test_dir
        self.orig_api_token = os.environ.pop("ONLYDNS_API_TOKEN", None)

    def tearDown(self):
        if self.orig_xdg is not None:
            os.environ["XDG_CONFIG_HOME"] = self.orig_xdg
        else:
            os.environ.pop("XDG_CONFIG_HOME", None)

        if self.orig_api_token:
            os.environ["ONLYDNS_API_TOKEN"] = self.orig_api_token

        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_cli_help_and_no_args(self):
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main([])
            self.assertEqual(code, 0)
            self.assertIn("onlydns", fake_out.getvalue())

    def test_config_commands(self):
        # login / set-key
        code = main(["login", "my_api_token_123"])
        self.assertEqual(code, 0)
        self.assertEqual(get_api_key(), "my_api_token_123")

        # config get-key
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["config", "get-key", "--json"])
            self.assertEqual(code, 0)
            data = json.loads(fake_out.getvalue())
            self.assertTrue(data.get("stored_key_present"))

        # config path
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["config", "path"])
            self.assertEqual(code, 0)
            self.assertIn("config.json", fake_out.getvalue())

        # config clear
        code = main(["config", "clear"])
        self.assertEqual(code, 0)
        self.assertIsNone(get_api_key())

    @patch("onlydns.cli.OnlyDNSClient")
    def test_domains_list_and_create(self, mock_client_cls):
        mock_client = MagicMock()
        mock_client.list_domains.return_value = ["example.com", "test.org"]
        mock_client_cls.return_value = mock_client

        # List domains (table / text)
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "domains", "list"])
            self.assertEqual(code, 0)
            self.assertIn("example.com", fake_out.getvalue())
            self.assertIn("test.org", fake_out.getvalue())

        # List domains (json)
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "--json", "domains", "list"])
            self.assertEqual(code, 0)
            data = json.loads(fake_out.getvalue())
            self.assertEqual(data, ["example.com", "test.org"])

        # Create domain
        code = main(["-k", "token123", "domains", "create", "newdomain.com"])
        self.assertEqual(code, 0)
        mock_client.create_domain.assert_called_once_with("newdomain.com")

    @patch("onlydns.cli.OnlyDNSClient")
    def test_records_patch(self, mock_client_cls):
        mock_client = mock_client_cls.return_value
        changes = [{"action": "delete", "name": "old.example.com.", "type": "CNAME"}]
        path = os.path.join(self.test_dir, "changes.json")
        cmd = ["-k", "token123", "records", "patch", "example.com", "--file"]

        with open(path, "w") as f:
            json.dump(changes, f)
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            self.assertEqual(main(cmd + [path]), 0)
            self.assertIn("delete old.example.com. CNAME", fake_out.getvalue())
        with patch("sys.stdin", new=io.StringIO(json.dumps(changes))), patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(main(cmd + ["-"]), 0)
        self.assertEqual(mock_client.patch_records.call_count, 2)
        mock_client.patch_records.assert_called_with("example.com", changes)

        # Not an array, no JSON, no file: refused without a request
        mock_client.patch_records.reset_mock()
        with patch("sys.stderr", new=io.StringIO()):
            for content in ('{"action": "delete"}', "[]", "nope"):
                with open(path, "w") as f:
                    f.write(content)
                self.assertEqual(main(cmd + [path]), 2)
            self.assertEqual(main(cmd + [path + ".missing"]), 2)
        mock_client.patch_records.assert_not_called()

    @patch("onlydns.cli.OnlyDNSClient")
    def test_records_commands(self, mock_client_cls):
        mock_client = MagicMock()
        mock_client.get_records.return_value = [
            DNSRecord(name="api", type=RecordType.A, ttl=300, records=["192.0.2.1"]),
            DNSRecord(name="www", type=RecordType.CNAME, ttl=600, records=["example.com"]),
        ]
        mock_client.find_records.return_value = [
            DNSRecord(name="api", type=RecordType.A, ttl=300, records=["192.0.2.1"]),
        ]
        mock_client_cls.return_value = mock_client

        # List records
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "records", "list", "example.com"])
            self.assertEqual(code, 0)
            out = fake_out.getvalue()
            self.assertIn("api", out)
            self.assertIn("192.0.2.1", out)

        # Add record
        code = main([
            "-k", "token123",
            "records", "add", "example.com",
            "--name", "sub",
            "--type", "A",
            "--value", "1.2.3.4",
            "--ttl", "300",
        ])
        self.assertEqual(code, 0)
        mock_client.add_record.assert_called_once_with(
            domain_name="example.com",
            name="sub",
            type="A",
            records=["1.2.3.4"],
            ttl=300,
        )

        # Update record
        code = main([
            "-k", "token123",
            "records", "update", "example.com",
            "--name", "sub",
            "--type", "A",
            "--value", "5.6.7.8",
            "--ttl", "600",
        ])
        self.assertEqual(code, 0)
        mock_client.update_record.assert_called_once_with(
            domain_name="example.com",
            name="sub",
            type="A",
            records=["5.6.7.8"],
            ttl=600,
        )

        # Remove record
        code = main([
            "-k", "token123",
            "records", "remove", "example.com",
            "--name", "sub",
            "--type", "A",
        ])
        self.assertEqual(code, 0)
        mock_client.remove_record.assert_called_once_with(
            domain_name="example.com",
            name="sub",
            type="A",
            value=None,
        )

        # Find records
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main([
                "-k", "token123",
                "--json",
                "records", "find", "example.com",
                "--name", "api",
                "--type", "A",
                "--value", "192.0.2.1",
            ])
            self.assertEqual(code, 0)
            data = json.loads(fake_out.getvalue())
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["name"], "api")
            mock_client.find_records.assert_called_with(
                domain_name="example.com",
                name="api",
                type="A",
                value="192.0.2.1",
            )

    @patch("onlydns.cli.OnlyDNSClient")
    def test_dnssec_commands(self, mock_client_cls):
        mock_client = MagicMock()
        mock_client.get_dnssec_status.return_value = DNSSECStatus(
            enabled=True,
            nsec3param="1 0 10 12345678",
            keys=[],
        )
        mock_client_cls.return_value = mock_client

        # Status
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "dnssec", "status", "example.com"])
            self.assertEqual(code, 0)
            self.assertIn("Enabled:     True", fake_out.getvalue())

        # Enable
        code = main(["-k", "token123", "dnssec", "enable", "example.com"])
        self.assertEqual(code, 0)
        mock_client.enable_dnssec.assert_called_once_with("example.com")

        # Disable
        code = main(["-k", "token123", "dnssec", "disable", "example.com"])
        self.assertEqual(code, 0)
        mock_client.disable_dnssec.assert_called_once_with("example.com")

    @patch("onlydns.cli.OnlyDNSClient")
    def test_tsig_commands(self, mock_client_cls):
        from onlydns.models import DomainTsigPermissions
        mock_client = MagicMock()
        mock_client.get_tsig_keys.return_value = [
            TsigKey(name="key1", algorithm=TsigAlgorithm.HMAC_SHA256),
        ]
        mock_client.get_domain_tsig.return_value = {
            "key1": DomainTsigPermissions(allow_axfr=True, allow_dns_update=True, subdomains=["_acme_challenge", "staging"]),
        }
        mock_client_cls.return_value = mock_client

        # List TSIG
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "tsig", "list"])
            self.assertEqual(code, 0)
            self.assertIn("key1", fake_out.getvalue())

        # Get Domain TSIG (text output)
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "tsig", "get-domain", "example.com"])
            self.assertEqual(code, 0)
            output = fake_out.getvalue()
            self.assertIn("TSIG Key Permissions for domain 'example.com':", output)
            self.assertIn("key1", output)
            self.assertIn("Subdomains: _acme_challenge, staging", output)

        # Get Domain TSIG (JSON output)
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "--json", "tsig", "get-domain", "example.com"])
            self.assertEqual(code, 0)
            data = json.loads(fake_out.getvalue())
            self.assertEqual(data["key1"]["allowAxfr"], True)
            self.assertEqual(data["key1"]["subdomains"], ["_acme_challenge", "staging"])

        # Set permissions without subdomains
        code = main([
            "-k", "token123",
            "tsig", "set-permissions", "example.com", "key1",
            "--transfer", "--update",
        ])
        self.assertEqual(code, 0)
        mock_client.update_domain_tsig.assert_called_with(
            domain_name="example.com",
            key_name="key1",
            allow_axfr=True,
            allow_dns_update=True,
            subdomains=None,
        )

        # Set permissions with --subdomain / -s flags
        code = main([
            "-k", "token123",
            "tsig", "set-permissions", "example.com", "key1",
            "--subdomain", "_acme_challenge",
            "-s", "staging",
        ])
        self.assertEqual(code, 0)
        mock_client.update_domain_tsig.assert_called_with(
            domain_name="example.com",
            key_name="key1",
            allow_axfr=False,
            allow_dns_update=True,
            subdomains=["_acme_challenge", "staging"],
        )

        # Clear TSIG
        code = main(["-k", "token123", "tsig", "clear", "example.com"])
        self.assertEqual(code, 0)
        mock_client.delete_domain_tsig.assert_called_once_with("example.com")

    def test_auth_error_handling(self):
        # When no token is configured
        with patch("sys.stderr", new=io.StringIO()) as fake_err:
            code = main(["domains", "list"])
            self.assertEqual(code, 1)
            self.assertIn("Authentication Error", fake_err.getvalue())

    @patch("onlydns.cli.OnlyDNSClient")
    def test_api_errors_and_json_formatting(self, mock_client_cls):
        from onlydns.exceptions import APIError, ValidationError
        mock_client = MagicMock()
        mock_client.get_records.side_effect = NotFoundError("Domain not found", status_code=404)
        mock_client.add_record.side_effect = ValidationError("Invalid IP", details=["IP format is invalid"])
        mock_client_cls.return_value = mock_client

        # Not found with --json
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "--json", "records", "list", "missing.com"])
            self.assertEqual(code, 1)
            data = json.loads(fake_out.getvalue())
            self.assertEqual(data["error"], "NotFoundError")

        # Validation error with text formatting
        with patch("sys.stderr", new=io.StringIO()) as fake_err:
            code = main(["-k", "token123", "records", "add", "example.com", "-n", "test", "-t", "A", "-v", "invalid"])
            self.assertEqual(code, 1)
            self.assertIn("Validation Error", fake_err.getvalue())
            self.assertIn("IP format is invalid", fake_err.getvalue())

    @patch("onlydns.cli.OnlyDNSClient")
    def test_flag_at_end_of_command(self, mock_client_cls):
        mock_client = MagicMock()
        mock_client.list_domains.return_value = ["domain1.com"]
        mock_client_cls.return_value = mock_client

        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["domains", "list", "-k", "token_at_end", "--json"])
            self.assertEqual(code, 0)
            data = json.loads(fake_out.getvalue())
            self.assertEqual(data, ["domain1.com"])

    def test_missing_subcommand_parameters(self):
        # 1. Config without action
        with patch("sys.stderr", new=io.StringIO()) as fake_err:
            code = main(["config"])
            self.assertEqual(code, 2)
            self.assertIn("specify a config action", fake_err.getvalue())

        # 2. Records without action
        with patch("sys.stderr", new=io.StringIO()) as fake_err:
            code = main(["records"])
            self.assertEqual(code, 2)
            self.assertIn("specify a records action", fake_err.getvalue())

        # 2b. Records find without any filter options
        with patch("sys.stderr", new=io.StringIO()) as fake_err:
            code = main(["records", "find", "example.com"])
            self.assertEqual(code, 2)
            self.assertIn("At least one filter option", fake_err.getvalue())

        # 3. DNSSEC without action
        with patch("sys.stderr", new=io.StringIO()) as fake_err:
            code = main(["dnssec"])
            self.assertEqual(code, 2)
            self.assertIn("specify a dnssec action", fake_err.getvalue())

        # 4. TSIG without action
        with patch("sys.stderr", new=io.StringIO()) as fake_err:
            code = main(["tsig"])
            self.assertEqual(code, 2)
            self.assertIn("specify a tsig action", fake_err.getvalue())

    @patch("onlydns.cli.OnlyDNSClient")
    def test_domains_default_action(self, mock_client_cls):
        mock_client = MagicMock()
        mock_client.list_domains.return_value = ["example.com"]
        mock_client_cls.return_value = mock_client

        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "domains"])
            self.assertEqual(code, 0)
            self.assertIn("example.com", fake_out.getvalue())

    @patch("onlydns.cli.OnlyDNSClient")
    def test_account_commands(self, mock_client_cls):
        from onlydns.models import AccountInfo, AccountOidcConfig, AccountOidcTestResponse, BillingPackage, BillingPackageFeatures
        mock_client = MagicMock()
        mock_client.get_account.return_value = AccountInfo(
            account_id="018f1234-5678-7000-8000-000000000001",
            company_name="Acme Corp",
            package=BillingPackage(
                id="pkg-1",
                description="Enterprise",
                amount=49.99,
                features=BillingPackageFeatures(custom_sso=True),
            ),
        )
        mock_client.get_account_oidc.return_value = AccountOidcConfig(
            configured=True,
            client_id="client-123",
            discovery_url="https://idp.example.com",
            enforce_sso=True,
        )
        mock_client.save_account_oidc.return_value = AccountOidcConfig(
            configured=True,
            client_id="client-123",
            discovery_url="https://idp.example.com",
            enforce_sso=True,
        )
        mock_client.delete_account_oidc.return_value = {"success": True, "message": "deleted"}
        mock_client.test_account_oidc.return_value = AccountOidcTestResponse(
            success=True,
            issuer="https://idp.example.com",
        )
        mock_client_cls.return_value = mock_client

        # 1. account get
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "account", "get"])
            self.assertEqual(code, 0)
            out = fake_out.getvalue()
            self.assertIn("018f1234-5678-7000-8000-000000000001", out)
            self.assertIn("CustomSSO=True", out)

        # 2. account oidc get
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "account", "oidc", "get"])
            self.assertEqual(code, 0)
            out = fake_out.getvalue()
            self.assertIn("Configured:     True", out)
            self.assertIn("client-123", out)

        # 3. account oidc set
        code = main([
            "-k", "token123",
            "account", "oidc", "set",
            "--discovery-url", "https://idp.example.com",
            "--client-id", "client-123",
            "--client-secret", "secret123",
            "--enforce-sso",
        ])
        self.assertEqual(code, 0)
        mock_client.save_account_oidc.assert_called_once_with(
            discovery_url="https://idp.example.com",
            client_id="client-123",
            client_secret="secret123",
            enforce_sso=True,
        )

        # 4. account oidc test
        with patch("sys.stdout", new=io.StringIO()) as fake_out:
            code = main(["-k", "token123", "account", "oidc", "test", "--discovery-url", "https://idp.example.com"])
            self.assertEqual(code, 0)
            self.assertIn("OIDC SSO discovery endpoint test successful", fake_out.getvalue())

        # 5. account oidc delete
        code = main(["-k", "token123", "account", "oidc", "delete"])
        self.assertEqual(code, 0)
        mock_client.delete_account_oidc.assert_called_once()


    def _history_client(self, mock_client_cls):
        from onlydns import DNSHistoryPoint
        mock_client = MagicMock()
        mock_client.list_history.return_value = [
            DNSHistoryPoint(history_id="h2", serial=2026121002, created_at="2026-12-10T09:00:00.000Z"),
            DNSHistoryPoint(history_id="h1", serial=2026121001, created_at="2026-12-10T08:00:00.000Z"),
        ]
        mock_client.get_records.return_value = [
            DNSRecord(name="www.example.com.", type=RecordType.A, ttl=300, records=["192.0.2.2"]),
        ]
        mock_client.get_history_records.return_value = [
            DNSRecord(name="www.example.com.", type=RecordType.A, ttl=300, records=["192.0.2.1"]),
            DNSRecord(name="old.example.com.", type=RecordType.A, ttl=300, records=["192.0.2.9"]),
        ]
        mock_client_cls.return_value = mock_client
        return mock_client

    @patch("onlydns.cli.OnlyDNSClient")
    def test_history_list_show_diff(self, mock_client_cls):
        mock_client = self._history_client(mock_client_cls)
        os.environ["ONLYDNS_API_TOKEN"] = "t"

        with patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["history", "list", "example.com", "--limit", "5"]), 0)
        self.assertIn("2026121002", out.getvalue())
        self.assertIn("h1", out.getvalue())
        mock_client.list_history.assert_called_with("example.com", offset=None, limit=5)

        with patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["--json", "history", "list", "example.com"]), 0)
        self.assertEqual(json.loads(out.getvalue())[0]["historyId"], "h2")

        with patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["history", "show", "example.com", "h1"]), 0)
        self.assertIn("old.example.com.", out.getvalue())

        with patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["history", "diff", "example.com", "h1"]), 0)
        text = out.getvalue()
        self.assertIn("Changes made to 'example.com' since version h1:", text)
        self.assertIn("Deleted since this version (restoring adds them back):\n  - old.example.com. A 300 192.0.2.9", text)
        self.assertIn(
            "Changed since this version (restoring changes them back):\n"
            "  ~ www.example.com. A\n"
            "      now:          300 192.0.2.2\n"
            "      this version: 300 192.0.2.1",
            text,
        )
        self.assertNotIn("Added since", text)
        self.assertIn("(0 added, 1 deleted, 1 changed since this version)", text)

        with patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["--json", "history", "diff", "example.com", "h1"]), 0)
        data = json.loads(out.getvalue())
        self.assertEqual((data["from"], data["to"]), ("h1", "current records"))
        self.assertEqual([r["name"] for r in data["deleted"]], ["old.example.com."])
        self.assertEqual(data["changed"][0]["from"]["records"], ["192.0.2.1"])
        self.assertEqual(data["changed"][0]["to"]["records"], ["192.0.2.2"])
        self.assertIn("deletes the record sets added since", data["restoring"])

        with patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["history", "diff", "example.com", "h1", "--against", "h2", "--json"]), 0)
        mock_client.get_history_records.assert_any_call("example.com", "h2")
        data = json.loads(out.getvalue())
        self.assertEqual(data["to"], "h2")
        self.assertNotIn("restoring", data)

        with patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["history", "diff", "example.com", "h1", "--against", "h2"]), 0)
        self.assertIn("Changes from version h1 to version h2", out.getvalue())
        self.assertIn("No differences between the two versions.", out.getvalue())
        self.assertNotIn("restoring", out.getvalue())

    @patch("onlydns.cli.OnlyDNSClient")
    def test_history_restore_confirmation(self, mock_client_cls):
        mock_client = self._history_client(mock_client_cls)
        os.environ["ONLYDNS_API_TOKEN"] = "t"

        # No terminal and no --yes: refuse.
        with patch("sys.stdin.isatty", return_value=False), patch("sys.stderr", new=io.StringIO()) as err:
            self.assertEqual(main(["history", "restore", "example.com", "h1"]), 1)
        self.assertIn("--yes", err.getvalue())
        mock_client.restore_history.assert_not_called()

        # Terminal, answer no.
        with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value="n") as ask, \
                patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["history", "restore", "example.com", "h1"]), 1)
        self.assertIn("serial 2026121001", ask.call_args[0][0])
        self.assertIn("since this version, which restoring undoes", out.getvalue())
        self.assertIn("      now:          300 192.0.2.2", out.getvalue())
        mock_client.restore_history.assert_not_called()

        # Terminal, answer yes.
        with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value="y"), \
                patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(main(["history", "restore", "example.com", "h1"]), 0)
        mock_client.restore_history.assert_called_once_with("example.com", "h1")
        self.assertIn("Restored", out.getvalue())

        # --yes without a terminal.
        mock_client.restore_history.reset_mock()
        with patch("sys.stdin.isatty", return_value=False), patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(main(["history", "restore", "example.com", "h1", "--yes"]), 0)
        mock_client.restore_history.assert_called_once_with("example.com", "h1")

    @patch("onlydns.cli.OnlyDNSClient")
    def test_history_error_messages(self, mock_client_cls):
        mock_client = self._history_client(mock_client_cls)
        os.environ["ONLYDNS_API_TOKEN"] = "t"
        mock_client.restore_history.side_effect = APIError("Conflict", status_code=409)
        with patch("sys.stderr", new=io.StringIO()) as err:
            self.assertEqual(main(["history", "restore", "example.com", "h1", "--yes"]), 1)
        self.assertIn("no records", err.getvalue())

        mock_client.list_history.side_effect = APIError("Forbidden", status_code=403)
        with patch("sys.stderr", new=io.StringIO()) as err:
            self.assertEqual(main(["history", "list", "example.com"]), 1)
        self.assertIn("not included in your package", err.getvalue())


if __name__ == "__main__":
    unittest.main()
