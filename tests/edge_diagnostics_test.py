"""
OpenPMX — Step 4B.4 Phase 2C Focused Test Suite
Tests for:
1. Configuration Hot-Reloading & Validation
2. Operational Heartbeat Telemetry & Access Control
3. Enhanced Diagnostic Logging & Credential Redaction
"""

import ast
import json
import logging
import os
import sys
import time
import unittest
from unittest.mock import patch, MagicMock

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "edge"))

HEALTH_PATH = os.path.join(BASE_DIR, "app", "routes", "health.py")
EDGE_AGENT_PATH = os.path.join(BASE_DIR, "edge", "agent.py")
EDGE_CONFIG_PATH = os.path.join(BASE_DIR, "edge", "config.py")

# Ensure OPENPMX_EDGE_API_KEY is populated before importing edge.agent
os.environ.setdefault("OPENPMX_EDGE_API_KEY", "test-diagnostic-api-key-2026")

# Mock requests and protocol libraries if not installed in host environment
if "requests" not in sys.modules:
    mock_requests = MagicMock()
    mock_requests.exceptions = MagicMock()
    mock_requests.exceptions.ConnectionError = type("ConnectionError", (Exception,), {})
    mock_requests.exceptions.Timeout = type("Timeout", (Exception,), {})
    sys.modules["requests"] = mock_requests
import requests

# Stubs for optional dependencies when running on host
import types
for mod in ["sqlalchemy", "sqlalchemy.orm", "sqlalchemy.exc", "sqlalchemy.ext", "sqlalchemy.ext.declarative", "fastapi"]:
    if mod not in sys.modules:
        m = types.ModuleType(mod)
        m.Column = lambda *a, **kw: None
        m.String = lambda *a, **kw: None
        m.Integer = lambda *a, **kw: None
        m.Float = lambda *a, **kw: None
        m.Boolean = lambda *a, **kw: None
        m.DateTime = lambda *a, **kw: None
        m.UniqueConstraint = lambda *a, **kw: None
        m.create_engine = lambda *a, **kw: MagicMock()
        m.sessionmaker = lambda *a, **kw: MagicMock()
        m.declarative_base = lambda *a, **kw: type("Base", (), {"metadata": MagicMock()})
        sys.modules[mod] = m

import agent as edge_agent
import config as edge_config


class TestConfigHotReloading(unittest.TestCase):
    """Unit tests for configuration validation and hot-reloading."""

    def setUp(self):
        # Reset current_config to clean baseline
        edge_agent.current_config = {
            "plc_type": "simulation",
            "plc_ip": "",
            "plc_slot": 0,
            "opcua_endpoint": "",
            "modbus_port": 502,
            "tags": {
                "bearing1_rms": "",
                "bearing2_rms": "",
                "bearing3_rms": "",
                "bearing4_rms": ""
            },
            "updated_at": 1000.0
        }
        edge_agent.reset_plc_backoff()

    def test_validate_plc_config_valid_scenarios(self):
        """Valid configurations for all supported types must pass validation."""
        valid_configs = [
            {"plc_type": "simulation"},
            {
                "plc_type": "modbus",
                "plc_ip": "192.168.1.50",
                "modbus_port": 502,
                "tags": {"bearing1_rms": "40001"}
            },
            {
                "plc_type": "allen_bradley",
                "plc_ip": "192.168.1.20",
                "plc_slot": 0,
                "tags": {"bearing1_rms": "B1_RMS"}
            },
            {
                "plc_type": "opcua",
                "opcua_endpoint": "opc.tcp://192.168.1.10:4840",
                "tags": {"bearing1_rms": "ns=2;s=B1"}
            },
            {
                "plc_type": "simulation",
                "timeout": 5.0
            }
        ]
        for cfg in valid_configs:
            with self.subTest(cfg=cfg):
                valid, reason = edge_agent.validate_plc_config(cfg)
                self.assertTrue(valid, f"Expected valid config, failed with: {reason}")
                self.assertEqual(reason, "")

    def test_validate_plc_config_invalid_scenarios(self):
        """Malformed or incomplete configurations must fail validation with specific reasons."""
        invalid_cases = [
            ("not a dict", "Configuration must be a dictionary"),
            ({"plc_type": "unsupported_protocol"}, "Invalid plc_type"),
            ({"plc_type": "modbus"}, "requires a 'tags' dictionary"),
            ({"plc_type": "modbus", "tags": {}}, "requires a non-empty 'plc_ip'"),
            ({"plc_type": "modbus", "plc_ip": "1.2.3.4", "modbus_port": 70000, "tags": {"b1": "1"}}, "Modbus port must be 1-65535"),
            ({"plc_type": "modbus", "plc_ip": "1.2.3.4", "modbus_port": "invalid", "tags": {"b1": "1"}}, "Invalid Modbus port"),
            ({"plc_type": "allen_bradley", "plc_ip": "1.2.3.4", "plc_slot": -1, "tags": {"b1": "t"}}, "plc_slot must be >= 0"),
            ({"plc_type": "allen_bradley", "plc_ip": "1.2.3.4", "plc_slot": "invalid", "tags": {"b1": "t"}}, "Invalid Allen-Bradley plc_slot"),
            ({"plc_type": "opcua", "opcua_endpoint": "   ", "tags": {"b1": "t"}}, "non-empty 'opcua_endpoint'"),
            ({"plc_type": "siemens", "tags": {"b1": "DB1.DBD0"}}, "Unsupported plc_type 'siemens'"),
            ({"plc_type": "simulation", "timeout": -2.0}, "PLC timeout must be positive"),
            ({"plc_type": "simulation", "timeout": "not-a-number"}, "Invalid timeout value"),
        ]
        for cfg, expected_reason_substr in invalid_cases:
            with self.subTest(cfg=cfg):
                valid, reason = edge_agent.validate_plc_config(cfg)
                self.assertFalse(valid, f"Expected invalid config for: {cfg}")
                self.assertIn(expected_reason_substr.lower(), reason.lower())

    def test_has_plc_config_changed_ignores_metadata(self):
        """Functional changes return True, but timestamp-only updates return False."""
        base = {
            "plc_type": "modbus",
            "plc_ip": "192.168.1.50",
            "plc_slot": 0,
            "modbus_port": 502,
            "opcua_endpoint": "",
            "tags": {"bearing1_rms": "40001"},
            "timeout": 5.0,
            "updated_at": 100.0
        }
        # Only updated_at timestamp changed
        metadata_only = dict(base)
        metadata_only["updated_at"] = 200.0
        self.assertFalse(edge_agent.has_plc_config_changed(base, metadata_only))

        # Functional change: IP changed
        ip_changed = dict(base)
        ip_changed["plc_ip"] = "192.168.1.99"
        self.assertTrue(edge_agent.has_plc_config_changed(base, ip_changed))

        # Functional change: protocol changed
        type_changed = dict(base)
        type_changed["plc_type"] = "simulation"
        self.assertTrue(edge_agent.has_plc_config_changed(base, type_changed))

        # Functional change: port changed
        port_changed = dict(base)
        port_changed["modbus_port"] = 5020
        self.assertTrue(edge_agent.has_plc_config_changed(base, port_changed))

        # Functional change: tags changed
        tags_changed = dict(base)
        tags_changed["tags"] = {"bearing1_rms": "40002"}
        self.assertTrue(edge_agent.has_plc_config_changed(base, tags_changed))

    @patch("agent.requests.get")
    def test_valid_configuration_reload_updates_state(self, mock_get):
        """Valid configuration reload updates current_config and invalidates stale connections."""
        new_valid_config = {
            "plc_type": "modbus",
            "plc_ip": "10.0.0.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "40001"},
            "updated_at": 12345.0
        }
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = new_valid_config
        mock_get.return_value = mock_response

        with patch("agent.close_all_plc_connections") as mock_close, \
             patch("agent.reset_plc_backoff") as mock_reset:
            success = edge_agent.fetch_plc_config()
            self.assertTrue(success)
            mock_close.assert_called_once()
            mock_reset.assert_called_once()
            self.assertEqual(edge_agent.current_config["plc_type"], "modbus")
            self.assertEqual(edge_agent.current_config["plc_ip"], "10.0.0.50")

    @patch("agent.requests.get")
    def test_unchanged_configuration_avoids_reconnect(self, mock_get):
        """Identical or timestamp-only config updates do NOT tear down connections or reset backoff."""
        existing = {
            "plc_type": "modbus",
            "plc_ip": "10.0.0.50",
            "plc_slot": 0,
            "modbus_port": 502,
            "opcua_endpoint": "",
            "tags": {"bearing1_rms": "40001"},
            "timeout": 5.0,
            "updated_at": 100.0
        }
        edge_agent.current_config = dict(existing)

        # Backend returns same config with updated timestamp
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {**existing, "updated_at": 200.0}
        mock_get.return_value = mock_response

        with patch("agent.close_all_plc_connections") as mock_close, \
             patch("agent.reset_plc_backoff") as mock_reset:
            success = edge_agent.fetch_plc_config()
            self.assertTrue(success)
            mock_close.assert_not_called()
            mock_reset.assert_not_called()
            self.assertEqual(edge_agent.current_config["updated_at"], 200.0)

    @patch("agent.requests.get")
    def test_invalid_configuration_preserves_last_known_good(self, mock_get):
        """Invalid configuration from backend is rejected and last-known-good config is preserved."""
        initial_good_config = {
            "plc_type": "modbus",
            "plc_ip": "10.0.0.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "40001"},
            "updated_at": 100.0
        }
        edge_agent.current_config = dict(initial_good_config)

        # Backend sends malformed config (missing tags, invalid port)
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "plc_type": "modbus",
            "plc_ip": "10.0.0.50",
            "modbus_port": 999999
        }
        mock_get.return_value = mock_response

        with patch("agent.close_all_plc_connections") as mock_close:
            success = edge_agent.fetch_plc_config()
            self.assertFalse(success)
            mock_close.assert_not_called()
            # current_config must remain untouched
            self.assertEqual(edge_agent.current_config, initial_good_config)

    @patch("agent.requests.get")
    def test_backend_fetch_failure_preserves_current_state(self, mock_get):
        """5xx errors or network exceptions preserve current configuration without altering state."""
        initial_config = dict(edge_agent.current_config)

        # 1. HTTP 500 error
        mock_resp_500 = MagicMock()
        mock_resp_500.status_code = 500
        mock_get.return_value = mock_resp_500
        self.assertFalse(edge_agent.fetch_plc_config())
        self.assertEqual(edge_agent.current_config, initial_config)

        # 2. Network Timeout
        import requests
        mock_get.side_effect = requests.exceptions.Timeout("Connection timed out")
        self.assertFalse(edge_agent.fetch_plc_config())
        self.assertEqual(edge_agent.current_config, initial_config)

    @patch("agent.requests.get")
    def test_siemens_config_rejection_preserves_last_known_good(self, mock_get):
        """Siemens configuration is rejected as unsupported and does NOT alter current config or close connections."""
        initial_good_config = {
            "plc_type": "modbus",
            "plc_ip": "10.0.0.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "40001"},
            "updated_at": 100.0
        }
        edge_agent.current_config = dict(initial_good_config)

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "plc_type": "siemens",
            "plc_ip": "192.168.1.10",
            "tags": {"bearing1_rms": "DB1.DBD0"}
        }
        mock_get.return_value = mock_resp

        with patch("agent.close_all_plc_connections") as mock_close:
            success = edge_agent.fetch_plc_config()
            self.assertFalse(success, "fetch_plc_config must return False for unsupported Siemens type")
            mock_close.assert_not_called()
            self.assertEqual(edge_agent.current_config, initial_good_config)


class TestHeartbeatTelemetry(unittest.TestCase):
    """Unit tests for operational heartbeat telemetry and boundaries."""

    def setUp(self):
        edge_agent.current_config = {
            "plc_type": "simulation",
            "plc_ip": "",
            "plc_slot": 0,
            "opcua_endpoint": "",
            "modbus_port": 502,
            "tags": {"bearing1_rms": ""},
            "updated_at": 0
        }

    @patch("agent.requests.post")
    def test_heartbeat_payload_structure_and_bounded_size(self, mock_post):
        """Heartbeat payload must include required operational fields and remain lightweight."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_post.return_value = mock_response

        success = edge_agent.send_heartbeat()
        self.assertTrue(success)

        mock_post.assert_called_once()
        call_kwargs = mock_post.call_args[1]
        payload = call_kwargs.get("json", {})

        # Verify required operational keys
        required_keys = ["machine_id", "agent_id", "timestamp", "plc_status", "plc_type", "buffer_depth", "backend_connected"]
        for key in required_keys:
            self.assertIn(key, payload, f"Missing key '{key}' in heartbeat payload")

        self.assertEqual(payload["machine_id"], edge_agent.MACHINE_ID)
        self.assertEqual(payload["agent_id"], edge_agent.AGENT_ID)
        self.assertEqual(payload["plc_type"], "simulation")
        self.assertEqual(payload["plc_status"], "simulating")
        self.assertIsInstance(payload["buffer_depth"], int)
        self.assertTrue(payload["backend_connected"])

        # Bounded payload size (< 500 bytes JSON)
        payload_json = json.dumps(payload)
        self.assertLess(len(payload_json), 500, f"Heartbeat payload unexpectedly large: {len(payload_json)} bytes")

    @patch("agent.requests.post")
    def test_heartbeat_authorization_headers_passed(self, mock_post):
        """POST /heartbeat must pass X-API-Key auth headers."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_post.return_value = mock_response

        edge_agent.send_heartbeat()
        call_kwargs = mock_post.call_args[1]
        headers = call_kwargs.get("headers", {})
        self.assertEqual(headers.get("X-API-Key"), edge_agent.EDGE_API_KEY)

    @patch("agent.requests.post")
    def test_heartbeat_auth_failure_raises_exception(self, mock_post):
        """HTTP 401/403 on /heartbeat raises EdgeAuthenticationError."""
        for code in (401, 403):
            mock_resp = MagicMock()
            mock_resp.status_code = code
            mock_post.return_value = mock_resp

            with self.assertRaises(edge_agent.EdgeAuthenticationError):
                edge_agent.send_heartbeat()

    @patch("agent.requests.post")
    def test_heartbeat_unregistered_machine_raises_machine_not_found(self, mock_post):
        """HTTP 404 on /heartbeat raises MachineNotFoundError."""
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_post.return_value = mock_resp

        with self.assertRaises(edge_agent.MachineNotFoundError):
            edge_agent.send_heartbeat()

    @patch("agent.requests.post")
    def test_heartbeat_failure_does_not_pollute_offline_buffer(self, mock_post):
        """Heartbeat failures return False and are NEVER saved to the telemetry buffer."""
        mock_resp_500 = MagicMock()
        mock_resp_500.status_code = 500
        mock_post.return_value = mock_resp_500

        with patch("agent.save_to_buffer") as mock_save:
            status = edge_agent.send_heartbeat()
            self.assertFalse(status)
            mock_save.assert_not_called()

        import requests
        mock_post.side_effect = requests.exceptions.ConnectionError("Connection refused")
        with patch("agent.save_to_buffer") as mock_save:
            status = edge_agent.send_heartbeat()
            self.assertFalse(status)
            mock_save.assert_not_called()

    def test_no_fabricated_sensor_telemetry_from_heartbeat_or_plc_outage(self):
        """Heartbeat payload contains no bearing sensor fields and failed PLC reads return None."""
        # 1. Heartbeat payload does not contain sensor reading values
        with patch("agent.requests.post") as mock_post:
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_post.return_value = mock_resp
            edge_agent.send_heartbeat()
            payload = mock_post.call_args[1]["json"]
            for ch in ("bearing1_rms", "bearing2_rms", "bearing3_rms", "bearing4_rms"):
                self.assertNotIn(ch, payload, f"Sensor channel '{ch}' should not be in heartbeat")

        # 2. Hardware PLC outage yields None, never fabricated 0.0
        edge_agent.current_config = {
            "plc_type": "modbus",
            "plc_ip": "10.0.0.1",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "40001", "bearing2_rms": "40002", "bearing3_rms": "40003", "bearing4_rms": "40004"}
        }
        with patch.object(edge_agent, "read_modbus", return_value=None):
            reading = edge_agent.read_sensors()
            self.assertIsNone(reading, "Hardware PLC read failure must return None, not 0.0 readings")

    def test_bounded_heartbeat_interval_configured(self):
        """HEARTBEAT_INTERVAL must be positive and bounded."""
        self.assertGreater(edge_config.HEARTBEAT_INTERVAL, 0.0)
        self.assertLessEqual(edge_config.HEARTBEAT_INTERVAL, 3600.0)


class TestDiagnosticLoggingAndRedaction(unittest.TestCase):
    """Unit tests for credential redaction and structured diagnostic logging."""

    def test_url_credential_redaction(self):
        """Usernames and passwords embedded in connection URLs must be redacted."""
        test_cases = [
            ("opc.tcp://admin:secretPass123@192.168.1.10:4840/UA", "opc.tcp://***:***@192.168.1.10:4840/UA"),
            ("http://edge_user:superSecretToken@localhost:8000/ingest", "http://***:***@localhost:8000/ingest"),
            ("https://user@example.com/api", "https://***@example.com/api"),
            ("opc.tcp://192.168.1.10:4840", "opc.tcp://192.168.1.10:4840"),  # No credentials
            ("", ""),
        ]
        for raw, expected in test_cases:
            with self.subTest(raw=raw):
                sanitized = edge_agent.sanitize_url(raw)
                self.assertEqual(sanitized, expected)
                self.assertNotIn("secretPass123", sanitized)
                self.assertNotIn("superSecretToken", sanitized)

    def test_redact_sensitive_text_tokens_and_keys(self):
        """Sensitive tokens, Bearer strings, query params, and configured API keys must be scrubbed."""
        # 1. Configured EDGE_API_KEY
        if edge_agent.EDGE_API_KEY:
            raw = f"Client attempted connection with key={edge_agent.EDGE_API_KEY}"
            clean = edge_agent.redact_sensitive_text(raw)
            self.assertNotIn(edge_agent.EDGE_API_KEY, clean)
            self.assertIn("***REDACTED_API_KEY***", clean)

        # 2. Bearer token in text
        bearer_text = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.xyz"
        clean_bearer = edge_agent.redact_sensitive_text(bearer_text)
        self.assertNotIn("eyJhbGci", clean_bearer)
        self.assertIn("***REDACTED_TOKEN***", clean_bearer)

        # 3. URL query parameter password
        url_text = "https://example.com/data?token=superSecret42&format=json"
        clean_url = edge_agent.redact_sensitive_text(url_text)
        self.assertNotIn("superSecret42", clean_url)
        self.assertIn("token=***REDACTED***", clean_url)

    def test_sanitize_data_recursive_dict_scrubbing(self):
        """Dictionary keys matching sensitive terms must be replaced with ***REDACTED***."""
        payload = {
            "machine_id": "machine_001",
            "api_key": "my-secret-key",
            "password": "plain-password",
            "auth_token": "secret-jwt",
            "plc_config": {
                "plc_ip": "10.0.0.1",
                "plc_password": "nested-password",
                "opcua_endpoint": "opc.tcp://user:pass@10.0.0.1:4840"
            }
        }
        sanitized = edge_agent.sanitize_data(payload)
        self.assertEqual(sanitized["machine_id"], "machine_001")
        self.assertEqual(sanitized["api_key"], "***REDACTED***")
        self.assertEqual(sanitized["password"], "***REDACTED***")
        self.assertEqual(sanitized["auth_token"], "***REDACTED***")
        self.assertEqual(sanitized["plc_config"]["plc_password"], "***REDACTED***")
        self.assertEqual(sanitized["plc_config"]["opcua_endpoint"], "opc.tcp://***:***@10.0.0.1:4840")

    def test_log_diagnostic_formatting_and_categories(self):
        """log_diagnostic emits expected categories, machine ID context, and scrubs credentials."""
        with self.assertLogs("openpmx.edge", level=logging.DEBUG) as captured:
            edge_agent.log_diagnostic(
                "CONFIG",
                "Connecting to opc.tcp://admin:secret123@10.0.0.5:4840",
                level="info",
                token="confidential-token",
                plc_type="opcua"
            )

        output = captured.output[0]
        self.assertIn("[CONFIG]", output)
        self.assertIn(f"[{edge_agent.MACHINE_ID}]", output)
        self.assertIn("opc.tcp://***:***@10.0.0.5:4840", output)
        self.assertNotIn("secret123", output)
        self.assertNotIn("confidential-token", output)
        self.assertIn("token=***REDACTED***", output)
        self.assertIn("plc_type=opcua", output)


class TestBackendHeartbeatAST(unittest.TestCase):
    """Static AST verification of backend /heartbeat endpoint guards and dependencies."""

    @classmethod
    def setUpClass(cls):
        with open(HEALTH_PATH, "r", encoding="utf-8") as f:
            cls.health_src = f.read()
            cls.tree = ast.parse(cls.health_src, filename=HEALTH_PATH)

    def test_backend_heartbeat_route_definition_and_guards(self):
        """POST /heartbeat must be defined, require verify_edge_api_key, and return HeartbeatResponse."""
        heartbeat_fn = None
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "record_heartbeat":
                heartbeat_fn = node
                break
        self.assertIsNotNone(heartbeat_fn, "record_heartbeat route function not found in app/routes/health.py")

        # Verify router decorator
        has_post_heartbeat = False
        for dec in heartbeat_fn.decorator_list:
            if isinstance(dec, ast.Call) and getattr(dec.func, "attr", None) == "post":
                if dec.args and isinstance(dec.args[0], ast.Constant) and dec.args[0].value == "/heartbeat":
                    has_post_heartbeat = True
                    break
        self.assertTrue(has_post_heartbeat, "Must define @router.post('/heartbeat')")

        # Verify Depends(verify_edge_api_key)
        has_edge_key = False
        for default in heartbeat_fn.args.defaults:
            if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                if default.args and getattr(default.args[0], "id", None) == "verify_edge_api_key":
                    has_edge_key = True
                    break
        self.assertTrue(has_edge_key, "POST /heartbeat must enforce Depends(verify_edge_api_key)")

    def test_backend_heartbeat_updates_machine_without_modifying_predictor(self):
        """POST /heartbeat updates machine.last_agent_heartbeat and does NOT alter last_seen or invoke predictor."""
        heartbeat_fn = None
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "record_heartbeat":
                heartbeat_fn = node
                break
        self.assertIsNotNone(heartbeat_fn)

        fn_source = ast.unparse(heartbeat_fn)
        self.assertIn("machine.last_agent_heartbeat = heartbeat.timestamp", fn_source)
        self.assertNotIn("machine.last_seen =", fn_source, "POST /heartbeat must NOT update machine.last_seen")
        self.assertIn("db.commit()", fn_source)
        self.assertNotIn("predictor.predict", fn_source, "Heartbeat must NOT call ML predictor")
        self.assertNotIn("SensorReadingDB", fn_source, "Heartbeat must NOT insert SensorReadingDB records")

    def test_websocket_heartbeat_broadcast_hardening_whitelist(self):
        """WebSocket heartbeat broadcast must strictly whitelist safe operational fields and exclude arbitrary metadata."""
        heartbeat_fn = None
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "record_heartbeat":
                heartbeat_fn = node
                break
        self.assertIsNotNone(heartbeat_fn)
        fn_source = ast.unparse(heartbeat_fn)
        self.assertIn("safe_data =", fn_source)
        self.assertIn("'machine_id':", fn_source)
        self.assertIn("'plc_status':", fn_source)
        self.assertNotIn("heartbeat_dict", fn_source, "Must not broadcast raw unvalidated heartbeat_dict")
        self.assertNotIn("extra", fn_source, "Must not broadcast unvalidated extra metadata over WebSocket")

    def test_get_machines_exposes_both_timestamps(self):
        """GET /machines must expose both last_seen (sensor telemetry) and last_agent_heartbeat (agent liveness)."""
        get_machines_fn = None
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "get_machines":
                get_machines_fn = node
                break
        self.assertIsNotNone(get_machines_fn)
        fn_source = ast.unparse(get_machines_fn)
        self.assertIn("'last_seen':", fn_source)
        self.assertIn("'last_agent_heartbeat':", fn_source)


class TestMachineHeartbeatPersistenceAndMigration(unittest.TestCase):
    """Runtime unit tests for machine migration, idempotency, and timestamp separation."""

    def setUp(self):
        import sqlite3
        self.conn = sqlite3.connect(":memory:")
        # Create legacy machines table without last_agent_heartbeat column
        self.conn.execute("""
            CREATE TABLE machines (
                id INTEGER PRIMARY KEY,
                machine_id VARCHAR UNIQUE,
                name VARCHAR,
                location VARCHAR,
                description VARCHAR,
                is_active BOOLEAN DEFAULT 1,
                created_at DATETIME,
                last_seen DATETIME,
                overall_health FLOAT,
                status VARCHAR DEFAULT 'unknown'
            )
        """)
        # Insert a pre-existing machine record with existing last_seen timestamp
        self.conn.execute("""
            INSERT INTO machines (id, machine_id, name, created_at, last_seen, status)
            VALUES (1, 'machine_001', 'CNC Milling Machine', '2026-01-01 10:00:00', '2026-01-01 12:00:00', 'healthy')
        """)
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def test_migration_adds_last_agent_heartbeat_and_preserves_data(self):
        """migrate_machines_schema adds the column and preserves existing rows and last_seen."""
        from app.core.database import migrate_machines_schema

        # Run migration on the in-memory database connection
        migrate_machines_schema(self.conn)

        # Verify column now exists
        cur = self.conn.cursor()
        cur.execute("PRAGMA table_info(machines)")
        cols = [r[1] for r in cur.fetchall()]
        self.assertIn("last_agent_heartbeat", cols)
        self.assertIn("last_seen", cols)

        # Verify existing record survived intact
        cur.execute("SELECT machine_id, name, last_seen, last_agent_heartbeat FROM machines WHERE machine_id = 'machine_001'")
        row = cur.fetchone()
        self.assertEqual(row[0], "machine_001")
        self.assertEqual(row[1], "CNC Milling Machine")
        self.assertEqual(row[2], "2026-01-01 12:00:00")
        self.assertIsNone(row[3])  # New column is nullable for existing records

    def test_migration_is_idempotent_and_safe_to_repeat(self):
        """migrate_machines_schema can run multiple times without error or duplicating columns."""
        from app.core.database import migrate_machines_schema

        # Run 3 times consecutively
        migrate_machines_schema(self.conn)
        migrate_machines_schema(self.conn)
        migrate_machines_schema(self.conn)

        cur = self.conn.cursor()
        cur.execute("PRAGMA table_info(machines)")
        col_count = sum(1 for r in cur.fetchall() if r[1] == "last_agent_heartbeat")
        self.assertEqual(col_count, 1)

    def test_heartbeat_and_sensor_timestamps_remain_isolated(self):
        """Updating last_agent_heartbeat does not alter last_seen, and vice versa."""
        from app.core.database import migrate_machines_schema
        migrate_machines_schema(self.conn)

        # 1. Simulate heartbeat receipt: update last_agent_heartbeat only
        heartbeat_ts = "2026-01-01 14:30:00"
        self.conn.execute("UPDATE machines SET last_agent_heartbeat = ? WHERE machine_id = 'machine_001'", (heartbeat_ts,))
        self.conn.commit()

        cur = self.conn.cursor()
        cur.execute("SELECT last_seen, last_agent_heartbeat FROM machines WHERE machine_id = 'machine_001'")
        row = cur.fetchone()
        self.assertEqual(row[0], "2026-01-01 12:00:00", "last_seen must NOT be modified by heartbeat")
        self.assertEqual(row[1], heartbeat_ts, "last_agent_heartbeat must record heartbeat timestamp")

        # 2. Simulate sensor ingestion: update last_seen only
        sensor_ts = "2026-01-01 15:00:00"
        self.conn.execute("UPDATE machines SET last_seen = ? WHERE machine_id = 'machine_001'", (sensor_ts,))
        self.conn.commit()

        cur.execute("SELECT last_seen, last_agent_heartbeat FROM machines WHERE machine_id = 'machine_001'")
        row = cur.fetchone()
        self.assertEqual(row[0], sensor_ts, "last_seen must update on sensor ingestion")
        self.assertEqual(row[1], heartbeat_ts, "last_agent_heartbeat must NOT be overwritten by sensor ingestion")


if __name__ == "__main__":
    unittest.main()
