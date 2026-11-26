import ast
import os
import sys
import unittest
import py_compile
import importlib

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, BASE_DIR)

AUTH_PATH = os.path.join(BASE_DIR, "app", "core", "auth.py")
HEALTH_PATH = os.path.join(BASE_DIR, "app", "routes", "health.py")
EDGE_CONFIG_PATH = os.path.join(BASE_DIR, "edge", "config.py")
EDGE_AGENT_PATH = os.path.join(BASE_DIR, "edge", "agent.py")


try:
    from app.core.auth import verify_edge_api_key
    HAS_AUTH_MODULE = True
except ModuleNotFoundError:
    HAS_AUTH_MODULE = False


class TestEdgeAuthRuntime(unittest.TestCase):
    """Runtime unit tests for edge authentication logic."""

    def setUp(self):
        self.original_env_key = os.environ.get("OPENPMX_EDGE_API_KEY")

    def tearDown(self):
        if self.original_env_key is not None:
            os.environ["OPENPMX_EDGE_API_KEY"] = self.original_env_key
        else:
            os.environ.pop("OPENPMX_EDGE_API_KEY", None)

    @unittest.skipUnless(HAS_AUTH_MODULE, "Requires 'jose' / 'fastapi' packages (not installed in host environment)")
    def test_verify_edge_api_key_backend_missing_fails_closed(self):
        """When OPENPMX_EDGE_API_KEY is not configured on the backend, requests fail closed with 401."""
        os.environ.pop("OPENPMX_EDGE_API_KEY", None)
        from app.core.auth import verify_edge_api_key
        from fastapi import HTTPException

        with self.assertRaises(HTTPException) as ctx:
            verify_edge_api_key("some_client_key")
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertIn("Invalid or unconfigured edge API key", ctx.exception.detail)

    @unittest.skipUnless(HAS_AUTH_MODULE, "Requires 'jose' / 'fastapi' packages (not installed in host environment)")
    def test_verify_edge_api_key_backend_blank_fails_closed(self):
        """When OPENPMX_EDGE_API_KEY is blank or whitespace, requests fail closed with 401."""
        os.environ["OPENPMX_EDGE_API_KEY"] = "   "
        from app.core.auth import verify_edge_api_key
        from fastapi import HTTPException

        with self.assertRaises(HTTPException) as ctx:
            verify_edge_api_key("some_client_key")
        self.assertEqual(ctx.exception.status_code, 401)

    @unittest.skipUnless(HAS_AUTH_MODULE, "Requires 'jose' / 'fastapi' packages (not installed in host environment)")
    def test_verify_edge_api_key_missing_request_key(self):
        """When request header X-API-Key is missing or empty, raises 401."""
        os.environ["OPENPMX_EDGE_API_KEY"] = "secure-edge-token-2026"
        from app.core.auth import verify_edge_api_key
        from fastapi import HTTPException

        for bad_key in [None, "", "   "]:
            with self.subTest(key=bad_key):
                with self.assertRaises(HTTPException) as ctx:
                    verify_edge_api_key(bad_key)
                self.assertEqual(ctx.exception.status_code, 401)
                self.assertIn("Missing or invalid edge API key", ctx.exception.detail)

    @unittest.skipUnless(HAS_AUTH_MODULE, "Requires 'jose' / 'fastapi' packages (not installed in host environment)")
    def test_verify_edge_api_key_incorrect_request_key(self):
        """When request header X-API-Key is incorrect, raises 401."""
        os.environ["OPENPMX_EDGE_API_KEY"] = "secure-edge-token-2026"
        from app.core.auth import verify_edge_api_key
        from fastapi import HTTPException

        with self.assertRaises(HTTPException) as ctx:
            verify_edge_api_key("wrong-token-value")
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertIn("Invalid edge API key", ctx.exception.detail)

    @unittest.skipUnless(HAS_AUTH_MODULE, "Requires 'jose' / 'fastapi' packages (not installed in host environment)")
    def test_verify_edge_api_key_valid_request_key(self):
        """When request header X-API-Key matches OPENPMX_EDGE_API_KEY, succeeds."""
        os.environ["OPENPMX_EDGE_API_KEY"] = "secure-edge-token-2026"
        from app.core.auth import verify_edge_api_key

        result = verify_edge_api_key("secure-edge-token-2026")
        self.assertEqual(result, "secure-edge-token-2026")

    def test_edge_config_missing_key_fails_closed(self):
        """When OPENPMX_EDGE_API_KEY is unset or empty, edge/config.py raises RuntimeError."""
        os.environ.pop("OPENPMX_EDGE_API_KEY", None)
        if "edge.config" in sys.modules:
            del sys.modules["edge.config"]

        with self.assertRaises(RuntimeError) as ctx:
            importlib.import_module("edge.config")
        self.assertIn("OPENPMX_EDGE_API_KEY environment variable is missing or blank", str(ctx.exception))

    def test_edge_config_valid_key_loads(self):
        """When OPENPMX_EDGE_API_KEY is set, edge/config.py loads it correctly."""
        os.environ["OPENPMX_EDGE_API_KEY"] = "edge-production-key-42"
        if "edge.config" in sys.modules:
            del sys.modules["edge.config"]

        edge_cfg = importlib.import_module("edge.config")
        self.assertEqual(edge_cfg.EDGE_API_KEY, "edge-production-key-42")


class TestEdgeAuthAST(unittest.TestCase):
    """Static AST verification of backend routes and edge agent structure."""

    @classmethod
    def setUpClass(cls):
        with open(AUTH_PATH, "r", encoding="utf-8") as f:
            cls.auth_tree = ast.parse(f.read(), filename=AUTH_PATH)
        with open(HEALTH_PATH, "r", encoding="utf-8") as f:
            cls.health_tree = ast.parse(f.read(), filename=HEALTH_PATH)
        with open(EDGE_AGENT_PATH, "r", encoding="utf-8") as f:
            cls.agent_tree = ast.parse(f.read(), filename=EDGE_AGENT_PATH)

    def test_auth_uses_constant_time_comparison(self):
        """Verify that verify_edge_api_key uses hmac.compare_digest."""
        verify_fn = None
        for node in ast.walk(self.auth_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "verify_edge_api_key":
                verify_fn = node
                break
        self.assertIsNotNone(verify_fn, "verify_edge_api_key function not found in app/core/auth.py")

        uses_compare_digest = False
        for inner in ast.walk(verify_fn):
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute):
                if inner.func.attr == "compare_digest":
                    uses_compare_digest = True
                    break
        self.assertTrue(uses_compare_digest, "verify_edge_api_key must use hmac.compare_digest")

    def test_ingest_route_protected_by_edge_key(self):
        """POST /ingest must include Depends(verify_edge_api_key)."""
        ingest_fn = None
        for node in ast.walk(self.health_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "ingest_reading":
                ingest_fn = node
                break
        self.assertIsNotNone(ingest_fn, "ingest_reading function not found in app/routes/health.py")

        has_edge_dep = False
        for default in ingest_fn.args.defaults:
            if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                if default.args and getattr(default.args[0], "id", None) == "verify_edge_api_key":
                    has_edge_dep = True
                    break
        self.assertTrue(has_edge_dep, "POST /ingest must have Depends(verify_edge_api_key)")

    def test_ingest_machine_lookup_no_auto_registration(self):
        """POST /ingest must NOT auto-register unknown machines and must raise 404 for missing/inactive machines."""
        ingest_fn = None
        for node in ast.walk(self.health_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "ingest_reading":
                ingest_fn = node
                break

        # Check for auto-registration: MachineDB(...) creation inside ingest_reading
        instantiates_machinedb = False
        for inner in ast.walk(ingest_fn):
            if isinstance(inner, ast.Call) and getattr(inner.func, "id", None) == "MachineDB":
                instantiates_machinedb = True
                break
        self.assertFalse(instantiates_machinedb, "POST /ingest must not instantiate MachineDB (no auto-registration)")

        # Check for 404 raise inside ingest_reading
        raises_404 = False
        for inner in ast.walk(ingest_fn):
            if isinstance(inner, ast.Raise) and isinstance(inner.exc, ast.Call):
                for kw in inner.exc.keywords:
                    if kw.arg == "status_code":
                        if getattr(kw.value, "value", None) == 404 or getattr(kw.value, "attr", None) == "HTTP_404_NOT_FOUND":
                            raises_404 = True
                            break
        self.assertTrue(raises_404, "POST /ingest must raise HTTP 404 for unknown or inactive machines")

    def test_get_plc_config_dual_auth(self):
        """GET /plc-config must use Depends(verify_edge_or_admin)."""
        get_plc_fn = None
        for node in ast.walk(self.health_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "get_plc_config":
                get_plc_fn = node
                break
        self.assertIsNotNone(get_plc_fn, "get_plc_config function not found")

        has_dual_dep = False
        for default in get_plc_fn.args.defaults:
            if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                if default.args and getattr(default.args[0], "id", None) == "verify_edge_or_admin":
                    has_dual_dep = True
                    break
        self.assertTrue(has_dual_dep, "GET /plc-config must have Depends(verify_edge_or_admin)")

    def test_post_plc_config_remains_admin_only(self):
        """POST /plc-config must remain Depends(get_admin_user)."""
        save_plc_fn = None
        for node in ast.walk(self.health_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "save_plc_config":
                save_plc_fn = node
                break
        self.assertIsNotNone(save_plc_fn, "save_plc_config function not found")

        has_admin_dep = False
        for default in save_plc_fn.args.defaults:
            if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                if default.args and getattr(default.args[0], "id", None) == "get_admin_user":
                    has_admin_dep = True
                    break
        self.assertTrue(has_admin_dep, "POST /plc-config must remain Depends(get_admin_user)")

    def test_edge_agent_protected_calls_include_auth_headers(self):
        """edge/agent.py calls to /ingest and /plc-config must pass headers=get_auth_headers()."""
        with open(EDGE_AGENT_PATH, "r", encoding="utf-8") as f:
            agent_src = f.read()

        # fetch_plc_config
        self.assertIn("requests.get(\n            f\"{API_URL}/plc-config\",\n            headers=get_auth_headers()",
                      agent_src)
        # send_reading
        self.assertIn("requests.post(\n            f\"{API_URL}/ingest\",\n            json=payload,\n            headers=get_auth_headers()",
                      agent_src)
        # flush_buffer
        self.assertIn("requests.post(\n                f\"{API_URL}/ingest\",\n                json=payload,\n                headers=get_auth_headers()",
                      agent_src)
        # health check must NOT pass auth headers
        self.assertIn("requests.get(f\"{API_URL}/health\", timeout=5)", agent_src)

    def test_edge_agent_auth_failure_handling(self):
        """edge/agent.py must define EdgeAuthenticationError and handle HTTP 401/403 distinctly."""
        with open(EDGE_AGENT_PATH, "r", encoding="utf-8") as f:
            agent_src = f.read()
        self.assertIn("class EdgeAuthenticationError(Exception):", agent_src)
        self.assertIn("response.status_code in (401, 403)", agent_src)
        self.assertIn("raise EdgeAuthenticationError", agent_src)
        self.assertIn("except EdgeAuthenticationError as e:", agent_src)

    def test_edge_agent_404_machine_not_found_handling(self):
        """edge/agent.py must handle HTTP 404 as MachineNotFoundError without buffering."""
        with open(EDGE_AGENT_PATH, "r", encoding="utf-8") as f:
            agent_src = f.read()
        self.assertIn("class MachineNotFoundError(Exception):", agent_src)
        self.assertIn("raise MachineNotFoundError", agent_src)
        self.assertIn("except MachineNotFoundError as e:", agent_src)
        # Verify save_to_buffer is guarded by status is False (network error only)
        self.assertIn("status = send_reading(reading)\n                if status is False:\n                    # Genuine connection error or timeout: buffer offline\n                    save_to_buffer(reading)", agent_src)
        # Verify flush_buffer preserves buffer on 404
        self.assertIn("elif response.status_code == 404:\n                print(f\"[BUFFER] Ingest rejected during buffer flush (HTTP 404): Machine '{MACHINE_ID}' is not registered on backend. Preserving buffer until machine is registered.\")\n                break", agent_src)


if __name__ == "__main__":
    unittest.main()
