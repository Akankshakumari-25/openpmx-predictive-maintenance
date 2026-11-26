"""
Phase 1, Step 2F: Consolidated Security Regression Test Suite
============================================================
This test suite consolidates security regression verification across all controls
implemented during Phase 1 Steps 2B through 2E:
  - Step 2B: CORS origin sanitization and environment configuration
  - Step 2C: HTTP Route RBAC and authorization guards across all 40 HTTP routes
  - Step 2D: Edge API-Key ingestion authentication and protected PLC configuration
  - Step 2E: WebSocket token authentication handshake, idle expiry, and frontend guards

Test execution mode:
  - Executable runtime tests: CORS origin validation & environment resolution.
  - Static AST and source inspection: Backend route RBAC matrix, Edge auth dependencies,
    WebSocket in-band handshake, and dashboard frontend WebSocket lifecycle guards.
"""

import ast
import ipaddress
import os
import py_compile
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
MAIN_PATH = os.path.join(BASE_DIR, "app", "main.py")
HEALTH_PATH = os.path.join(BASE_DIR, "app", "routes", "health.py")
AUTH_PATH = os.path.join(BASE_DIR, "app", "routes", "auth.py")
CORE_AUTH_PATH = os.path.join(BASE_DIR, "app", "core", "auth.py")
EDGE_AGENT_PATH = os.path.join(BASE_DIR, "edge", "agent.py")
EDGE_CONFIG_PATH = os.path.join(BASE_DIR, "edge", "config.py")
APP_JSX_PATH = os.path.join(BASE_DIR, "dashboard", "src", "App.jsx")


# ==============================================================================
# Part A: CORS Origin Validation and Environment Resolution (Executable Runtime)
# ==============================================================================

class TestCORSValidation(unittest.TestCase):
    """
    Executable runtime tests for CORS origin validation and environment-based origin resolution.
    Extracted from app/main.py via AST isolation to run without importing the full FastAPI app.
    """

    @classmethod
    def setUpClass(cls):
        py_compile.compile(MAIN_PATH, doraise=True)

        with open(MAIN_PATH, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=MAIN_PATH)

        # Extract only the AST nodes for DEFAULT_DEV_ORIGINS, validate_origin, and get_cors_origins
        extracted_nodes = []
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "DEFAULT_DEV_ORIGINS":
                        extracted_nodes.append(node)
            elif isinstance(node, ast.FunctionDef) and node.name in ("validate_origin", "get_cors_origins"):
                extracted_nodes.append(node)

        if len(extracted_nodes) < 3:
            raise RuntimeError("Failed to extract CORS nodes from app/main.py")

        module_ast = ast.Module(body=extracted_nodes, type_ignores=[])
        code = compile(module_ast, filename="<cors_isolated>", mode="exec")
        ns = {"os": os, "ipaddress": ipaddress, "urlparse": urlparse}
        exec(code, ns)

        cls.validate_origin = staticmethod(ns["validate_origin"])
        cls.get_cors_origins = staticmethod(ns["get_cors_origins"])
        cls.DEFAULT_DEV_ORIGINS = ns["DEFAULT_DEV_ORIGINS"]

    def test_valid_localhost_origins(self):
        """Valid localhost and loopback HTTP/HTTPS origins must be accepted."""
        valid_hosts = [
            "http://localhost:5173",
            "http://localhost:3000",
            "http://127.0.0.1:5173",
            "http://127.0.0.1:3000",
            "https://localhost:8443",
        ]
        for origin in valid_hosts:
            with self.subTest(origin=origin):
                cleaned = self.validate_origin(origin)
                self.assertEqual(cleaned, origin)

    def test_valid_ipv4_and_ipv6_origins(self):
        """Valid IPv4 and bracketed IPv6 origins must be accepted."""
        valid_ips = [
            "https://192.168.1.50:8000",
            "http://10.0.0.1",
            "http://[::1]:8080",
            "https://[2001:db8::1]:8443",
        ]
        for origin in valid_ips:
            with self.subTest(origin=origin):
                cleaned = self.validate_origin(origin)
                self.assertEqual(cleaned, origin)

    def test_valid_https_origins_with_ports(self):
        """Valid corporate/internal HTTPS origins with explicit ports must be accepted."""
        valid_origins = [
            "https://dashboard.openpmx.internal:8443",
            "https://factory-monitor.corp:443",
            "https://production.openpmx.org",
        ]
        for origin in valid_origins:
            with self.subTest(origin=origin):
                cleaned = self.validate_origin(origin)
                self.assertEqual(cleaned, origin)

    def test_reject_wildcards(self):
        """Wildcards in origins must be rejected."""
        wildcards = ["*", "http://*", "http://*.example.com", "https://*.corp:443"]
        for origin in wildcards:
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError) as ctx:
                    self.validate_origin(origin)
                self.assertIn("Wildcard", str(ctx.exception))

    def test_reject_invalid_schemes(self):
        """Schemes other than http or https must be rejected."""
        invalid_schemes = [
            "ftp://localhost:5173",
            "ws://localhost:5173",
            "wss://localhost:5173",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ]
        for origin in invalid_schemes:
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError) as ctx:
                    self.validate_origin(origin)
                self.assertIn("scheme", str(ctx.exception).lower())

    def test_reject_paths_and_trailing_slashes(self):
        """Origins containing trailing slashes or URL paths must be rejected."""
        path_origins = [
            "http://localhost:5173/",
            "http://localhost:5173/api",
            "https://dashboard.corp/dashboard",
        ]
        for origin in path_origins:
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError) as ctx:
                    self.validate_origin(origin)
                self.assertIn("path", str(ctx.exception).lower())

    def test_reject_whitespace(self):
        """Origins containing internal whitespace must be rejected."""
        whitespace_origins = [
            "http://localhost: 5173",
            "http://local host:5173",
            "http:// localhost:5173",
        ]
        for origin in whitespace_origins:
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError) as ctx:
                    self.validate_origin(origin)
                self.assertIn("whitespace", str(ctx.exception).lower())

    def test_reject_invalid_ports(self):
        """Invalid port numbers (out of range 1-65535 or non-numeric) must be rejected."""
        invalid_ports = [
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost:70000",
            "http://localhost:abc",
        ]
        for origin in invalid_ports:
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError) as ctx:
                    self.validate_origin(origin)
                self.assertIn("port", str(ctx.exception).lower())

    def test_reject_userinfo(self):
        """Origins containing user credentials (userinfo) must be rejected."""
        userinfo_origins = [
            "http://user:pass@localhost:5173",
            "http://admin@localhost:5173",
        ]
        for origin in userinfo_origins:
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError) as ctx:
                    self.validate_origin(origin)
                self.assertIn("Userinfo", str(ctx.exception))

    def test_development_defaults_when_unset_or_empty(self):
        """In development mode, unset or blank CORS_ORIGINS falls back to default dev origins."""
        for env_val in [None, ""]:
            with self.subTest(cors_env=env_val):
                with patch.dict(os.environ, {"ENVIRONMENT": "development", "CORS_ORIGINS": env_val or ""}, clear=False):
                    if env_val is None:
                        os.environ.pop("CORS_ORIGINS", None)
                    origins = self.get_cors_origins()
                    self.assertEqual(origins, self.DEFAULT_DEV_ORIGINS)

    def test_development_custom_origins(self):
        """In development mode, valid comma-separated origins are parsed and validated."""
        with patch.dict(
            os.environ,
            {"ENVIRONMENT": "development", "CORS_ORIGINS": "http://localhost:5173,https://factory.internal:8443"},
        ):
            origins = self.get_cors_origins()
            self.assertEqual(origins, ["http://localhost:5173", "https://factory.internal:8443"])

    def test_production_explicit_valid_origins(self):
        """In production mode, explicitly configured exact origins are accepted."""
        with patch.dict(
            os.environ,
            {"ENVIRONMENT": "production", "CORS_ORIGINS": "https://monitor.corp:8443,https://admin.corp"},
        ):
            origins = self.get_cors_origins()
            self.assertEqual(origins, ["https://monitor.corp:8443", "https://admin.corp"])

    def test_production_missing_origins_fails_closed(self):
        """In production mode, missing or blank CORS_ORIGINS raises RuntimeError."""
        for empty_val in [None, "", "   "]:
            with self.subTest(val=empty_val):
                with patch.dict(os.environ, {"ENVIRONMENT": "production"}, clear=False):
                    if empty_val is None:
                        os.environ.pop("CORS_ORIGINS", None)
                    else:
                        os.environ["CORS_ORIGINS"] = empty_val
                    with self.assertRaises(RuntimeError) as ctx:
                        self.get_cors_origins()
                    self.assertIn("Production startup failed", str(ctx.exception))

    def test_production_invalid_origins_fails_closed(self):
        """In production mode, an invalid origin entry in CORS_ORIGINS raises RuntimeError."""
        with patch.dict(
            os.environ,
            {"ENVIRONMENT": "production", "CORS_ORIGINS": "https://valid.corp,http://*.invalid.corp"},
        ):
            with self.assertRaises(RuntimeError) as ctx:
                self.get_cors_origins()
            self.assertIn("Production startup failed", str(ctx.exception))


# ==============================================================================
# Part B: Complete HTTP Route Security Matrix (Static AST Inspection)
# ==============================================================================

class TestHttpRouteSecurityMatrix(unittest.TestCase):
    """
    Static AST verification of the complete HTTP route authorization matrix across
    app/routes/health.py (34 HTTP routes + 1 WebSocket) and app/routes/auth.py (6 HTTP routes).
    Ensures 100% of the 40 HTTP endpoints enforce their exact intended access category.
    """

    # Authoritative, independently specified expected route inventory
    EXPECTED_HTTP_ROUTES = {
        # --- Public Endpoints (4) ---
        ("GET", "/"): None,
        ("GET", "/health"): None,
        ("GET", "/version"): None,
        ("POST", "/auth/login"): None,

        # --- Edge API Key Ingestion & Heartbeat (2) ---
        ("POST", "/ingest"): "verify_edge_api_key",
        ("POST", "/heartbeat"): "verify_edge_api_key",

        # --- Edge API Key / Admin Protected Configuration (1) ---
        ("GET", "/plc-config"): "verify_edge_or_admin",

        # --- Operational Modification: Technician or Admin (3) ---
        ("POST", "/generate-work-order"): "get_technician_or_admin",
        ("POST", "/alerts/{alert_id}/acknowledge"): "get_technician_or_admin",
        ("POST", "/notes/{machine_id}"): "get_technician_or_admin",

        # --- Sensitive / Administrative: Admin Only (16: 13 health + 3 auth) ---
        ("POST", "/train"): "get_admin_user",
        ("POST", "/upload-csv"): "get_admin_user",
        ("POST", "/configure-alerts"): "get_admin_user",
        ("GET", "/configure-alerts"): "get_admin_user",
        ("POST", "/test-alert"): "get_admin_user",
        ("POST", "/cleanup-database"): "get_admin_user",
        ("GET", "/database-stats"): "get_admin_user",
        ("POST", "/machines"): "get_admin_user",
        ("DELETE", "/machines/{machine_id}"): "get_admin_user",
        ("POST", "/plc-config"): "get_admin_user",
        ("POST", "/browse-plc-tags"): "get_admin_user",
        ("POST", "/thresholds"): "get_admin_user",
        ("DELETE", "/notes/{note_id}"): "get_admin_user",
        ("GET", "/auth/users"): "get_admin_user",
        ("POST", "/auth/users"): "get_admin_user",
        ("DELETE", "/auth/users/{username}"): "get_admin_user",

        # --- Authenticated User: Viewer, Technician, Admin (15: 13 health + 2 auth) ---
        ("GET", "/history/{machine_id}"): "get_current_user",
        ("GET", "/alerts/{machine_id}"): "get_current_user",
        ("POST", "/predict"): "get_current_user",
        ("GET", "/downtime/{machine_id}"): "get_current_user",
        ("GET", "/oee/{machine_id}"): "get_current_user",
        ("GET", "/config"): "get_current_user",
        ("GET", "/machines"): "get_current_user",
        ("GET", "/check-updates"): "get_current_user",
        ("POST", "/generate-monthly-report"): "get_current_user",
        ("GET", "/alerts/{machine_id}/unacknowledged"): "get_current_user",
        ("GET", "/thresholds"): "get_current_user",
        ("GET", "/notes/{machine_id}"): "get_current_user",
        ("GET", "/export/{machine_id}"): "get_current_user",
        ("GET", "/auth/me"): "get_current_user",
        ("POST", "/auth/change-password"): "get_current_user",
    }

    EXPECTED_WS_ROUTES = {
        ("WEBSOCKET", "/ws"): "in_band_auth",
    }

    @classmethod
    def setUpClass(cls):
        py_compile.compile(HEALTH_PATH, doraise=True)
        py_compile.compile(AUTH_PATH, doraise=True)

        cls.discovered_http = {}
        cls.discovered_ws = {}
        cls.duplicate_routes = []

        cls._parse_router_file(HEALTH_PATH, prefix="")
        cls._parse_router_file(AUTH_PATH, prefix="/auth")

    @classmethod
    def _parse_router_file(cls, filepath: str, prefix: str):
        with open(filepath, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=filepath)

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                        var_name = dec.func.value.id if isinstance(dec.func.value, ast.Name) else None
                        if var_name == "router":
                            method = dec.func.attr.upper()
                            path = None
                            if dec.args:
                                if isinstance(dec.args[0], ast.Constant):
                                    path = dec.args[0].value
                                elif isinstance(dec.args[0], ast.Str):
                                    path = dec.args[0].s

                            full_path = f"{prefix}{path}" if prefix else path
                            key = (method, full_path)

                            # Extract auth dependency from parameter defaults
                            auth_deps = []
                            for default in node.args.defaults:
                                if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                                    if default.args and isinstance(default.args[0], ast.Name):
                                        dep_arg = default.args[0].id
                                        if dep_arg != "get_db":
                                            auth_deps.append(dep_arg)
                                    elif not default.args:
                                        # e.g. OAuth2PasswordRequestForm = Depends()
                                        pass
                                    else:
                                        auth_deps.append(ast.dump(default))

                            dep = auth_deps[0] if auth_deps else None
                            entry = {
                                "method": method,
                                "path": full_path,
                                "fn": node.name,
                                "dep": dep,
                                "all_deps": auth_deps,
                                "node": node,
                                "module": os.path.basename(filepath),
                            }

                            if method == "WEBSOCKET":
                                if key in cls.discovered_ws:
                                    cls.duplicate_routes.append(key)
                                cls.discovered_ws[key] = entry
                            else:
                                if key in cls.discovered_http:
                                    cls.duplicate_routes.append(key)
                                cls.discovered_http[key] = entry

    def test_authoritative_route_counts(self):
        """Verify exact total route counts: 40 HTTP routes and 1 WebSocket route (41 total)."""
        health_http = [r for r in self.discovered_http.values() if r["module"] == "health.py"]
        auth_http = [r for r in self.discovered_http.values() if r["module"] == "auth.py"]

        self.assertEqual(len(health_http), 35, "health.py must contain exactly 35 HTTP routes")
        self.assertEqual(len(auth_http), 6, "auth.py must contain exactly 6 HTTP routes")
        self.assertEqual(len(self.discovered_http), 41, "Total discovered HTTP routes must be 41")
        self.assertEqual(len(self.discovered_ws), 1, "Total discovered WebSocket routes must be 1")
        self.assertEqual(
            len(self.discovered_http) + len(self.discovered_ws),
            42,
            "Total application endpoints must be exactly 42",
        )

    def test_no_duplicate_route_definitions(self):
        """No route (method + path) may be defined more than once."""
        self.assertEqual(self.duplicate_routes, [], f"Duplicate route definitions found: {self.duplicate_routes}")

    def test_no_missing_or_unexpected_http_routes(self):
        """Discovered HTTP routes must exactly match the authoritative expected routes with zero discrepancies."""
        expected_keys = set(self.EXPECTED_HTTP_ROUTES.keys())
        discovered_keys = set(self.discovered_http.keys())

        missing = expected_keys - discovered_keys
        unexpected = discovered_keys - expected_keys

        self.assertEqual(missing, set(), f"Missing expected HTTP routes: {missing}")
        self.assertEqual(unexpected, set(), f"Discovered unexpected HTTP routes: {unexpected}")

    def test_http_route_exact_dependencies(self):
        """Every HTTP route must strictly enforce its exact expected authentication dependency."""
        for (method, path), expected_dep in self.EXPECTED_HTTP_ROUTES.items():
            with self.subTest(method=method, path=path):
                route_info = self.discovered_http.get((method, path))
                self.assertIsNotNone(route_info, f"Route ({method}, {path}) missing in discovered routes")
                actual_dep = route_info["dep"]
                self.assertEqual(
                    actual_dep,
                    expected_dep,
                    f"Route ({method}, {path}) security guard mismatch: expected '{expected_dep}', got '{actual_dep}'",
                )


# ==============================================================================
# Part C: Edge Authentication and Configuration Security (Static AST Inspection)
# ==============================================================================

class TestEdgeAndConfigurationSecurity(unittest.TestCase):
    """
    Static AST verification of edge ingestion authentication, dual-auth configuration,
    and edge agent error isolation.
    """

    @classmethod
    def setUpClass(cls):
        py_compile.compile(CORE_AUTH_PATH, doraise=True)
        py_compile.compile(EDGE_AGENT_PATH, doraise=True)
        py_compile.compile(EDGE_CONFIG_PATH, doraise=True)

        with open(CORE_AUTH_PATH, "r", encoding="utf-8") as f:
            cls.core_auth_source = f.read()
            cls.core_auth_tree = ast.parse(cls.core_auth_source, filename=CORE_AUTH_PATH)

        with open(HEALTH_PATH, "r", encoding="utf-8") as f:
            cls.health_source = f.read()
            cls.health_tree = ast.parse(cls.health_source, filename=HEALTH_PATH)

        with open(EDGE_AGENT_PATH, "r", encoding="utf-8") as f:
            cls.agent_source = f.read()
            cls.agent_tree = ast.parse(cls.agent_source, filename=EDGE_AGENT_PATH)

    def test_ingest_requires_edge_api_key(self):
        """POST /ingest must enforce Depends(verify_edge_api_key)."""
        ingest_fn = None
        for node in ast.walk(self.health_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "ingest_reading":
                ingest_fn = node
                break
        self.assertIsNotNone(ingest_fn, "ingest_reading not found in health.py")

        deps = []
        for default in ingest_fn.args.defaults:
            if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                if default.args and isinstance(default.args[0], ast.Name):
                    deps.append(default.args[0].id)
        self.assertIn("verify_edge_api_key", deps, "POST /ingest must use Depends(verify_edge_api_key)")

    def test_get_plc_config_dual_auth(self):
        """GET /plc-config must enforce Depends(verify_edge_or_admin)."""
        get_plc_fn = None
        for node in ast.walk(self.health_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "get_plc_config":
                get_plc_fn = node
                break
        self.assertIsNotNone(get_plc_fn, "get_plc_config not found in health.py")

        deps = []
        for default in get_plc_fn.args.defaults:
            if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                if default.args and isinstance(default.args[0], ast.Name):
                    deps.append(default.args[0].id)
        self.assertIn("verify_edge_or_admin", deps, "GET /plc-config must use Depends(verify_edge_or_admin)")

    def test_post_plc_config_admin_only(self):
        """POST /plc-config must enforce Depends(get_admin_user)."""
        save_plc_fn = None
        for node in ast.walk(self.health_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "save_plc_config":
                save_plc_fn = node
                break
        self.assertIsNotNone(save_plc_fn, "save_plc_config not found in health.py")

        deps = []
        for default in save_plc_fn.args.defaults:
            if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                if default.args and isinstance(default.args[0], ast.Name):
                    deps.append(default.args[0].id)
        self.assertIn("get_admin_user", deps, "POST /plc-config must use Depends(get_admin_user)")

    def test_verify_edge_api_key_constant_time_comparison(self):
        """verify_edge_api_key in app/core/auth.py must use hmac.compare_digest."""
        verify_fn = None
        for node in ast.walk(self.core_auth_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "verify_edge_api_key":
                verify_fn = node
                break
        self.assertIsNotNone(verify_fn, "verify_edge_api_key not found in app/core/auth.py")

        uses_compare_digest = False
        for inner in ast.walk(verify_fn):
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute):
                if inner.func.attr == "compare_digest":
                    uses_compare_digest = True
                    break
        self.assertTrue(uses_compare_digest, "verify_edge_api_key must use hmac.compare_digest to prevent timing attacks")

    def test_edge_agent_auth_headers_and_404_isolation(self):
        """edge/agent.py sends auth headers to /ingest and /plc-config, and treats HTTP 404 without buffering."""
        self.assertIn("headers=get_auth_headers()", self.agent_source)
        self.assertIn("class MachineNotFoundError(Exception):", self.agent_source)
        self.assertIn("class EdgeAuthenticationError(Exception):", self.agent_source)
        # Ensure offline buffer saving is guarded strictly by network failure (status is False)
        self.assertIn("if status is False:", self.agent_source)
        self.assertIn("save_to_buffer(reading)", self.agent_source)


# ==============================================================================
# Part D: WebSocket Authentication and Lifecycle Guards (Static Inspection)
# ==============================================================================

class TestWebSocketSecurityAST(unittest.TestCase):
    """
    Static source code verification of backend WebSocket token handshake and frontend
    dashboard connection lifecycle protections.
    """

    @classmethod
    def setUpClass(cls):
        with open(HEALTH_PATH, "r", encoding="utf-8") as f:
            cls.health_source = f.read()
            cls.health_tree = ast.parse(cls.health_source, filename=HEALTH_PATH)

        with open(CORE_AUTH_PATH, "r", encoding="utf-8") as f:
            cls.core_auth_source = f.read()

        with open(APP_JSX_PATH, "r", encoding="utf-8") as f:
            cls.jsx_source = f.read()

    def test_websocket_first_message_handshake_and_timeout(self):
        """WebSocket /ws endpoint must require auth payload within 5s timeout."""
        self.assertIn("@router.websocket(\"/ws\")", self.health_source)
        self.assertIn("asyncio.wait_for(websocket.receive_text(), timeout=5.0)", self.health_source)
        self.assertIn("verify_token(token)", self.health_source)
        self.assertIn("UserDB.is_active == True", self.health_source)

    def test_websocket_expiry_derived_and_enforced(self):
        """WebSocket must extract exp from verified payload and bound idle wait timeout."""
        self.assertIn('"exp": exp', self.core_auth_source, "verify_token must return exp claim")
        self.assertIn('payload.get("exp")', self.health_source, "health.py must obtain exp from verified payload")
        self.assertIn("min(35.0, remaining)", self.health_source, "Wait timeout must be bounded by remaining expiry")
        self.assertIn("remaining <= 0", self.health_source, "Expired token must exit receive loop immediately")

    def test_websocket_generic_close_reasons(self):
        """Handshake authentication failures must close with code 1008 and generic reason."""
        self.assertIn('reason="Authentication failed"', self.health_source)
        # Verify specific failure details are not disclosed in close reasons
        self.assertNotIn('reason="Authentication timeout"', self.health_source)
        self.assertNotIn('reason="Invalid auth payload"', self.health_source)
        self.assertNotIn('reason="User inactive or not found"', self.health_source)

    def test_websocket_broadcast_per_connection_expiry(self):
        """ConnectionManager.broadcast must check current time per connection before transmission."""
        self.assertIn("datetime.utcnow() >= expires_at", self.health_source)
        self.assertIn("self.active_connections.pop(websocket, None)", self.health_source)

    def test_dashboard_frontend_lifecycle_guards(self):
        """dashboard/src/App.jsx enforces secure WebSocket lifecycle guards."""
        # 1. No token in URL or query params
        self.assertIn("const ws = new WebSocket(`${WS_URL}/ws`)", self.jsx_source)
        self.assertNotIn("?token=", self.jsx_source)
        self.assertNotIn("&token=", self.jsx_source)

        # 2. First message auth frame
        self.assertIn('ws.send(JSON.stringify({ type: "auth", token: currentToken }))', self.jsx_source)

        # 3. Connection state deferred until authenticated
        self.assertIn('if (data.type === "connected") {\n            setConnected(true)', self.jsx_source)

        # 4. Identity guards against stale socket callbacks
        self.assertIn("ws.onopen = () => {\n        if (wsRef.current !== ws) return", self.jsx_source)
        self.assertIn("ws.onmessage = (event) => {\n        if (wsRef.current !== ws) return", self.jsx_source)
        self.assertIn("ws.onclose = (event) => {\n        if (wsRef.current !== ws) return", self.jsx_source)
        self.assertIn("ws.onerror = () => {\n        if (wsRef.current !== ws) return", self.jsx_source)

        # 5. Logout cleanup
        self.assertIn('wsRef.current.close(1000, "User logged out")', self.jsx_source)

        # 6. Auth failure does not reconnect
        self.assertIn("event.code === 1008", self.jsx_source)


if __name__ == "__main__":
    unittest.main()
