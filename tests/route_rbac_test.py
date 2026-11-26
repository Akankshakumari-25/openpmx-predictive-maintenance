import ast
import os
import py_compile
import unittest

HEALTH_ROUTES_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "routes", "health.py")
HEALTH_ROUTES_PATH = os.path.abspath(HEALTH_ROUTES_PATH)


class TestRouteRBAC(unittest.TestCase):
    """Static AST and authorization policy verification for health routes."""

    @classmethod
    def setUpClass(cls):
        # Verify syntax compilation
        py_compile.compile(HEALTH_ROUTES_PATH, doraise=True)

        with open(HEALTH_ROUTES_PATH, "r", encoding="utf-8") as f:
            cls.tree = ast.parse(f.read(), filename=HEALTH_ROUTES_PATH)

        cls.routes = {}
        for node in ast.walk(cls.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
                        if isinstance(decorator.func.value, ast.Name) and decorator.func.value.id == "router":
                            method = decorator.func.attr.upper()
                            if decorator.args:
                                path_arg = decorator.args[0]
                                if isinstance(path_arg, ast.Constant):
                                    path = path_arg.value
                                elif isinstance(path_arg, ast.Str):
                                    path = path_arg.s
                                else:
                                    path = None

                                # Extract auth dependency
                                dep_name = None
                                for default in node.args.defaults:
                                    if isinstance(default, ast.Call) and getattr(default.func, "id", None) == "Depends":
                                        if default.args and isinstance(default.args[0], ast.Name):
                                            dep_arg = default.args[0].id
                                            if dep_arg != "get_db":
                                                dep_name = dep_arg
                                        elif not default.args:
                                            dep_name = "Depends()"
                                        else:
                                            dep_name = "unknown_dep"
                                cls.routes[(method, path)] = {
                                    "fn": node.name,
                                    "dep": dep_name,
                                    "node": node
                                }

    def test_public_routes(self):
        """Public routes must remain unauthenticated."""
        public_endpoints = [
            ("GET", "/"),
            ("GET", "/health"),
            ("GET", "/version"),
        ]
        for ep in public_endpoints:
            with self.subTest(endpoint=ep):
                self.assertIn(ep, self.routes, f"Endpoint {ep} missing in router")
                self.assertIsNone(self.routes[ep]["dep"], f"Public endpoint {ep} must not require auth")

    def test_edge_and_websocket_routes(self):
        """Edge ingestion, PLC config, and WebSocket routes must have positive authentication guards."""
        # POST /ingest must use verify_edge_api_key (Step 2D)
        self.assertIn(("POST", "/ingest"), self.routes, "POST /ingest missing in router")
        self.assertEqual(
            self.routes[("POST", "/ingest")]["dep"],
            "verify_edge_api_key",
            "POST /ingest must use Depends(verify_edge_api_key)"
        )

        # POST /heartbeat must use verify_edge_api_key (Step 4B.4 Phase 2C)
        self.assertIn(("POST", "/heartbeat"), self.routes, "POST /heartbeat missing in router")
        self.assertEqual(
            self.routes[("POST", "/heartbeat")]["dep"],
            "verify_edge_api_key",
            "POST /heartbeat must use Depends(verify_edge_api_key)"
        )

        # GET /plc-config must use verify_edge_or_admin (Step 2D)
        self.assertIn(("GET", "/plc-config"), self.routes, "GET /plc-config missing in router")
        self.assertEqual(
            self.routes[("GET", "/plc-config")]["dep"],
            "verify_edge_or_admin",
            "GET /plc-config must use Depends(verify_edge_or_admin)"
        )

        # POST /plc-config must use get_admin_user (Step 2D/2C)
        self.assertIn(("POST", "/plc-config"), self.routes, "POST /plc-config missing in router")
        self.assertEqual(
            self.routes[("POST", "/plc-config")]["dep"],
            "get_admin_user",
            "POST /plc-config must use Depends(get_admin_user)"
        )

        # WEBSOCKET /ws must perform in-band first-message authentication handshake (Step 2E)
        self.assertIn(("WEBSOCKET", "/ws"), self.routes, "WEBSOCKET /ws missing in router")
        ws_node = self.routes[("WEBSOCKET", "/ws")]["node"]
        ws_source = ast.unparse(ws_node)
        self.assertIn("verify_token", ws_source, "WebSocket /ws must call verify_token for authentication")
        self.assertIn("1008", ws_source, "WebSocket /ws must close with 1008 on auth failure")
        self.assertIn("Authentication failed", ws_source, "WebSocket /ws must close with generic failure reason")

    def test_authenticated_user_routes(self):
        """Routes accessible to any authenticated user (Viewer, Technician, Admin)."""
        current_user_endpoints = [
            ("GET", "/history/{machine_id}"),
            ("GET", "/alerts/{machine_id}"),
            ("POST", "/predict"),
            ("GET", "/downtime/{machine_id}"),
            ("GET", "/oee/{machine_id}"),
            ("GET", "/config"),
            ("GET", "/machines"),
            ("GET", "/check-updates"),
            ("POST", "/generate-monthly-report"),
            ("GET", "/alerts/{machine_id}/unacknowledged"),
            ("GET", "/thresholds"),
            ("GET", "/notes/{machine_id}"),
            ("GET", "/export/{machine_id}"),
        ]
        for ep in current_user_endpoints:
            with self.subTest(endpoint=ep):
                self.assertIn(ep, self.routes, f"Endpoint {ep} missing in router")
                self.assertEqual(
                    self.routes[ep]["dep"],
                    "get_current_user",
                    f"Endpoint {ep} should use Depends(get_current_user)"
                )

    def test_technician_or_admin_routes(self):
        """Operational modification routes restricted to Technician or Admin."""
        tech_endpoints = [
            ("POST", "/generate-work-order"),
            ("POST", "/alerts/{alert_id}/acknowledge"),
            ("POST", "/notes/{machine_id}"),
        ]
        for ep in tech_endpoints:
            with self.subTest(endpoint=ep):
                self.assertIn(ep, self.routes, f"Endpoint {ep} missing in router")
                self.assertEqual(
                    self.routes[ep]["dep"],
                    "get_technician_or_admin",
                    f"Endpoint {ep} should use Depends(get_technician_or_admin)"
                )

    def test_admin_only_routes(self):
        """Sensitive, configuration, training, or deletion endpoints restricted to Admin."""
        admin_endpoints = [
            ("POST", "/train"),
            ("POST", "/upload-csv"),
            ("POST", "/configure-alerts"),
            ("GET", "/configure-alerts"),
            ("POST", "/test-alert"),
            ("POST", "/cleanup-database"),
            ("GET", "/database-stats"),
            ("POST", "/machines"),
            ("DELETE", "/machines/{machine_id}"),
            ("POST", "/plc-config"),
            ("POST", "/browse-plc-tags"),
            ("POST", "/thresholds"),
            ("DELETE", "/notes/{note_id}"),
        ]
        for ep in admin_endpoints:
            with self.subTest(endpoint=ep):
                self.assertIn(ep, self.routes, f"Endpoint {ep} missing in router")
                self.assertEqual(
                    self.routes[ep]["dep"],
                    "get_admin_user",
                    f"Endpoint {ep} should use Depends(get_admin_user)"
                )

    def test_test_alert_error_handling(self):
        """POST /test-alert must handle email failure with 503 and unexpected exceptions with 500."""
        test_alert_fn = None
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "test_alert":
                test_alert_fn = node
                break
        self.assertIsNotNone(test_alert_fn, "Function test_alert not found")

        # Verify that HTTPException is raised inside test_alert_email
        raised_status_codes = []
        for inner in ast.walk(test_alert_fn):
            if isinstance(inner, ast.Raise) and isinstance(inner.exc, ast.Call):
                for keyword in inner.exc.keywords:
                    if keyword.arg == "status_code":
                        if isinstance(keyword.value, ast.Constant):
                            raised_status_codes.append(keyword.value.value)
                        elif isinstance(keyword.value, ast.Attribute) and keyword.value.attr == "HTTP_503_SERVICE_UNAVAILABLE":
                            raised_status_codes.append(503)
                        elif isinstance(keyword.value, ast.Attribute) and keyword.value.attr == "HTTP_500_INTERNAL_SERVER_ERROR":
                            raised_status_codes.append(500)

        self.assertIn(503, raised_status_codes, "test_alert_email must raise 503 on email delivery failure")
        self.assertIn(500, raised_status_codes, "test_alert_email must raise 500 on unexpected exception")


if __name__ == "__main__":
    unittest.main()
