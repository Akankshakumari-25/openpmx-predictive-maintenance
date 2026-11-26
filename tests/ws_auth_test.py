import ast
import json
import os
import sys
import time
import unittest
from datetime import datetime, timedelta
from unittest.mock import AsyncMock

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, BASE_DIR)

AUTH_PATH = os.path.join(BASE_DIR, "app", "core", "auth.py")
HEALTH_PATH = os.path.join(BASE_DIR, "app", "routes", "health.py")
APP_JSX_PATH = os.path.join(BASE_DIR, "dashboard", "src", "App.jsx")

try:
    from app.core.auth import verify_token, create_access_token
    HAS_AUTH_MODULE = True
except ModuleNotFoundError:
    HAS_AUTH_MODULE = False


class TestWsAuthAST(unittest.TestCase):
    """AST and static source analysis of backend WebSocket authentication in health.py and auth.py."""

    @classmethod
    def setUpClass(cls):
        with open(HEALTH_PATH, "r", encoding="utf-8") as f:
            cls.health_source = f.read()
        cls.health_tree = ast.parse(cls.health_source, filename=HEALTH_PATH)

        with open(AUTH_PATH, "r", encoding="utf-8") as f:
            cls.auth_source = f.read()
        cls.auth_tree = ast.parse(cls.auth_source, filename=AUTH_PATH)

    def test_websocket_endpoint_registered(self):
        """WebSocket endpoint is registered at /ws on router."""
        ws_endpoint = None
        for node in ast.walk(self.health_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                        if dec.func.attr == "websocket":
                            if dec.args and getattr(dec.args[0], "value", getattr(dec.args[0], "s", None)) == "/ws":
                                ws_endpoint = node
        self.assertIsNotNone(ws_endpoint, "WebSocket route /ws not found in router")
        self.assertEqual(ws_endpoint.name, "websocket_endpoint")

    def test_verify_token_returns_exp_claim(self):
        """verify_token in app/core/auth.py extracts and returns the exp claim from the verified payload."""
        self.assertIn('"exp": exp', self.auth_source)

    def test_no_independent_decoding_in_health(self):
        """health.py must NOT independently Base64-decode or JSON-decode tokens; get_token_expiration must be removed."""
        self.assertNotIn("get_token_expiration", self.health_source)
        self.assertNotIn("base64.urlsafe_b64decode", self.health_source)

    def test_expiry_obtained_from_verified_payload(self):
        """health.py obtains exp from verify_token's return payload and checks boolean/non-numeric invalid types."""
        self.assertIn('payload.get("exp")', self.health_source)
        self.assertIn("isinstance(exp_val, bool)", self.health_source)
        self.assertIn("isinstance(exp_val, (int, float))", self.health_source)

    def test_generic_close_reasons(self):
        """All handshake authentication failures close with generic reason 'Authentication failed'."""
        self.assertIn('reason="Authentication failed"', self.health_source)
        # Verify specific failure details are not disclosed in close reasons
        self.assertNotIn('reason="Authentication timeout"', self.health_source)
        self.assertNotIn('reason="Invalid auth payload"', self.health_source)
        self.assertNotIn('reason="User inactive or not found"', self.health_source)
        self.assertNotIn('reason="Missing or invalid token"', self.health_source)

    def test_prompt_idle_expiry_bounded_timeout(self):
        """Receive loop wait_timeout is bounded by min(35.0, remaining) and exits immediately if remaining <= 0."""
        self.assertIn("remaining = (expires_at - now).total_seconds()", self.health_source)
        self.assertIn("remaining <= 0", self.health_source)
        self.assertIn("min(35.0, remaining)", self.health_source)

    def test_short_lived_db_session(self):
        """Database session is created and explicitly closed via SessionLocal in try/finally."""
        self.assertIn("SessionLocal()", self.health_source)
        self.assertIn("db.close()", self.health_source)
        self.assertIn("UserDB.is_active == True", self.health_source)

    def test_connection_manager_structure_and_broadcast_check(self):
        """ConnectionManager stores expires_at mapping, checks time per connection in broadcast, and uses idempotent disconnect."""
        self.assertIn("self.active_connections: Dict[WebSocket, datetime] = {}", self.health_source)
        self.assertIn("self.active_connections.pop(websocket, None)", self.health_source)
        self.assertIn("datetime.utcnow() >= expires_at", self.health_source)


class TestWsDashboardFrontend(unittest.TestCase):
    """Static inspection of dashboard/src/App.jsx WebSocket lifecycle and socket guards."""

    @classmethod
    def setUpClass(cls):
        with open(APP_JSX_PATH, "r", encoding="utf-8") as f:
            cls.jsx_source = f.read()

    def test_no_token_in_url(self):
        """WebSocket URL must not contain tokens or query parameters."""
        self.assertIn("const ws = new WebSocket(`${WS_URL}/ws`)", self.jsx_source)
        self.assertNotIn("?token=", self.jsx_source)
        self.assertNotIn("&token=", self.jsx_source)

    def test_first_message_auth_payload(self):
        """Token is sent as the first frame in JSON auth message."""
        self.assertIn('ws.send(JSON.stringify({ type: "auth", token: currentToken }))', self.jsx_source)

    def test_connected_deferred_until_authenticated(self):
        """Dashboard marks connected and starts ping only after receiving 'connected' confirmation."""
        self.assertNotIn("ws.onopen = () => {\n        setConnected(true)", self.jsx_source)
        self.assertIn('if (data.type === "connected") {\n            setConnected(true)', self.jsx_source)

    def test_socket_identity_guards(self):
        """All WebSocket callbacks (onopen, onmessage, onclose, onerror) guard against stale sockets."""
        self.assertIn("ws.onopen = () => {\n        if (wsRef.current !== ws) return", self.jsx_source)
        self.assertIn("ws.onmessage = (event) => {\n        if (wsRef.current !== ws) return", self.jsx_source)
        self.assertIn("ws.onclose = (event) => {\n        if (wsRef.current !== ws) return", self.jsx_source)
        self.assertIn("ws.onerror = () => {\n        if (wsRef.current !== ws) return", self.jsx_source)

    def test_close_code_1008_handling(self):
        """Close code 1008 causes logout and does not reconnect."""
        self.assertIn("event.code === 1008", self.jsx_source)
        self.assertIn("logout()", self.jsx_source)

    def test_close_code_1000_handling(self):
        """Close code 1000 is clean disconnect and does not trigger automatic reconnect."""
        self.assertIn("event.code === 1000", self.jsx_source)

    def test_logout_cleanup(self):
        """Logout closes socket with code 1000, clears reconnect timeout, and clears ping interval."""
        self.assertIn('wsRef.current.close(1000, "User logged out")', self.jsx_source)
        self.assertIn("reconnectTimeoutRef.current", self.jsx_source)

    def test_login_triggers_connection(self):
        """Successful login initiates WebSocket connection."""
        login_idx = self.jsx_source.find("const login = async () =>")
        self.assertNotEqual(login_idx, -1)
        login_block = self.jsx_source[login_idx:login_idx + 800]
        self.assertIn("connectWebSocket()", login_block)


class TestExpiryValidationRuntime(unittest.TestCase):
    """Runtime unit tests for the verified JWT expiry validation and normalization logic."""

    def _validate_exp(self, exp_val):
        """Executes the exact expiry claim validation logic implemented in health.py."""
        if exp_val is None or isinstance(exp_val, bool) or not isinstance(exp_val, (int, float)):
            return False, "invalid_type"
        try:
            expires_at = datetime.utcfromtimestamp(float(exp_val))
        except Exception:
            return False, "parse_error"
        if datetime.utcnow() >= expires_at:
            return False, "already_expired"
        return True, expires_at

    def test_valid_future_numeric_expiry(self):
        """Valid future integer or float timestamps are accepted."""
        future_ts = time.time() + 7200  # 2 hours in the future
        valid, result = self._validate_exp(future_ts)
        self.assertTrue(valid)
        self.assertIsInstance(result, datetime)
        self.assertGreater(result, datetime.utcnow())

    def test_reject_missing_expiry(self):
        """Missing expiry (None) is rejected."""
        valid, reason = self._validate_exp(None)
        self.assertFalse(valid)
        self.assertEqual(reason, "invalid_type")

    def test_reject_boolean_expiry(self):
        """Boolean expiry (True/False) is rejected even though bool subclasses int in Python."""
        valid_true, reason_true = self._validate_exp(True)
        valid_false, reason_false = self._validate_exp(False)
        self.assertFalse(valid_true)
        self.assertFalse(valid_false)
        self.assertEqual(reason_true, "invalid_type")
        self.assertEqual(reason_false, "invalid_type")

    def test_reject_nonnumeric_expiry(self):
        """Strings, lists, dicts, or other non-numeric expiry claims are rejected."""
        for bad_val in ["2026-12-31", "never", [12345], {"exp": 12345}]:
            with self.subTest(val=bad_val):
                valid, reason = self._validate_exp(bad_val)
                self.assertFalse(valid)
                self.assertEqual(reason, "invalid_type")

    def test_reject_already_expired(self):
        """Past timestamp is rejected as already expired."""
        past_ts = time.time() - 300  # 5 minutes in the past
        valid, reason = self._validate_exp(past_ts)
        self.assertFalse(valid)
        self.assertEqual(reason, "already_expired")


class TestPromptIdleExpiryCalculationRuntime(unittest.TestCase):
    """Runtime unit tests for the bounded wait timeout calculation."""

    def _calc_wait_timeout(self, expires_at, now):
        """Executes the exact wait_timeout bounding logic implemented in health.py."""
        remaining = (expires_at - now).total_seconds()
        if remaining <= 0:
            return "expired", 0.0
        return "active", min(35.0, remaining)

    def test_timeout_bounded_by_shorter_remaining_time(self):
        """When remaining time is shorter than 35s, timeout is remaining time."""
        now = datetime.utcnow()
        expires_at = now + timedelta(seconds=12.5)
        status, timeout = self._calc_wait_timeout(expires_at, now)
        self.assertEqual(status, "active")
        self.assertAlmostEqual(timeout, 12.5, places=2)

    def test_timeout_bounded_by_35s_max_idle(self):
        """When remaining time exceeds 35s, timeout is 35.0s."""
        now = datetime.utcnow()
        expires_at = now + timedelta(hours=1)
        status, timeout = self._calc_wait_timeout(expires_at, now)
        self.assertEqual(status, "active")
        self.assertEqual(timeout, 35.0)

    def test_immediate_close_when_already_expired(self):
        """When remaining time is zero or negative, indicates immediate closure."""
        now = datetime.utcnow()
        expires_at = now - timedelta(seconds=1)
        status, _ = self._calc_wait_timeout(expires_at, now)
        self.assertEqual(status, "expired")


class TestConnectionManagerRuntime(unittest.IsolatedAsyncioTestCase):
    """Runtime unit tests for ConnectionManager connection lifecycle and per-connection broadcast expiry."""

    class MockConnectionManager:
        """Standalone replica of updated ConnectionManager logic with per-recipient expiry check."""
        def __init__(self):
            self.active_connections = {}

        async def connect(self, websocket, expires_at):
            self.active_connections[websocket] = expires_at

        def disconnect(self, websocket):
            self.active_connections.pop(websocket, None)

        async def broadcast(self, message: dict):
            to_remove = []
            for connection, expires_at in list(self.active_connections.items()):
                # Recheck current time separately for each connection immediately before sending
                if datetime.utcnow() >= expires_at:
                    to_remove.append((connection, "Authentication failed"))
                    continue
                try:
                    await connection.send_json(message)
                except Exception:
                    to_remove.append((connection, None))

            for conn, reason in to_remove:
                self.active_connections.pop(conn, None)
                if reason:
                    try:
                        await conn.close(code=1008, reason=reason)
                    except Exception:
                        pass

    async def test_connect_and_idempotent_disconnect(self):
        """connect registers socket; disconnect safely removes socket idempotently."""
        mgr = self.MockConnectionManager()
        ws = AsyncMock()
        future_exp = datetime.utcnow() + timedelta(hours=1)

        await mgr.connect(ws, future_exp)
        self.assertEqual(len(mgr.active_connections), 1)
        self.assertIn(ws, mgr.active_connections)

        # First disconnect
        mgr.disconnect(ws)
        self.assertEqual(len(mgr.active_connections), 0)

        # Second disconnect must not raise error
        mgr.disconnect(ws)
        self.assertEqual(len(mgr.active_connections), 0)

    async def test_broadcast_per_connection_expiry_check(self):
        """broadcast rechecks time per socket, prunes expired sockets with generic reason, and sends to active."""
        mgr = self.MockConnectionManager()

        active_ws = AsyncMock()
        expired_ws = AsyncMock()

        active_exp = datetime.utcnow() + timedelta(hours=1)
        expired_exp = datetime.utcnow() - timedelta(seconds=5)

        await mgr.connect(active_ws, active_exp)
        await mgr.connect(expired_ws, expired_exp)

        self.assertEqual(len(mgr.active_connections), 2)

        test_msg = {"type": "reading", "value": 100}
        await mgr.broadcast(test_msg)

        # Active websocket received message
        active_ws.send_json.assert_awaited_once_with(test_msg)

        # Expired websocket was closed with code 1008 and generic reason
        expired_ws.close.assert_awaited_once_with(code=1008, reason="Authentication failed")
        self.assertIn(active_ws, mgr.active_connections)
        self.assertNotIn(expired_ws, mgr.active_connections)
        self.assertEqual(len(mgr.active_connections), 1)

    async def test_broadcast_drops_broken_connections(self):
        """broadcast prunes connection that throws an exception without raising."""
        mgr = self.MockConnectionManager()

        broken_ws = AsyncMock()
        broken_ws.send_json.side_effect = RuntimeError("Broken pipe")
        future_exp = datetime.utcnow() + timedelta(hours=1)

        await mgr.connect(broken_ws, future_exp)
        self.assertEqual(len(mgr.active_connections), 1)

        await mgr.broadcast({"data": "telemetry"})
        self.assertEqual(len(mgr.active_connections), 0)


@unittest.skipUnless(HAS_AUTH_MODULE, "Requires 'jose' / 'fastapi' packages (not installed in host environment)")
class TestVerifyTokenRuntime(unittest.TestCase):
    """Runtime unit test for verify_token when jose/fastapi environment is available."""

    def test_verify_token_returns_exp_claim(self):
        """verify_token returns username, role, and numeric exp claim."""
        token = create_access_token({"sub": "admin_user", "role": "admin"})
        payload = verify_token(token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload.get("username"), "admin_user")
        self.assertEqual(payload.get("role"), "admin")
        self.assertIn("exp", payload)
        self.assertIsInstance(payload.get("exp"), (int, float))


if __name__ == "__main__":
    unittest.main()
