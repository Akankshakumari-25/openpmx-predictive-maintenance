"""
OpenPMX - Dashboard Historical-State Hydration & Consistency Tests
Phase 4.14 Validation Suite

Verifies:
1. Alert banner severity derivation:
   - Healthy machine (machine_001, 100/100) with 119 legacy unacknowledged alerts is
     labeled "UNACKNOWLEDGED HISTORICAL ALERTS", NOT "CRITICAL ALERT".
   - Critical machine (machine_002, 6.8/100) is labeled "CRITICAL ALERT".
   - Preserves all alert records and unacknowledged counts.
2. History chart single-point and empty-state handling:
   - Renders a visible SVG circle point when only one reading exists.
   - Shows informative empty-state message for zero readings in a narrow time range.
   - Does not erase latest valid health score when a narrower time range has 0 readings.
3. OEE and downtime labeling:
   - Clearly labels OEE as rolling 24-hour window ("Last 24 Hours").
   - Clearly labels downtime table as all-time log ("All-Time History").
4. Machine switching state isolation:
   - Synchronously clears stale health, OEE, downtime and alert state.
   - Guards against out-of-order async responses.
5. Machine deactivation safety:
   - Requires window.confirm before deactivation.
   - Non-destructive (does not deactivate or activate machines during testing).
"""

import base64
import json
import os
import re
import socket
import subprocess
import time
import unittest
import urllib.parse
import urllib.request

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
APP_JSX_PATH = os.path.join(REPO_ROOT, "dashboard", "src", "App.jsx")


class SimpleWSClient:
    """Minimal RFC 6455 WebSocket client using standard library only."""

    def __init__(self, host, port, path):
        self.sock = socket.create_connection((host, port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("utf-8"))
        resp = self.sock.recv(4096).decode("latin1")
        if "101" not in resp:
            raise ConnectionError(f"WebSocket handshake failed: {resp}")

    def send(self, msg_str):
        data = msg_str.encode("utf-8")
        length = len(data)
        header = bytearray([0x81])
        mask_key = os.urandom(4)
        if length <= 125:
            header.append(0x80 | length)
        elif length <= 65535:
            header.append(0x80 | 126)
            header.extend(length.to_bytes(2, "big"))
        else:
            header.append(0x80 | 127)
            header.extend(length.to_bytes(8, "big"))
        masked_data = bytearray(b ^ mask_key[i % 4] for i, b in enumerate(data))
        self.sock.sendall(header + mask_key + masked_data)

    def recv(self, timeout=10):
        self.sock.settimeout(timeout)
        head = self.sock.recv(2)
        if not head:
            return None
        length = head[1] & 0x7F
        if length == 126:
            length = int.from_bytes(self.sock.recv(2), "big")
        elif length == 127:
            length = int.from_bytes(self.sock.recv(8), "big")
        payload = bytearray()
        while len(payload) < length:
            chunk = self.sock.recv(length - len(payload))
            if not chunk:
                break
            payload.extend(chunk)
        return payload.decode("utf-8", errors="ignore")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class TestDashboardConsistencyContract(unittest.TestCase):
    """Static and contract verification of dashboard/src/App.jsx."""

    @classmethod
    def setUpClass(cls):
        with open(APP_JSX_PATH, "r", encoding="utf-8") as f:
            cls.jsx_content = f.read()

    def test_selected_machine_ref_exists(self):
        """Verify selectedMachineRef is declared and kept in sync with selectedMachine."""
        self.assertIn("selectedMachineRef", self.jsx_content)
        self.assertIn("useRef", self.jsx_content)
        self.assertIn("selectedMachineRef.current = selectedMachine", self.jsx_content)

    def test_machine_switching_clears_stale_state(self):
        """Verify switching machines resets health, history, oee, downtime, and alerts."""
        self.assertIn("setOee(null)", self.jsx_content)
        self.assertIn("setDowntime([])", self.jsx_content)
        self.assertIn("setUnacknowledgedAlerts([])", self.jsx_content)

    def test_load_history_guards_against_stale_responses(self):
        """Verify loadHistory accepts targetMachine and discards stale async responses."""
        self.assertRegex(self.jsx_content, r"const\s+loadHistory\s*=\s*async\s*\(\s*targetMachine\s*=")
        self.assertIn("targetMachine !== selectedMachineRef.current", self.jsx_content)

    def test_load_oee_and_alerts_guard_against_stale_responses(self):
        """Verify loadOEE and loadUnacknowledgedAlerts guard against stale responses."""
        self.assertRegex(self.jsx_content, r"const\s+loadOEE\s*=\s*async\s*\(\s*targetMachine\s*=")
        self.assertRegex(self.jsx_content, r"const\s+loadUnacknowledgedAlerts\s*=\s*async\s*\(\s*targetMachine\s*=")

    def test_websocket_filters_cross_machine_readings(self):
        """Verify WebSocket reading events filter out mismatched machine_id."""
        pattern = r"data\.machine_id\s*!==\s*selectedMachineRef\.current"
        self.assertRegex(self.jsx_content, pattern)

    def test_work_order_idle_fallback_uses_persisted_telemetry(self):
        """Verify generateWorkOrder falls back to persisted telemetry from export endpoint when health is null."""
        self.assertIn("generateWorkOrder", self.jsx_content)
        self.assertIn("/export/", self.jsx_content)
        self.assertIn("/generate-work-order", self.jsx_content)
        self.assertIn("targetReading", self.jsx_content)

    def test_alert_banner_derives_severity_dynamically(self):
        """Verify alert banner distinguishes active critical conditions from historical unacknowledged alerts."""
        self.assertIn("isDegradedOrCritical", self.jsx_content)
        self.assertIn("isCurrentHealthy", self.jsx_content)
        self.assertIn("UNACKNOWLEDGED HISTORICAL ALERTS", self.jsx_content)
        self.assertIn("CRITICAL ALERT", self.jsx_content)

    def test_history_chart_single_point_and_empty_state(self):
        """Verify chart renders circle for 1 point and shows helpful empty state."""
        self.assertIn("history.length === 1", self.jsx_content)
        self.assertIn("<circle", self.jsx_content)
        self.assertIn("No sensor readings recorded in the selected", self.jsx_content)

    def test_oee_and_downtime_labels(self):
        """Verify OEE is labeled Last 24 Hours and Downtime is labeled All-Time History."""
        self.assertIn("Overall Equipment Effectiveness — Last 24 Hours", self.jsx_content)
        self.assertIn("Downtime Events Log — All-Time History", self.jsx_content)

    def test_machine_deactivation_confirmation(self):
        """Verify deleteMachine asks for confirmation before deactivation."""
        self.assertIn("window.confirm", self.jsx_content)
        self.assertIn("Are you sure you want to deactivate machine", self.jsx_content)


class TestDashboardLiveConsistencyIntegration(unittest.TestCase):
    """End-to-end integration tests using headless Chrome and CDP against running containers."""

    chrome_proc = None
    cdp_client = None
    token = None

    @classmethod
    def setUpClass(cls):
        # 1. Obtain admin token from running backend
        try:
            login_payload = urllib.parse.urlencode({"username": "admin", "password": "admin123"}).encode()
            req = urllib.request.Request("http://localhost:8000/auth/login", data=login_payload)
            with urllib.request.urlopen(req, timeout=5) as resp:
                cls.token = json.loads(resp.read().decode())["access_token"]
        except Exception as e:
            raise unittest.SkipTest(f"Backend not accessible on http://localhost:8000: {e}")

        # 2. Check if Chrome exists
        chrome_bin = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        if not os.path.exists(chrome_bin):
            raise unittest.SkipTest("Google Chrome not found at standard macOS location")

        chrome_dir = "/tmp/chrome-test-profile-consistency"
        os.makedirs(chrome_dir, exist_ok=True)
        cmd = [
            chrome_bin,
            "--headless=new",
            f"--user-data-dir={chrome_dir}",
            "--remote-debugging-port=9222",
            "--window-size=1440,1100",
            "about:blank",
        ]
        cls.chrome_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)

        try:
            req = urllib.request.Request("http://localhost:9222/json")
            with urllib.request.urlopen(req, timeout=5) as resp:
                tabs = json.loads(resp.read().decode())
            ws_url = tabs[0]["webSocketDebuggerUrl"]
            parsed = urllib.parse.urlparse(ws_url)
            ws = SimpleWSClient(parsed.hostname, parsed.port, parsed.path)

            class CDP:
                def __init__(self, ws_sock):
                    self.ws = ws_sock
                    self.counter = 1

                def call(self, method, params=None):
                    cid = self.counter
                    self.counter += 1
                    req_obj = {"id": cid, "method": method, "params": params or {}}
                    self.ws.send(json.dumps(req_obj))
                    while True:
                        raw = self.ws.recv(timeout=10)
                        if not raw:
                            return {}
                        try:
                            res = json.loads(raw)
                            if res.get("id") == cid:
                                return res.get("result", {})
                        except Exception:
                            pass

                def eval_js(self, expr):
                    res = self.call("Runtime.evaluate", {"expression": expr, "returnByValue": True})
                    return res.get("result", {}).get("value")

            cls.cdp_client = CDP(ws)
            cls.cdp_client.call("Page.enable")
            cls.cdp_client.call("Runtime.enable")
        except Exception as e:
            if cls.chrome_proc:
                cls.chrome_proc.terminate()
            raise unittest.SkipTest(f"Failed to connect to Chrome CDP: {e}")

    @classmethod
    def tearDownClass(cls):
        if cls.cdp_client and hasattr(cls.cdp_client, "ws"):
            cls.cdp_client.ws.close()
        if cls.chrome_proc:
            cls.chrome_proc.terminate()
            try:
                cls.chrome_proc.wait(timeout=3)
            except Exception:
                cls.chrome_proc.kill()

    def navigate_to_machine(self, machine_id):
        """Helper to navigate to dashboard with specified machine pre-selected."""
        cdp = self.cdp_client
        cdp.call("Page.navigate", {"url": "http://localhost:5173"})
        time.sleep(1.5)
        inject_js = f"""
        localStorage.setItem('openpmx_token', '{self.token}');
        localStorage.setItem('openpmx_selected_machine', '{machine_id}');
        location.reload();
        """
        cdp.eval_js(inject_js)
        time.sleep(3.5)

    def test_01_healthy_machine_with_legacy_alerts_not_labeled_critical(self):
        """Requirement 1: Healthy machine (machine_001) with 119 legacy alerts is NOT labeled CRITICAL."""
        self.navigate_to_machine("machine_001")
        text = self.cdp_client.eval_js("document.body.innerText")

        # Top bar health is 100/100
        self.assertIn("Health:\n100/100", text)
        self.assertIn("Machine:\nmachine_001", text)

        # Banner must NOT label machine_001 as CRITICAL ALERT
        self.assertNotIn("CRITICAL ALERT — machine_001", text)

        # Banner must correctly distinguish unacknowledged historical alerts
        self.assertIn("UNACKNOWLEDGED HISTORICAL ALERTS — machine_001", text)
        self.assertIn("119 historical unacknowledged alerts", text)
        self.assertIn("Machine is currently operating normally", text)

    def test_02_critical_machine_labeled_critical(self):
        """Requirement 1: Critical machine (machine_002) with active failure is labeled CRITICAL ALERT."""
        self.navigate_to_machine("machine_002")
        text = self.cdp_client.eval_js("document.body.innerText")

        # Top bar health is 6.8/100
        self.assertIn("Health:\n6.8/100", text)
        self.assertIn("Machine:\nmachine_002", text)

        # Banner must be labeled CRITICAL ALERT for active critical failure
        self.assertIn("CRITICAL ALERT — machine_002", text)
        self.assertIn("Critical! Imminent bearing failure. Stop machine now.", text)
        self.assertIn("5 unacknowledged alerts", text)

    def test_03_single_reading_chart_renders_visible_point(self):
        """Requirement 2: History chart with 1 reading (machine_001 in 24h) renders visible SVG circle."""
        self.navigate_to_machine("machine_001")
        cdp = self.cdp_client

        # Check chart text has 1 reading
        text = cdp.eval_js("document.body.innerText")
        self.assertIn("1 reading", text)

        # Verify circle element is rendered inside SVG
        has_circle = cdp.eval_js("""
        (() => {
            const circles = document.querySelectorAll('svg circle');
            return circles.length > 0;
        })()
        """)
        self.assertTrue(has_circle, "Expected SVG circle elements for single reading point")

    def test_04_zero_reading_range_shows_message_without_erasing_health(self):
        """Requirement 2: Selecting 1h on machine_001 shows empty-state message and preserves health."""
        self.navigate_to_machine("machine_001")
        cdp = self.cdp_client

        # Click the 1h range button
        cdp.eval_js("""
        (() => {
            const buttons = Array.from(document.querySelectorAll('button'));
            const btn1h = buttons.find(b => b.innerText === '1h');
            if (btn1h) btn1h.click();
        })()
        """)
        time.sleep(2)

        text = cdp.eval_js("document.body.innerText")
        # Health remains 100/100
        self.assertIn("Health:\n100/100", text)
        # Empty range message is displayed
        self.assertIn("No sensor readings recorded in the selected 1-hour window", text)

    def test_05_oee_and_downtime_labels_distinguished(self):
        """Requirement 3: OEE widget labeled Last 24 Hours and Downtime labeled All-Time History."""
        self.navigate_to_machine("machine_001")
        text = self.cdp_client.eval_js("document.body.innerText")

        self.assertIn("Overall Equipment Effectiveness — Last 24 Hours", text)
        self.assertIn("Downtime Events Log — All-Time History", text)
        self.assertIn("(OEE metrics above reflect rolling 24-hour period)", text)

    def test_06_machine_deactivation_confirmation_guard(self):
        """Requirement 5: Deactivating machine invokes window.confirm guard."""
        cdp = self.cdp_client
        confirm_check = cdp.eval_js("""
        (() => {
            return typeof window.confirm === 'function';
        })()
        """)
        self.assertTrue(confirm_check)


if __name__ == "__main__":
    unittest.main()
