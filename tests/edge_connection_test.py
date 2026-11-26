"""
OpenPMX Edge Agent Connection & Resilience Tests — Step 4B.4 Phase 2B
Validates:
1. Modbus connection reuse across cycles.
2. Modbus reconnection on stale socket / disconnect.
3. Modbus clean recovery and socket closure on communication errors.
4. Allen-Bradley driver reuse across cycles.
5. Allen-Bradley reconnection on CIP disconnect / error.
6. OPC-UA session reuse across cycles.
7. OPC-UA reconnection and session teardown on error.
8. Clean closure of all active resources via close_all_plc_connections().
9. Endpoint/config change invalidates old connections and opens new ones.
10. Bounded protocol timeouts (bounded between 1.0s and 30.0s).
11. Bounded exponential backoff calculation with jitter.
12. Hardware failure triggers backoff window and avoids polling during outages.
13. Successful read resets backoff counter and timer.
14. Simulation mode never incurs reconnection backoff.
15. Backend HTTP 5xx returns False (buffered for retry).
16. Backend HTTP 400/422 returns None (permanent client error, not buffered).
17. Backend ConnectionError and Timeout return False (buffered for retry).
18. Buffer flush is chunked (FLUSH_CHUNK_SIZE) and rate-limited with pacing.
19. Buffer flush stops on 5xx/network errors and preserves unsent items.
20. Buffer flush prunes unprocessable 422 records so the buffer does not stall forever.
"""

import unittest
from unittest.mock import MagicMock, patch, call
import sys
import os
import tempfile
import shutil
import time

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EDGE_DIR = os.path.join(REPO_ROOT, "edge")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if EDGE_DIR not in sys.path:
    sys.path.insert(0, EDGE_DIR)

os.environ.setdefault("OPENPMX_EDGE_API_KEY", "test_edge_key_for_testing_12345")

# Mock dependencies if not on host
if "requests" not in sys.modules:
    mock_requests = MagicMock()
    mock_requests.exceptions = MagicMock()
    mock_requests.exceptions.ConnectionError = type("ConnectionError", (Exception,), {})
    mock_requests.exceptions.Timeout = type("Timeout", (Exception,), {})
    sys.modules["requests"] = mock_requests
import requests

if "pymodbus" not in sys.modules:
    sys.modules["pymodbus"] = MagicMock()
    sys.modules["pymodbus.client"] = MagicMock()

if "pycomm3" not in sys.modules:
    sys.modules["pycomm3"] = MagicMock()

if "asyncua" not in sys.modules:
    sys.modules["asyncua"] = MagicMock()
    sys.modules["asyncua.sync"] = MagicMock()

import edge.agent as edge_agent


class TestPLCConnectionLifecycle(unittest.TestCase):
    """Test connection reuse, stale detection, reconnection, and clean teardown."""

    def setUp(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        self.orig_config = dict(edge_agent.current_config)

    def tearDown(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        edge_agent.current_config = self.orig_config

    def test_modbus_connection_reuse(self):
        """1. Multiple calls to read_modbus() reuse the existing client without calling connect() again."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })

        mock_client = MagicMock()
        mock_client.connect.return_value = True
        resp = MagicMock()
        resp.isError.return_value = False
        resp.registers = [135]
        mock_client.read_holding_registers.return_value = resp

        mock_cls = MagicMock(return_value=mock_client)
        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_cls)}):
            # First read: creates client and calls connect()
            res1 = edge_agent.read_modbus()
            self.assertIsNotNone(res1)
            self.assertEqual(mock_cls.call_count, 1)
            self.assertEqual(mock_client.connect.call_count, 1)

            # Second read: reuses open client; no new client, no second connect()
            res2 = edge_agent.read_modbus()
            self.assertIsNotNone(res2)
            self.assertEqual(mock_cls.call_count, 1, "Modbus client must be reused")
            self.assertEqual(mock_client.connect.call_count, 1, "connect() must not be called again on healthy connection")

            # Clean shutdown closes connection
            edge_agent.close_all_plc_connections()
            mock_client.close.assert_called_once()

    def test_modbus_stale_reconnect(self):
        """2. When Modbus socket disconnects, read_modbus() detects stale state and reconnects."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })

        mock_client = MagicMock()
        mock_client.connect.return_value = True
        mock_client.is_socket_open.return_value = True
        resp = MagicMock()
        resp.isError.return_value = False
        resp.registers = [140]
        mock_client.read_holding_registers.return_value = resp

        mock_cls = MagicMock(return_value=mock_client)
        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_cls)}):
            res1 = edge_agent.read_modbus()
            self.assertIsNotNone(res1)
            self.assertEqual(mock_client.connect.call_count, 1)

            # Simulate socket drop
            mock_client.is_socket_open.return_value = False
            mock_client.connected = False

            # Next read detects disconnected socket and calls connect() to reconnect
            res2 = edge_agent.read_modbus()
            self.assertIsNotNone(res2)
            self.assertEqual(mock_client.connect.call_count, 2, "Must reconnect on stale socket")

    def test_modbus_error_closes_and_reconnects(self):
        """3. When read_holding_registers raises a communication exception, client is closed and next call reconnects."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })

        mock_client1 = MagicMock()
        mock_client1.connect.return_value = True
        mock_client1.read_holding_registers.side_effect = ConnectionResetError("Broken pipe")

        mock_client2 = MagicMock()
        mock_client2.connect.return_value = True
        resp2 = MagicMock()
        resp2.isError.return_value = False
        resp2.registers = [150]
        mock_client2.read_holding_registers.return_value = resp2

        mock_cls = MagicMock(side_effect=[mock_client1, mock_client2])
        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_cls)}):
            # First read encounters broken pipe
            res1 = edge_agent.read_modbus()
            self.assertIsNone(res1)
            mock_client1.close.assert_called_once()

            # Second read creates fresh client and recovers
            res2 = edge_agent.read_modbus()
            self.assertIsNotNone(res2)
            self.assertEqual(res2["bearing1_rms"], 0.15)
            self.assertEqual(mock_cls.call_count, 2)

    def test_allen_bradley_connection_reuse(self):
        """4. Multiple calls to read_allen_bradley() reuse the open CIP driver."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "plc_slot": 0,
            "tags": {"bearing1_rms": "B1_RMS"}
        })

        mock_driver = MagicMock()
        mock_driver.connected = True
        mock_tag = MagicMock()
        mock_tag.error = None
        mock_tag.value = 0.135
        mock_driver.read.return_value = mock_tag

        mock_cls = MagicMock(return_value=mock_driver)
        with patch.dict(sys.modules, {"pycomm3": MagicMock(LogixDriver=mock_cls)}):
            res1 = edge_agent.read_allen_bradley()
            self.assertIsNotNone(res1)
            self.assertEqual(mock_cls.call_count, 1)

            res2 = edge_agent.read_allen_bradley()
            self.assertIsNotNone(res2)
            self.assertEqual(mock_cls.call_count, 1, "Allen-Bradley driver must be reused across cycles")

            edge_agent.close_all_plc_connections()
            mock_driver.close.assert_called_once()

    def test_allen_bradley_reconnect_on_error(self):
        """5. When Allen-Bradley read raises an exception, driver is closed and a new driver is created on retry."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "plc_slot": 0,
            "tags": {"bearing1_rms": "B1_RMS"}
        })

        mock_driver1 = MagicMock()
        mock_driver1.connected = True
        mock_driver1.read.side_effect = RuntimeError("CIP connection lost")

        mock_driver2 = MagicMock()
        mock_driver2.connected = True
        mock_tag2 = MagicMock()
        mock_tag2.error = None
        mock_tag2.value = 0.18
        mock_driver2.read.return_value = mock_tag2

        mock_cls = MagicMock(side_effect=[mock_driver1, mock_driver2])
        with patch.dict(sys.modules, {"pycomm3": MagicMock(LogixDriver=mock_cls)}):
            res1 = edge_agent.read_allen_bradley()
            self.assertIsNone(res1)
            mock_driver1.close.assert_called_once()

            res2 = edge_agent.read_allen_bradley()
            self.assertIsNotNone(res2)
            self.assertEqual(res2["bearing1_rms"], 0.18)
            self.assertEqual(mock_cls.call_count, 2)

    def test_opcua_connection_reuse(self):
        """6. Multiple calls to read_opcua() reuse the connected client session."""
        edge_agent.current_config.update({
            "opcua_endpoint": "opc.tcp://192.168.1.50:4840",
            "tags": {"bearing1_rms": "ns=2;s=B1_RMS"}
        })

        mock_client = MagicMock()
        mock_node = MagicMock()
        mock_node.read_value.return_value = 0.22
        mock_client.get_node.return_value = mock_node

        mock_cls = MagicMock(return_value=mock_client)
        with patch.dict(sys.modules, {"asyncua.sync": MagicMock(Client=mock_cls)}):
            res1 = edge_agent.read_opcua()
            self.assertIsNotNone(res1)
            self.assertEqual(mock_cls.call_count, 1)

            res2 = edge_agent.read_opcua()
            self.assertIsNotNone(res2)
            self.assertEqual(mock_cls.call_count, 1, "OPC-UA client session must be reused")

            edge_agent.close_all_plc_connections()
            mock_client.disconnect.assert_called_once()

    def test_opcua_reconnect_on_error(self):
        """7. When OPC-UA encounters an error during reading, client is disconnected and reconnected on next cycle."""
        edge_agent.current_config.update({
            "opcua_endpoint": "opc.tcp://192.168.1.50:4840",
            "tags": {"bearing1_rms": "ns=2;s=B1_RMS"}
        })

        mock_client1 = MagicMock()
        mock_client1.get_node.side_effect = RuntimeError("OPC-UA SessionTimeout")

        mock_client2 = MagicMock()
        mock_node2 = MagicMock()
        mock_node2.read_value.return_value = 0.25
        mock_client2.get_node.return_value = mock_node2

        mock_cls = MagicMock(side_effect=[mock_client1, mock_client2])
        with patch.dict(sys.modules, {"asyncua.sync": MagicMock(Client=mock_cls)}):
            res1 = edge_agent.read_opcua()
            self.assertIsNotNone(res1)
            self.assertIsNone(res1["bearing1_rms"])
            mock_client1.disconnect.assert_called_once()

            res2 = edge_agent.read_opcua()
            self.assertIsNotNone(res2)
            self.assertEqual(res2["bearing1_rms"], 0.25)
            self.assertEqual(mock_cls.call_count, 2)

    def test_close_all_plc_connections(self):
        """8. close_all_plc_connections() cleanly closes clients across all protocols."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "plc_slot": 0,
            "opcua_endpoint": "opc.tcp://192.168.1.50:4840",
            "tags": {"bearing1_rms": "100"}
        })

        mock_mb = MagicMock()
        mock_mb.connect.return_value = True
        mock_mb.read_holding_registers.return_value = MagicMock(isError=lambda: False, registers=[100])

        mock_ab = MagicMock(connected=True)
        mock_ab.read.return_value = MagicMock(error=None, value=0.1)

        mock_opc = MagicMock()
        mock_opc.get_node.return_value = MagicMock(read_value=lambda: 0.1)

        with patch.dict(sys.modules, {
            "pymodbus.client": MagicMock(ModbusTcpClient=MagicMock(return_value=mock_mb)),
            "pycomm3": MagicMock(LogixDriver=MagicMock(return_value=mock_ab)),
            "asyncua.sync": MagicMock(Client=MagicMock(return_value=mock_opc)),
        }):
            edge_agent.read_modbus()
            edge_agent.read_allen_bradley()
            edge_agent.read_opcua()

            # Close all
            edge_agent.close_all_plc_connections()

            mock_mb.close.assert_called_once()
            mock_ab.close.assert_called_once()
            mock_opc.disconnect.assert_called_once()

    def test_connection_reset_on_endpoint_change(self):
        """9. When PLC endpoint configuration changes, old connection is closed and new endpoint is opened."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })

        mock_client1 = MagicMock()
        mock_client1.connect.return_value = True
        mock_client1.read_holding_registers.return_value = MagicMock(isError=lambda: False, registers=[100])

        mock_client2 = MagicMock()
        mock_client2.connect.return_value = True
        mock_client2.read_holding_registers.return_value = MagicMock(isError=lambda: False, registers=[200])

        mock_cls = MagicMock(side_effect=[mock_client1, mock_client2])
        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_cls)}):
            edge_agent.read_modbus()

            # Change IP
            edge_agent.current_config["plc_ip"] = "192.168.1.51"
            edge_agent.read_modbus()

            # Old client was closed, new client created
            mock_client1.close.assert_called_once()
            self.assertEqual(mock_cls.call_count, 2)


class TestTimeoutsAndBackoff(unittest.TestCase):
    """Test timeout bounds, exponential backoff with jitter, and simulation isolation."""

    def setUp(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        self.orig_config = dict(edge_agent.current_config)

    def tearDown(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        edge_agent.current_config = self.orig_config

    def test_bounded_timeouts(self):
        """10. Configured timeouts are bounded between 1.0s and 30.0s."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"},
            "timeout": 999.0  # Exceeds max 30s
        })

        mock_client = MagicMock(connect=lambda: False)
        mock_cls = MagicMock(return_value=mock_client)
        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_cls)}):
            edge_agent.read_modbus()
            args, kwargs = mock_cls.call_args
            self.assertEqual(kwargs.get("timeout"), 30.0, "Timeout must be clamped to 30.0s")

        # Below min 1.0s
        edge_agent.close_all_plc_connections()
        edge_agent.current_config["timeout"] = 0.05
        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_cls)}):
            edge_agent.read_modbus()
            args, kwargs = mock_cls.call_args
            self.assertEqual(kwargs.get("timeout"), 1.0, "Timeout must be bounded to at least 1.0s")

    def test_exponential_backoff_calculation(self):
        """11. Backoff calculation increases exponentially and caps at PLC_RECONNECT_MAX_DELAY."""
        b1 = edge_agent._calculate_plc_backoff(1)  # 2.0 * 2^0 + jitter
        b2 = edge_agent._calculate_plc_backoff(2)  # 2.0 * 2^1 + jitter
        b3 = edge_agent._calculate_plc_backoff(3)  # 2.0 * 2^2 + jitter
        b10 = edge_agent._calculate_plc_backoff(10) # Capped at 60s + jitter

        self.assertGreaterEqual(b1, 2.0)
        self.assertGreaterEqual(b2, 4.0)
        self.assertGreaterEqual(b3, 8.0)
        self.assertLessEqual(b10, 62.0, "Backoff must be capped near MAX_DELAY (60s + max jitter)")

    def test_hardware_failure_triggers_backoff_window(self):
        """12. Hardware failure sets backoff window; subsequent read_sensors() returns None without calling hardware."""
        edge_agent.current_config["plc_type"] = "modbus"

        with patch.object(edge_agent, "read_modbus", return_value=None) as mock_mb:
            # First attempt fails
            res1 = edge_agent.read_sensors()
            self.assertIsNone(res1)
            mock_mb.assert_called_once()

            # Second attempt immediately after: within backoff window, hardware is NOT called
            mock_mb.reset_mock()
            res2 = edge_agent.read_sensors()
            self.assertIsNone(res2)
            mock_mb.assert_not_called()

    def test_success_resets_backoff(self):
        """13. Successful acquisition resets backoff failure count and clears next_retry time."""
        edge_agent.current_config["plc_type"] = "modbus"

        with patch.object(edge_agent, "read_modbus", return_value=None):
            edge_agent.read_sensors()
            self.assertGreater(edge_agent._plc_backoffs["modbus"]["fail_count"], 0)

        # Successful read resets fail_count
        valid = {"bearing1_rms": 0.13, "bearing2_rms": 0.14, "bearing3_rms": 0.15, "bearing4_rms": 0.16}
        edge_agent.reset_plc_backoff("modbus")
        with patch.object(edge_agent, "read_modbus", return_value=valid):
            res = edge_agent.read_sensors()
            self.assertEqual(res, valid)
            self.assertEqual(edge_agent._plc_backoffs["modbus"]["fail_count"], 0)
            self.assertEqual(edge_agent._plc_backoffs["modbus"]["next_retry"], 0.0)

    def test_simulation_mode_never_backs_off(self):
        """14. Simulation mode never incurs backoff even if hardware outage was previously triggered."""
        # Trigger hardware backoff
        edge_agent._record_plc_failure("modbus")
        self.assertGreater(edge_agent._plc_backoffs["modbus"]["fail_count"], 0)

        # Switch to simulation mode
        edge_agent.current_config["plc_type"] = "simulation"
        reading = edge_agent.read_sensors()
        self.assertIsNotNone(reading)
        self.assertIn("bearing1_rms", reading)


class TestBackendNetworkResilience(unittest.TestCase):
    """Test backend transient retry, 4xx non-buffering, chunked flush, and unsent preservation."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.buffer_path = os.path.join(self.test_dir, "test_buffer.json")
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()

    def test_send_reading_transient_5xx_buffered(self):
        """15. Transient HTTP 500, 502, 503 from backend returns False so it is buffered offline."""
        mock_resp = MagicMock()
        mock_resp.status_code = 503  # Predictor not trained or backend restarting

        with patch("requests.post", return_value=mock_resp):
            status = edge_agent.send_reading({"bearing1_rms": 0.15})
            self.assertIs(status, False, "HTTP 503 must return False to trigger save_to_buffer")

        mock_resp.status_code = 500
        with patch("requests.post", return_value=mock_resp):
            status = edge_agent.send_reading({"bearing1_rms": 0.15})
            self.assertIs(status, False, "HTTP 500 must return False to trigger save_to_buffer")

    def test_send_reading_permanent_4xx_not_buffered(self):
        """16. Permanent client errors (HTTP 400, 422) return None and are NOT buffered."""
        mock_resp = MagicMock()
        mock_resp.status_code = 422  # Unprocessable Entity

        with patch("requests.post", return_value=mock_resp):
            status = edge_agent.send_reading({"bearing1_rms": 0.15})
            self.assertIsNone(status, "Permanent 422 error must return None, not False")

    def test_send_reading_timeout_and_connection_error_buffered(self):
        """17. Backend ConnectionError and Timeout return False (buffered)."""
        with patch("requests.post", side_effect=requests.exceptions.ConnectionError("Connection refused")):
            status = edge_agent.send_reading({"bearing1_rms": 0.15})
            self.assertIs(status, False)

        with patch("requests.post", side_effect=requests.exceptions.Timeout("Read timeout")):
            status = edge_agent.send_reading({"bearing1_rms": 0.15})
            self.assertIs(status, False)

    def test_flush_buffer_chunked_and_rate_limited(self):
        """18. Buffer flush is chunked (FLUSH_CHUNK_SIZE) and rate-limited with pacing."""
        # Save 5 items
        for i in range(5):
            edge_agent.save_to_buffer({"bearing1_rms": float(i)}, target_path=self.buffer_path)

        post_calls = []
        def mock_post(url, json=None, headers=None, timeout=None):
            post_calls.append(json)
            resp = MagicMock()
            resp.status_code = 200
            return resp

        with patch.object(edge_agent, "FLUSH_CHUNK_SIZE", 3):
            with patch.object(edge_agent, "FLUSH_PACE_DELAY", 0.001):
                with patch("requests.post", side_effect=mock_post):
                    edge_agent.flush_buffer(target_path=self.buffer_path)

        # First flush should send exactly 3 (chunk size)
        self.assertEqual(len(post_calls), 3)
        # Remaining 2 should stay in buffer for next flush
        remaining = edge_agent.load_buffer(target_path=self.buffer_path)
        self.assertEqual(len(remaining), 2)
        self.assertEqual(remaining[0]["bearing1_rms"], 3.0)
        self.assertEqual(remaining[1]["bearing1_rms"], 4.0)

    def test_flush_buffer_preserves_unsent_on_server_error(self):
        """19. Buffer flush stops on 5xx server error and retains unsent records on disk."""
        for i in range(4):
            edge_agent.save_to_buffer({"bearing1_rms": float(i)}, target_path=self.buffer_path)

        call_count = 0
        def mock_post(url, json=None, headers=None, timeout=None):
            nonlocal call_count
            call_count += 1
            resp = MagicMock()
            if call_count == 1:
                resp.status_code = 200
            else:
                resp.status_code = 503  # Server error on 2nd item
            return resp

        with patch("requests.post", side_effect=mock_post):
            edge_agent.flush_buffer(target_path=self.buffer_path)

        # 1 sent, 3 remaining on disk
        self.assertEqual(call_count, 2)
        remaining = edge_agent.load_buffer(target_path=self.buffer_path)
        self.assertEqual(len(remaining), 3)
        self.assertEqual(remaining[0]["bearing1_rms"], 1.0)

    def test_flush_buffer_prunes_unprocessable_422(self):
        """20. Buffer flush drops unprocessable 422 record to prevent buffer stalling forever."""
        # Item 0 is bad (422), Item 1 is good (200)
        edge_agent.save_to_buffer({"bearing1_rms": "bad_value"}, target_path=self.buffer_path)
        edge_agent.save_to_buffer({"bearing1_rms": 0.20}, target_path=self.buffer_path)

        def mock_post(url, json=None, headers=None, timeout=None):
            resp = MagicMock()
            if json.get("bearing1_rms") == "bad_value":
                resp.status_code = 422
            else:
                resp.status_code = 200
            return resp

        with patch("requests.post", side_effect=mock_post):
            edge_agent.flush_buffer(target_path=self.buffer_path)

        # Both records processed: bad item pruned, valid item sent, buffer empty
        remaining = edge_agent.load_buffer(target_path=self.buffer_path)
        self.assertEqual(len(remaining), 0)


if __name__ == "__main__":
    unittest.main()
