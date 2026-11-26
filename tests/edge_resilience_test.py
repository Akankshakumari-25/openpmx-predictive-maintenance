"""
OpenPMX Edge Agent Resilience Tests — Step 4B.4 Phase 2A
Validates:
1. Failed sensor channels return None (never converting failed reads to 0.0).
2. Valid physical 0.0 readings are preserved as 0.0.
3. Partial channel failures reject the entire acquisition cycle (read_sensors returns None).
4. All channels succeeding returns the full telemetry reading.
5. Hardware PLC failures return None without silent simulation fallback.
6. Explicit simulation PLC type returns simulated readings.
7. Main loop skips failed acquisition cycles without sending or buffering.
8. Atomic buffer persistence writes valid JSON with fsync and no temporary file leaks.
9. Corrupt/truncated buffer files are quarantined to .corrupt.<timestamp> and recover to [].
10. Empty or missing buffer files are handled safely and return [].
11. Buffer caps at BUFFER_MAX with FIFO eviction of oldest readings.
12. Buffer flush preserves concurrent appends during network transmission.
"""

import unittest
from unittest.mock import MagicMock, patch
import sys
import os
import struct
import json
import tempfile
import shutil

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EDGE_DIR = os.path.join(REPO_ROOT, "edge")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if EDGE_DIR not in sys.path:
    sys.path.insert(0, EDGE_DIR)

# Ensure OPENPMX_EDGE_API_KEY is set for edge.config import
os.environ.setdefault("OPENPMX_EDGE_API_KEY", "test_edge_key_for_testing_12345")

# Mock requests, pylogix, pymodbus, asyncua if not installed
if "requests" not in sys.modules:
    mock_requests = MagicMock()
    mock_requests.exceptions = MagicMock()
    mock_requests.exceptions.ConnectionError = type("ConnectionError", (Exception,), {})
    mock_requests.exceptions.Timeout = type("Timeout", (Exception,), {})
    sys.modules["requests"] = mock_requests

if "pycomm3" not in sys.modules:
    sys.modules["pycomm3"] = MagicMock()

if "pymodbus" not in sys.modules:
    sys.modules["pymodbus"] = MagicMock()
    sys.modules["pymodbus.client"] = MagicMock()

if "asyncua" not in sys.modules:
    sys.modules["asyncua"] = MagicMock()
    sys.modules["asyncua.sync"] = MagicMock()

import edge.agent as edge_agent


class TestTelemetryIntegrity(unittest.TestCase):
    """Test telemetry integrity: no failed reads becoming 0.0, no partial readings, no silent simulation fallback."""

    def setUp(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        self.orig_config = dict(edge_agent.current_config)

    def tearDown(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        edge_agent.current_config = self.orig_config

    def test_failed_channel_returns_none_not_zero(self):
        """1. Protocol readers return None for failed sensor channel, never inventing 0.0."""
        # A. Modbus failed read returns None
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })
        mock_client = MagicMock()
        mock_client.connect.return_value = True
        err_resp = MagicMock()
        err_resp.isError.return_value = True
        mock_client.read_holding_registers.return_value = err_resp

        mock_modbus_client_cls = MagicMock(return_value=mock_client)
        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_modbus_client_cls)}):
            modbus_res = edge_agent.read_modbus()
            self.assertIsNotNone(modbus_res)
            self.assertIsNone(modbus_res["bearing1_rms"], "Failed Modbus channel must be None, not 0.0")

        # B. Allen-Bradley failed read returns None
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "plc_slot": 0,
            "tags": {"bearing1_rms": "B1_RMS"}
        })
        mock_driver = MagicMock()
        mock_driver.__enter__.return_value = mock_driver
        mock_tag = MagicMock()
        mock_tag.error = "Read error: tag not found"
        mock_tag.value = None
        mock_driver.read.return_value = mock_tag

        mock_pycomm3 = MagicMock()
        mock_pycomm3.LogixDriver = MagicMock(return_value=mock_driver)
        with patch.dict(sys.modules, {"pycomm3": mock_pycomm3}):
            ab_res = edge_agent.read_allen_bradley()
            self.assertIsNotNone(ab_res)
            self.assertIsNone(ab_res["bearing1_rms"], "Failed Allen-Bradley channel must be None, not 0.0")

        # C. OPC-UA failed read returns None
        edge_agent.current_config.update({
            "opcua_endpoint": "opc.tcp://192.168.1.50:4840",
            "tags": {"bearing1_rms": "ns=2;s=B1_RMS"}
        })
        mock_node = MagicMock()
        mock_node.read_value.side_effect = RuntimeError("BadNodeIdUnknown")
        mock_opc_client = MagicMock()
        mock_opc_client.__enter__.return_value = mock_opc_client
        mock_opc_client.get_node.return_value = mock_node

        mock_asyncua_sync = MagicMock()
        mock_asyncua_sync.Client = MagicMock(return_value=mock_opc_client)
        with patch.dict(sys.modules, {"asyncua.sync": mock_asyncua_sync}):
            opc_res = edge_agent.read_opcua()
            self.assertIsNotNone(opc_res)
            self.assertIsNone(opc_res["bearing1_rms"], "Failed OPC-UA channel must be None, not 0.0")

    def test_valid_physical_zero_preserved(self):
        """2. Valid physical 0.0 readings are preserved as 0.0 and distinguished from failures."""
        # Modbus integer 0 -> 0.0
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })
        mock_client = MagicMock()
        mock_client.connect.return_value = True
        resp = MagicMock()
        resp.isError.return_value = False
        resp.registers = [0]
        mock_client.read_holding_registers.return_value = resp

        mock_modbus_client_cls = MagicMock(return_value=mock_client)
        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_modbus_client_cls)}):
            modbus_res = edge_agent.read_modbus()
            self.assertIsNotNone(modbus_res)
            self.assertEqual(modbus_res["bearing1_rms"], 0.0, "Physical zero int register must be 0.0")

        # Modbus float 0.0 -> 0.0
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100:float"}
        })
        r0, r1 = struct.unpack(">HH", struct.pack(">f", 0.0))
        resp_f = MagicMock()
        resp_f.isError.return_value = False
        resp_f.registers = [r0, r1]
        mock_client.read_holding_registers.return_value = resp_f

        with patch.dict(sys.modules, {"pymodbus.client": MagicMock(ModbusTcpClient=mock_modbus_client_cls)}):
            modbus_f_res = edge_agent.read_modbus()
            self.assertIsNotNone(modbus_f_res)
            self.assertEqual(modbus_f_res["bearing1_rms"], 0.0, "Physical zero float register must be 0.0")

        # Allen-Bradley 0.0 -> 0.0
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "plc_slot": 0,
            "tags": {"bearing1_rms": "B1_RMS"}
        })
        mock_ab_driver = MagicMock()
        mock_ab_driver.__enter__.return_value = mock_ab_driver
        mock_ab_tag = MagicMock()
        mock_ab_tag.error = None
        mock_ab_tag.value = 0.0
        mock_ab_driver.read.return_value = mock_ab_tag
        with patch.dict(sys.modules, {"pycomm3": MagicMock(LogixDriver=MagicMock(return_value=mock_ab_driver))}):
            ab_res = edge_agent.read_allen_bradley()
            self.assertIsNotNone(ab_res)
            self.assertEqual(ab_res["bearing1_rms"], 0.0, "Physical zero Allen-Bradley must be 0.0")

        # OPC-UA 0.0 -> 0.0
        edge_agent.current_config.update({
            "opcua_endpoint": "opc.tcp://192.168.1.50:4840",
            "tags": {"bearing1_rms": "ns=2;s=B1_RMS"}
        })
        mock_opc_node = MagicMock()
        mock_opc_node.read_value.return_value = 0.0
        mock_opc_cli = MagicMock()
        mock_opc_cli.__enter__.return_value = mock_opc_cli
        mock_opc_cli.get_node.return_value = mock_opc_node
        with patch.dict(sys.modules, {"asyncua.sync": MagicMock(Client=MagicMock(return_value=mock_opc_cli))}):
            opc_res = edge_agent.read_opcua()
            self.assertIsNotNone(opc_res)
            self.assertEqual(opc_res["bearing1_rms"], 0.0, "Physical zero OPC-UA must be 0.0")

    def test_partial_read_failure_rejects_reading(self):
        """3. When one channel fails and returns None, read_sensors() rejects the reading (returns None)."""
        edge_agent.current_config["plc_type"] = "modbus"
        partial_reading = {
            "bearing1_rms": 0.135,
            "bearing2_rms": 0.140,
            "bearing3_rms": None,  # Channel 3 failed
            "bearing4_rms": 0.120,
        }
        with patch.object(edge_agent, "read_modbus", return_value=partial_reading):
            result = edge_agent.read_sensors()
            self.assertIsNone(result, "Partial channel failure must reject entire reading")

        # Check Allen-Bradley partial failure
        edge_agent.current_config["plc_type"] = "allen_bradley"
        with patch.object(edge_agent, "read_allen_bradley", return_value=partial_reading):
            result = edge_agent.read_sensors()
            self.assertIsNone(result, "Allen-Bradley partial failure must reject reading")

        # Check OPC-UA partial failure
        edge_agent.current_config["plc_type"] = "opcua"
        with patch.object(edge_agent, "read_opcua", return_value=partial_reading):
            result = edge_agent.read_sensors()
            self.assertIsNone(result, "OPC-UA partial failure must reject reading")

    def test_all_channels_successful_accepted(self):
        """4. When all channels succeed with valid floats, read_sensors() accepts and returns the full dict."""
        edge_agent.current_config["plc_type"] = "modbus"
        valid_reading = {
            "bearing1_rms": 0.135,
            "bearing2_rms": 0.140,
            "bearing3_rms": 0.150,
            "bearing4_rms": 0.120,
        }
        with patch.object(edge_agent, "read_modbus", return_value=valid_reading):
            result = edge_agent.read_sensors()
            self.assertEqual(result, valid_reading)

    def test_hardware_plc_failure_returns_none_no_simulation(self):
        """5. Complete hardware PLC failures return None without silent simulation fallback."""
        for plc_type, reader_name in [
            ("allen_bradley", "read_allen_bradley"),
            ("modbus", "read_modbus"),
            ("opcua", "read_opcua")
        ]:
            edge_agent.current_config["plc_type"] = plc_type
            with patch.object(edge_agent, reader_name, return_value=None):
                with patch.object(edge_agent, "read_simulated_sensors") as mock_sim:
                    result = edge_agent.read_sensors()
                    self.assertIsNone(result, f"{plc_type} failure must return None")
                    mock_sim.assert_not_called()

    def test_simulation_plc_uses_simulation(self):
        """6. Explicit simulation PLC type returns simulated readings."""
        edge_agent.current_config["plc_type"] = "simulation"
        reading = edge_agent.read_sensors()
        self.assertIsNotNone(reading)
        for b in ["bearing1_rms", "bearing2_rms", "bearing3_rms", "bearing4_rms"]:
            self.assertIn(b, reading)
            self.assertIsInstance(reading[b], float)

    def test_main_loop_skips_failed_reading(self):
        """7. Main loop logic skips failed reading (None) without calling send_reading or save_to_buffer."""
        with patch.object(edge_agent, "check_backend", return_value=True):
            with patch.object(edge_agent, "fetch_plc_config"):
                with patch.object(edge_agent, "flush_buffer"):
                    with patch.object(edge_agent, "read_sensors", return_value=None):
                        with patch.object(edge_agent, "send_reading") as mock_send:
                            with patch.object(edge_agent, "save_to_buffer") as mock_save:
                                with patch("time.sleep", side_effect=KeyboardInterrupt):
                                    try:
                                        edge_agent.main()
                                    except KeyboardInterrupt:
                                        pass
                                mock_send.assert_not_called()
                                mock_save.assert_not_called()


class TestBufferSafety(unittest.TestCase):
    """Test buffer resilience: atomic write, quarantine corrupt files, empty files, BUFFER_MAX, and concurrent flush."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.buffer_path = os.path.join(self.test_dir, "test_buffer.json")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_atomic_buffer_write_creates_valid_file(self):
        """8. save_to_buffer atomically writes valid JSON without leaving temporary file artifacts."""
        reading = {"bearing1_rms": 0.14, "bearing2_rms": 0.15, "bearing3_rms": 0.16, "bearing4_rms": 0.17}
        edge_agent.save_to_buffer(reading, target_path=self.buffer_path)

        self.assertTrue(os.path.exists(self.buffer_path))
        with open(self.buffer_path, "r") as f:
            data = json.load(f)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["bearing1_rms"], 0.14)
        self.assertIn("timestamp", data[0])

        # Verify no .tmp files left in test_dir
        dir_files = os.listdir(self.test_dir)
        self.assertFalse(any(".tmp." in f for f in dir_files), f"Temporary files leaked: {dir_files}")

    def test_corrupt_buffer_quarantined_safely(self):
        """9. Corrupt/truncated buffer file is quarantined to .corrupt.<timestamp> and load_buffer returns []."""
        # Write corrupted/half-written JSON
        with open(self.buffer_path, "w") as f:
            f.write('[{"bearing1_rms": 0.15, "timestamp": "2026-11-25T')

        # Load buffer should not crash, should return [], and should quarantine file
        loaded = edge_agent.load_buffer(target_path=self.buffer_path)
        self.assertEqual(loaded, [])
        self.assertFalse(os.path.exists(self.buffer_path), "Corrupt file should have been renamed/quarantined")

        # Verify quarantine file was created
        quarantine_files = [f for f in os.listdir(self.test_dir) if ".corrupt." in f]
        self.assertEqual(len(quarantine_files), 1, "Expected exactly 1 quarantined file")
        with open(os.path.join(self.test_dir, quarantine_files[0]), "r") as qf:
            self.assertTrue(qf.read().startswith('[{"bearing1_rms": 0.15'))

        # Subsequent save to the original buffer path should succeed cleanly
        edge_agent.save_to_buffer({"bearing1_rms": 0.18}, target_path=self.buffer_path)
        self.assertTrue(os.path.exists(self.buffer_path))
        self.assertEqual(len(edge_agent.load_buffer(target_path=self.buffer_path)), 1)

    def test_empty_or_missing_buffer_handled(self):
        """10. Empty (0-byte) or missing buffer file returns [] cleanly without errors."""
        # A. Missing file
        self.assertFalse(os.path.exists(self.buffer_path))
        self.assertEqual(edge_agent.load_buffer(target_path=self.buffer_path), [])

        # B. 0-byte file
        with open(self.buffer_path, "w") as f:
            pass
        self.assertEqual(os.path.getsize(self.buffer_path), 0)
        self.assertEqual(edge_agent.load_buffer(target_path=self.buffer_path), [])

    def test_buffer_max_fifo_eviction(self):
        """11. Buffer respects BUFFER_MAX with FIFO eviction of oldest readings."""
        with patch.object(edge_agent, "BUFFER_MAX", 3):
            for i in range(5):
                edge_agent.save_to_buffer({"bearing1_rms": float(i)}, target_path=self.buffer_path)

            loaded = edge_agent.load_buffer(target_path=self.buffer_path)
            self.assertEqual(len(loaded), 3, "Buffer must be capped at BUFFER_MAX (3)")
            # Oldest items (0, 1) should be evicted; remaining items should be 2, 3, 4
            values = [item["bearing1_rms"] for item in loaded]
            self.assertEqual(values, [2.0, 3.0, 4.0])

    def test_flush_preserves_concurrent_appends(self):
        """12. Buffer flush retains readings appended during transmission without data loss."""
        # Populate initial buffer with 2 readings
        edge_agent.save_to_buffer({"bearing1_rms": 0.10, "tag": "item1"}, target_path=self.buffer_path)
        edge_agent.save_to_buffer({"bearing1_rms": 0.20, "tag": "item2"}, target_path=self.buffer_path)

        post_count = 0

        def mock_post(url, json=None, headers=None, timeout=None):
            nonlocal post_count
            post_count += 1
            if post_count == 1:
                # Concurrent append while item 1 is being sent
                edge_agent.save_to_buffer({"bearing1_rms": 0.30, "tag": "item3_concurrent"}, target_path=self.buffer_path)
            resp = MagicMock()
            resp.status_code = 200
            return resp

        with patch("requests.post", side_effect=mock_post):
            edge_agent.flush_buffer(target_path=self.buffer_path)

        self.assertEqual(post_count, 2, "Flush should have attempted the 2 snapshot items")
        # Buffer should NOT be deleted; it should still contain the concurrently appended item 3
        remaining = edge_agent.load_buffer(target_path=self.buffer_path)
        self.assertEqual(len(remaining), 1, "Concurrently appended item must be preserved")
        self.assertEqual(remaining[0]["tag"], "item3_concurrent")


if __name__ == "__main__":
    unittest.main()
