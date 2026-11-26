"""
OpenPMX Edge Agent Modbus Integration Tests
Validates Modbus TCP client behavior, 16-bit integer scaling, 32-bit float parsing,
endianness handling, connection failures, timeouts, and protocol isolation.
"""

import unittest
from unittest.mock import MagicMock, patch
import sys
import os
import struct
import math

# Add repository root and edge directory to Python path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EDGE_DIR = os.path.join(REPO_ROOT, "edge")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if EDGE_DIR not in sys.path:
    sys.path.insert(0, EDGE_DIR)

# Ensure OPENPMX_EDGE_API_KEY is set for edge.config import
os.environ.setdefault("OPENPMX_EDGE_API_KEY", "test_edge_key_for_testing_12345")

# Inject mock requests and pymodbus into sys.modules if not installed on host
if "requests" not in sys.modules:
    mock_requests = MagicMock()
    mock_requests.exceptions = MagicMock()
    mock_requests.exceptions.ConnectionError = type("ConnectionError", (Exception,), {})
    mock_requests.exceptions.Timeout = type("Timeout", (Exception,), {})
    sys.modules["requests"] = mock_requests

if "pymodbus" not in sys.modules:
    mock_pymodbus = MagicMock()
    mock_pymodbus_client = MagicMock()
    sys.modules["pymodbus"] = mock_pymodbus
    sys.modules["pymodbus.client"] = mock_pymodbus_client

import edge.agent as edge_agent


class MockModbusContext:
    """Helper context manager to reliably inject a mock ModbusTcpClient instance."""

    def __init__(self, mock_client):
        self.mock_client = mock_client
        self.orig_cls = getattr(sys.modules.get("pymodbus.client"), "ModbusTcpClient", None)

    def __enter__(self):
        mock_cls = MagicMock(return_value=self.mock_client)
        sys.modules["pymodbus.client"].ModbusTcpClient = mock_cls
        return self.mock_client

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.orig_cls is not None:
            sys.modules["pymodbus.client"].ModbusTcpClient = self.orig_cls


class TestModbusTagParsing(unittest.TestCase):
    """Test parse_modbus_tag format handling and addressing."""

    def test_standard_integer_register(self):
        """Standard integer register tag '100' or 100 parses as int, big-endian."""
        addr, dtype, word_order = edge_agent.parse_modbus_tag("100")
        self.assertEqual(addr, 100)
        self.assertEqual(dtype, "int")
        self.assertEqual(word_order, "big")

        addr, dtype, word_order = edge_agent.parse_modbus_tag(105)
        self.assertEqual(addr, 105)
        self.assertEqual(dtype, "int")
        self.assertEqual(word_order, "big")

    def test_modicon_4xxxx_addressing(self):
        """Modicon 4xxxx address translation (40001 -> 0, 40100 -> 99)."""
        addr, dtype, word_order = edge_agent.parse_modbus_tag("40001")
        self.assertEqual(addr, 0)
        self.assertEqual(dtype, "int")

        addr, dtype, word_order = edge_agent.parse_modbus_tag("40100")
        self.assertEqual(addr, 99)
        self.assertEqual(dtype, "int")

        # 6-digit extended Modicon (400001 -> 0)
        addr, dtype, word_order = edge_agent.parse_modbus_tag("400001")
        self.assertEqual(addr, 0)
        self.assertEqual(dtype, "int")

    def test_float32_big_endian_tags(self):
        """32-bit float tags in standard big-endian format (ABCD)."""
        test_tags = ["100:float", "100:float32", "100:f", "100:f32", "100:be", "FLOAT:100", "F32:100"]
        for tag in test_tags:
            addr, dtype, word_order = edge_agent.parse_modbus_tag(tag)
            self.assertEqual(addr, 100, f"Failed on tag: {tag}")
            self.assertEqual(dtype, "float", f"Failed on tag: {tag}")
            self.assertEqual(word_order, "big", f"Failed on tag: {tag}")

    def test_float32_word_swapped_tags(self):
        """32-bit float tags in word-swapped little-endian format (CDAB)."""
        test_tags = ["200:float_le", "200:float_swapped", "200:float_cdab", "200:cdab", "FLOAT_SWAPPED:200", "FLOAT_CDAB:200"]
        for tag in test_tags:
            addr, dtype, word_order = edge_agent.parse_modbus_tag(tag)
            self.assertEqual(addr, 200, f"Failed on tag: {tag}")
            self.assertEqual(dtype, "float", f"Failed on tag: {tag}")
            self.assertEqual(word_order, "little", f"Failed on tag: {tag}")

    def test_raw_register_tag(self):
        """Raw unscaled 16-bit register tag '300:raw' or '300:uint16'."""
        addr, dtype, word_order = edge_agent.parse_modbus_tag("300:raw")
        self.assertEqual(addr, 300)
        self.assertEqual(dtype, "raw")

    def test_invalid_and_empty_tags(self):
        """Invalid or empty tags return None."""
        self.assertEqual(edge_agent.parse_modbus_tag(""), (None, None, None))
        self.assertEqual(edge_agent.parse_modbus_tag(None), (None, None, None))
        self.assertEqual(edge_agent.parse_modbus_tag("abc"), (None, None, None))
        self.assertEqual(edge_agent.parse_modbus_tag("invalid:float"), (None, None, None))


class TestModbusReading(unittest.TestCase):
    """Test read_modbus() client interaction, parsing, and error handling."""

    def setUp(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        self.orig_config = dict(edge_agent.current_config)

    def tearDown(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        edge_agent.current_config = self.orig_config

    def test_successful_16bit_integer_read(self):
        """Successful read of standard 16-bit holding registers scaled by 1/1000.0."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {
                "bearing1_rms": "100",
                "bearing2_rms": "101",
                "bearing3_rms": "102",
                "bearing4_rms": "103",
            }
        })

        mock_client = MagicMock()
        mock_client.connect.return_value = True

        def mock_read(addr, count=1):
            resp = MagicMock()
            resp.isError.return_value = False
            # 135 -> 0.135g, 140 -> 0.14g, 250 -> 0.25g, 110 -> 0.11g
            val_map = {100: [135], 101: [140], 102: [250], 103: [110]}
            resp.registers = val_map.get(addr, [0])
            return resp

        mock_client.read_holding_registers.side_effect = mock_read

        with MockModbusContext(mock_client):
            results = edge_agent.read_modbus()

        self.assertIsNotNone(results)
        self.assertEqual(results["bearing1_rms"], 0.135)
        self.assertEqual(results["bearing2_rms"], 0.14)
        self.assertEqual(results["bearing3_rms"], 0.25)
        self.assertEqual(results["bearing4_rms"], 0.11)
        mock_client.connect.assert_called_once()
        edge_agent.close_all_plc_connections()
        mock_client.close.assert_called_once()

    def test_successful_32bit_float_big_endian(self):
        """Successful read and IEEE 754 float decoding in Big-Endian (ABCD) format."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {
                "bearing1_rms": "100:float",
                "bearing2_rms": "102:float32",
            }
        })

        target_f1 = 0.1352
        r0_f1, r1_f1 = struct.unpack(">HH", struct.pack(">f", target_f1))

        target_f2 = 0.2458
        r0_f2, r1_f2 = struct.unpack(">HH", struct.pack(">f", target_f2))

        mock_client = MagicMock()
        mock_client.connect.return_value = True

        def mock_read(addr, count=2):
            resp = MagicMock()
            resp.isError.return_value = False
            if addr == 100:
                resp.registers = [r0_f1, r1_f1]
            elif addr == 102:
                resp.registers = [r0_f2, r1_f2]
            else:
                resp.registers = [0, 0]
            return resp

        mock_client.read_holding_registers.side_effect = mock_read

        with MockModbusContext(mock_client):
            results = edge_agent.read_modbus()

        self.assertIsNotNone(results)
        self.assertEqual(results["bearing1_rms"], target_f1)
        self.assertEqual(results["bearing2_rms"], target_f2)
        edge_agent.close_all_plc_connections()
        mock_client.close.assert_called_once()

    def test_successful_32bit_float_word_swapped_cdab(self):
        """Successful read and IEEE 754 float decoding in Word-Swapped (CDAB) format."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {
                "bearing1_rms": "100:float_le",
                "bearing2_rms": "102:cdab",
            }
        })

        target_f1 = 0.3541
        r0_f1, r1_f1 = struct.unpack(">HH", struct.pack(">f", target_f1))

        mock_client = MagicMock()
        mock_client.connect.return_value = True

        def mock_read(addr, count=2):
            resp = MagicMock()
            resp.isError.return_value = False
            # CDAB: low word first, high word second
            if addr in (100, 102):
                resp.registers = [r1_f1, r0_f1]
            return resp

        mock_client.read_holding_registers.side_effect = mock_read

        with MockModbusContext(mock_client):
            results = edge_agent.read_modbus()

        self.assertIsNotNone(results)
        self.assertEqual(results["bearing1_rms"], target_f1)
        self.assertEqual(results["bearing2_rms"], target_f1)

    def test_connection_failure_returns_none(self):
        """When client.connect() fails (returns False), read_modbus returns None."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.99",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })

        mock_client = MagicMock()
        mock_client.connect.return_value = False

        with MockModbusContext(mock_client):
            results = edge_agent.read_modbus()

        self.assertIsNone(results)
        mock_client.close.assert_called_once()

    def test_connection_exception_handled_cleanly(self):
        """When client.connect() raises an exception (e.g. socket timeout), returns None."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.99",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })

        mock_client = MagicMock()
        mock_client.connect.side_effect = TimeoutError("Modbus connection timed out")

        with MockModbusContext(mock_client):
            results = edge_agent.read_modbus()

        self.assertIsNone(results)
        mock_client.close.assert_called_once()

    def test_modbus_error_response_defaults_sensor_to_zero(self):
        """When read_holding_registers returns an error response, sensor value is None (not 0.0)."""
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

        with MockModbusContext(mock_client):
            results = edge_agent.read_modbus()

        self.assertIsNotNone(results)
        self.assertIsNone(results["bearing1_rms"])
        mock_client.close.assert_called_once()

    def test_truncated_registers_for_float_defaults_to_zero(self):
        """If PLC returns fewer than 2 registers for a float request, sensor value is None (not 0.0)."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100:float"}
        })

        mock_client = MagicMock()
        mock_client.connect.return_value = True

        resp = MagicMock()
        resp.isError.return_value = False
        resp.registers = [15882]  # Truncated, only 1 register
        mock_client.read_holding_registers.return_value = resp

        with MockModbusContext(mock_client):
            results = edge_agent.read_modbus()

        self.assertIsNotNone(results)
        self.assertIsNone(results["bearing1_rms"])

    def test_nan_or_inf_float_defaults_to_zero(self):
        """NaN or Infinity IEEE 754 values return None (not 0.0)."""
        edge_agent.current_config.update({
            "plc_ip": "192.168.1.50",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100:float"}
        })

        # Pack NaN float
        nan_r0, nan_r1 = struct.unpack(">HH", struct.pack(">f", float("nan")))

        mock_client = MagicMock()
        mock_client.connect.return_value = True

        resp = MagicMock()
        resp.isError.return_value = False
        resp.registers = [nan_r0, nan_r1]
        mock_client.read_holding_registers.return_value = resp

        with MockModbusContext(mock_client):
            results = edge_agent.read_modbus()

        self.assertIsNotNone(results)
        self.assertIsNone(results["bearing1_rms"])

    def test_missing_plc_ip_returns_none(self):
        """When plc_ip is empty or unset, read_modbus returns None without connecting."""
        edge_agent.current_config.update({
            "plc_ip": "",
            "modbus_port": 502,
            "tags": {"bearing1_rms": "100"}
        })

        results = edge_agent.read_modbus()
        self.assertIsNone(results)


class TestProtocolIsolation(unittest.TestCase):
    """Verify that read_sensors routing and other protocol integrations remain unaffected."""

    def setUp(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        self.orig_config = dict(edge_agent.current_config)

    def tearDown(self):
        edge_agent.close_all_plc_connections()
        edge_agent.reset_plc_backoff()
        edge_agent.current_config = self.orig_config

    def test_read_sensors_routes_to_modbus(self):
        """read_sensors() delegates to read_modbus() when plc_type == 'modbus'."""
        edge_agent.current_config["plc_type"] = "modbus"
        expected = {"bearing1_rms": 0.15, "bearing2_rms": 0.16, "bearing3_rms": 0.17, "bearing4_rms": 0.18}

        with patch.object(edge_agent, "read_modbus", return_value=expected) as mock_modbus:
            results = edge_agent.read_sensors()
            mock_modbus.assert_called_once()
            self.assertEqual(results, expected)

    def test_read_sensors_modbus_fallback_to_simulation_on_none(self):
        """read_sensors() returns None on Modbus failure (no silent simulation fallback)."""
        edge_agent.current_config["plc_type"] = "modbus"

        with patch.object(edge_agent, "read_modbus", return_value=None):
            results = edge_agent.read_sensors()
            self.assertIsNone(results)

    def test_read_sensors_routes_to_allen_bradley(self):
        """read_sensors() delegates to read_allen_bradley() when plc_type == 'allen_bradley'."""
        edge_agent.current_config["plc_type"] = "allen_bradley"
        expected = {"bearing1_rms": 0.20, "bearing2_rms": 0.21, "bearing3_rms": 0.22, "bearing4_rms": 0.23}

        with patch.object(edge_agent, "read_allen_bradley", return_value=expected) as mock_ab:
            results = edge_agent.read_sensors()
            mock_ab.assert_called_once()
            self.assertEqual(results, expected)

    def test_read_sensors_routes_to_opcua(self):
        """read_sensors() delegates to read_opcua() when plc_type == 'opcua'."""
        edge_agent.current_config["plc_type"] = "opcua"
        expected = {"bearing1_rms": 0.30, "bearing2_rms": 0.31, "bearing3_rms": 0.32, "bearing4_rms": 0.33}

        with patch.object(edge_agent, "read_opcua", return_value=expected) as mock_opcua:
            results = edge_agent.read_sensors()
            mock_opcua.assert_called_once()
            self.assertEqual(results, expected)

    def test_read_simulated_sensors_unaffected(self):
        """read_simulated_sensors() generates valid readings across all 4 bearings."""
        reading = edge_agent.read_simulated_sensors()
        self.assertIsInstance(reading, dict)
        for b in ["bearing1_rms", "bearing2_rms", "bearing3_rms", "bearing4_rms"]:
            self.assertIn(b, reading)
            self.assertIsInstance(reading[b], float)
            self.assertGreater(reading[b], 0.0)


if __name__ == "__main__":
    unittest.main()
