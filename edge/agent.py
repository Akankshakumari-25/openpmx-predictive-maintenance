"""
OpenPMX Edge Agent
Runs on Raspberry Pi — reads from PLC or sensors and sends to backend
Auto-detects PLC configuration changes from backend
"""

import time
import json
import requests
import random
import os
import struct
import math
import threading
import atexit
import logging
import re
from urllib.parse import urlsplit, urlunsplit
from typing import Any, Tuple, Dict, Optional
from datetime import datetime
from config import (
    API_URL, MACHINE_ID, READ_INTERVAL,
    BUFFER_FILE, BUFFER_MAX, EDGE_API_KEY,
    PLC_TIMEOUT, BACKEND_TIMEOUT,
    PLC_RECONNECT_BASE_DELAY, PLC_RECONNECT_MAX_DELAY,
    FLUSH_CHUNK_SIZE, FLUSH_PACE_DELAY,
    AGENT_ID, HEARTBEAT_INTERVAL, VERBOSE_LOGGING
)

# ─────────────────────────────────────────
# Structured Diagnostic Logging & Redaction
# ─────────────────────────────────────────
edge_logger = logging.getLogger("openpmx.edge")
if not edge_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    ))
    edge_logger.addHandler(_handler)
edge_logger.setLevel(logging.DEBUG if VERBOSE_LOGGING else logging.INFO)

SENSITIVE_KEY_PATTERN = re.compile(r"(api[-_]?key|password|token|secret|auth|jwt|credential)", re.IGNORECASE)

def sanitize_url(url: str) -> str:
    """Redact user:pass credentials from URLs while preserving scheme, host, and port."""
    if not url or not isinstance(url, str):
        return ""
    try:
        parts = urlsplit(url)
        if parts.username or parts.password:
            user_part = "***" if parts.username else ""
            pass_part = ":***@" if parts.password else ("@" if parts.username else "")
            host_part = parts.hostname or ""
            port_part = f":{parts.port}" if parts.port else ""
            netloc = f"{user_part}{pass_part}{host_part}{port_part}"
            return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        pass
    return url

def redact_sensitive_text(text: str) -> str:
    """Redact credentials, tokens, and sensitive URLs from string logs."""
    if not isinstance(text, str) or not text:
        return text
    # Redact configured API key
    if EDGE_API_KEY and len(EDGE_API_KEY) > 3:
        text = text.replace(EDGE_API_KEY, "***REDACTED_API_KEY***")
    # Redact user:pass in URLs
    text = re.sub(r'([a-zA-Z][a-zA-Z0-9+.-]*://)([^:/@\s]+):([^@/\s]+)@', r'\1***:***@', text)
    # Redact Bearer tokens
    text = re.sub(r'(Bearer\s+)[A-Za-z0-9\-_.]+', r'\1***REDACTED_TOKEN***', text, flags=re.IGNORECASE)
    # Redact key/password query parameters
    text = re.sub(r'([?&](?:api[-_]?key|password|token|secret)=)[^&\s]+', r'\1***REDACTED***', text, flags=re.IGNORECASE)
    return text

def sanitize_data(data: Any) -> Any:
    """Recursively sanitize dictionary or string data for safe logging."""
    if isinstance(data, dict):
        sanitized = {}
        for k, v in data.items():
            if SENSITIVE_KEY_PATTERN.search(str(k)):
                sanitized[k] = "***REDACTED***"
            elif isinstance(v, (dict, list)):
                sanitized[k] = sanitize_data(v)
            elif isinstance(v, str):
                sanitized[k] = redact_sensitive_text(v)
            else:
                sanitized[k] = v
        return sanitized
    elif isinstance(data, list):
        return [sanitize_data(item) for item in data]
    elif isinstance(data, str):
        return redact_sensitive_text(data)
    return data

def log_diagnostic(category: str, message: str, level: str = "info", **context):
    """
    Emit structured diagnostic log with timestamp, category, machine_id, and sanitized context.
    """
    clean_msg = redact_sensitive_text(str(message))
    sanitized_context = sanitize_data(context) if context else {}

    ctx_parts = []
    for k, v in sanitized_context.items():
        if v is not None:
            ctx_parts.append(f"{k}={v}")
    ctx_str = f" [{', '.join(ctx_parts)}]" if ctx_parts else ""

    log_line = f"[{category.upper()}] [{MACHINE_ID}] {clean_msg}{ctx_str}"

    lvl = level.lower()
    if lvl == "debug":
        edge_logger.debug(log_line)
    elif lvl == "warning":
        edge_logger.warning(log_line)
    elif lvl == "error":
        edge_logger.error(log_line)
    elif lvl == "critical":
        edge_logger.critical(log_line)
    else:
        edge_logger.info(log_line)


# Concurrency lock for buffer file persistence
_buffer_lock = threading.RLock()

# Concurrency lock and state for persistent PLC connections
_plc_lock = threading.RLock()
_modbus_client = None
_modbus_endpoint = None
_ab_client = None
_ab_endpoint = None
_opcua_client = None
_opcua_endpoint = None

def _close_modbus_client():
    global _modbus_client, _modbus_endpoint
    with _plc_lock:
        if _modbus_client is not None:
            try:
                _modbus_client.close()
            except Exception:
                pass
            _modbus_client = None
            _modbus_endpoint = None

def _close_allen_bradley_client():
    global _ab_client, _ab_endpoint
    with _plc_lock:
        if _ab_client is not None:
            try:
                _ab_client.close()
            except Exception:
                pass
            _ab_client = None
            _ab_endpoint = None

def _close_opcua_client():
    global _opcua_client, _opcua_endpoint
    with _plc_lock:
        if _opcua_client is not None:
            try:
                if hasattr(_opcua_client, "disconnect"):
                    _opcua_client.disconnect()
                elif hasattr(_opcua_client, "close"):
                    _opcua_client.close()
            except Exception:
                pass
            _opcua_client = None
            _opcua_endpoint = None

def close_all_plc_connections():
    """Cleanly close all cached PLC connections across all protocols."""
    with _plc_lock:
        _close_modbus_client()
        _close_allen_bradley_client()
        _close_opcua_client()

atexit.register(close_all_plc_connections)

# Backoff state for hardware PLC reconnection (tracked per protocol)
_plc_backoffs = {
    "allen_bradley": {"fail_count": 0, "next_retry": 0.0},
    "modbus": {"fail_count": 0, "next_retry": 0.0},
    "opcua": {"fail_count": 0, "next_retry": 0.0},
}

def _calculate_plc_backoff(fail_count):
    """Compute bounded exponential backoff with jitter (seconds)."""
    exp = min(max(0, fail_count - 1), 6)
    delay = min(PLC_RECONNECT_MAX_DELAY, PLC_RECONNECT_BASE_DELAY * (2 ** exp))
    jitter = random.uniform(0.0, min(delay * 0.1, 2.0))
    return delay + jitter

def _record_plc_success(protocol="modbus"):
    """Reset backoff state after a successful acquisition cycle."""
    if protocol in _plc_backoffs:
        _plc_backoffs[protocol]["fail_count"] = 0
        _plc_backoffs[protocol]["next_retry"] = 0.0

def _record_plc_failure(protocol="modbus"):
    """Advance backoff timer after a connection or read failure."""
    if protocol in _plc_backoffs:
        info = _plc_backoffs[protocol]
        info["fail_count"] += 1
        delay = _calculate_plc_backoff(info["fail_count"])
        info["next_retry"] = time.time() + delay
        log_diagnostic("PLC", f"{protocol} outage (failure #{info['fail_count']}). Reconnect backoff: {delay:.2f}s", level="warning")
        print(f"[PLC] {protocol} outage (failure #{info['fail_count']}). Reconnect backoff: {delay:.2f}s")
        return delay
    return 0.0

def reset_plc_backoff(protocol=None):
    """Explicitly reset PLC backoff state."""
    if protocol and protocol in _plc_backoffs:
        _record_plc_success(protocol)
    else:
        for proto in _plc_backoffs:
            _record_plc_success(proto)

class EdgeAuthenticationError(Exception):
    """Raised when backend rejects the edge API key with HTTP 401 or 403."""
    pass

class MachineNotFoundError(Exception):
    """Raised when backend rejects ingestion because machine is not registered or inactive (HTTP 404)."""
    pass

def get_auth_headers():
    return {"X-API-Key": EDGE_API_KEY}

# ─────────────────────────────────────────
# Dynamic config — loaded from backend
# ─────────────────────────────────────────

current_config = {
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
    "updated_at": 0
}

def validate_plc_config(cfg: Any) -> Tuple[bool, str]:
    """
    Validate incoming PLC configuration from backend.
    Returns (True, "") if valid, or (False, "<reason>") if invalid.
    """
    if not isinstance(cfg, dict):
        return False, f"Configuration must be a dictionary, got {type(cfg).__name__}"

    plc_type = cfg.get("plc_type")
    if plc_type == "siemens":
        return False, "Unsupported plc_type 'siemens': Siemens S7 reader is not yet implemented"

    valid_types = {"simulation", "allen_bradley", "modbus", "opcua"}
    if plc_type not in valid_types:
        return False, f"Invalid plc_type '{plc_type}'; must be one of {sorted(valid_types)}"

    timeout = cfg.get("timeout")
    if timeout is not None:
        try:
            t = float(timeout)
            if t <= 0:
                return False, f"PLC timeout must be positive, got {timeout}"
        except (ValueError, TypeError):
            return False, f"Invalid timeout value '{timeout}'"

    if plc_type == "simulation":
        return True, ""

    tags = cfg.get("tags")
    if not isinstance(tags, dict):
        return False, f"PLC type '{plc_type}' requires a 'tags' dictionary"

    if plc_type in ("allen_bradley", "modbus"):
        plc_ip = cfg.get("plc_ip")
        if not plc_ip or not isinstance(plc_ip, str) or not plc_ip.strip():
            return False, f"PLC type '{plc_type}' requires a non-empty 'plc_ip' string"

    if plc_type == "allen_bradley":
        plc_slot = cfg.get("plc_slot", 0)
        try:
            slot_int = int(plc_slot)
            if slot_int < 0:
                return False, f"Allen-Bradley plc_slot must be >= 0, got {plc_slot}"
        except (ValueError, TypeError):
            return False, f"Invalid Allen-Bradley plc_slot '{plc_slot}'; must be an integer"

    if plc_type == "modbus":
        port = cfg.get("modbus_port", 502)
        try:
            port_int = int(port)
            if not (1 <= port_int <= 65535):
                return False, f"Modbus port must be 1-65535, got {port}"
        except (ValueError, TypeError):
            return False, f"Invalid Modbus port '{port}'; must be an integer"

    if plc_type == "opcua":
        endpoint = cfg.get("opcua_endpoint")
        if not endpoint or not isinstance(endpoint, str) or not endpoint.strip():
            return False, "OPC-UA requires a non-empty 'opcua_endpoint' string"

    timeout = cfg.get("timeout")
    if timeout is not None:
        try:
            t = float(timeout)
            if t <= 0:
                return False, f"PLC timeout must be positive, got {timeout}"
        except (ValueError, TypeError):
            return False, f"Invalid timeout value '{timeout}'"

    return True, ""

def has_plc_config_changed(old_cfg: dict, new_cfg: dict) -> bool:
    """
    Check if functional PLC connection or tag parameters have changed.
    Ignores non-functional metadata such as 'updated_at'.
    """
    if not isinstance(old_cfg, dict) or not isinstance(new_cfg, dict):
        return True
    functional_keys = ("plc_type", "plc_ip", "plc_slot", "modbus_port", "opcua_endpoint", "tags", "timeout")
    for key in functional_keys:
        if old_cfg.get(key) != new_cfg.get(key):
            return True
    return False

def fetch_plc_config():
    """Fetch latest PLC config from backend"""
    global current_config
    try:
        response = requests.get(
            f"{API_URL}/plc-config",
            headers=get_auth_headers(),
            timeout=BACKEND_TIMEOUT
        )
        if response.status_code == 200:
            new_config = response.json()
            is_valid, reason = validate_plc_config(new_config)
            if not is_valid:
                log_diagnostic(
                    "CONFIG",
                    f"Rejected invalid PLC configuration: {reason}; retaining last-known-good configuration ({current_config.get('plc_type')})",
                    level="warning"
                )
                return False

            old_type = current_config.get("plc_type", "simulation")
            new_type = new_config.get("plc_type", "simulation")

            if has_plc_config_changed(current_config, new_config):
                close_all_plc_connections()
                reset_plc_backoff()
                current_config = new_config
                log_diagnostic(
                    "CONFIG",
                    f"PLC config updated: {old_type} → {new_type}",
                    level="info",
                    plc_ip=sanitize_data(new_config.get("plc_ip")) if new_type != "simulation" else None
                )
                print(f"[CONFIG] PLC config updated: {old_type} → {new_type}")
                if new_type != "simulation":
                    print(f"[CONFIG] PLC IP: {sanitize_data(new_config.get('plc_ip'))}")
            else:
                # Configuration unchanged: preserve active connections and backoff
                current_config = new_config
                log_diagnostic("CONFIG", "PLC config unchanged; preserving active connections", level="debug")

            return True
        elif response.status_code in (401, 403):
            log_diagnostic("CONFIG", f"Authentication failure (HTTP {response.status_code}): Invalid or rejected OPENPMX_EDGE_API_KEY", level="error")
            print(f"[CONFIG] Authentication failure (HTTP {response.status_code}): Invalid or rejected OPENPMX_EDGE_API_KEY")
            raise EdgeAuthenticationError(f"Backend rejected edge API key on GET /plc-config (HTTP {response.status_code})")
        else:
            log_diagnostic("CONFIG", f"Failed to fetch config: HTTP {response.status_code}; retaining last-known-good configuration", level="warning")
            print(f"[CONFIG] Failed to fetch config: HTTP {response.status_code}")
            return False
    except EdgeAuthenticationError:
        raise
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        log_diagnostic("CONFIG", f"Network error while fetching config: {e}; retaining last-known-good configuration", level="warning")
        print(f"[CONFIG] Network error while fetching config: {e}")
        return False
    except Exception as e:
        log_diagnostic("CONFIG", f"Failed to fetch config: {e}; retaining last-known-good configuration", level="error")
        print(f"[CONFIG] Failed to fetch config: {e}")
        return False

# ─────────────────────────────────────────
# PLC Reader functions
# ─────────────────────────────────────────

def read_allen_bradley():
    """Read tags from Allen-Bradley PLC via EtherNet/IP with connection reuse."""
    global _ab_client, _ab_endpoint
    plc_ip = current_config.get("plc_ip")
    if not plc_ip:
        print("[PLC] Allen-Bradley error: plc_ip not configured")
        return None

    plc_slot = current_config.get("plc_slot", 0)
    tags = current_config.get("tags", {})
    if not tags:
        print("[PLC] Allen-Bradley error: no tags configured")
        return None

    timeout = max(1.0, min(30.0, float(current_config.get("timeout") or PLC_TIMEOUT)))
    endpoint_key = (plc_ip, plc_slot, timeout)

    with _plc_lock:
        try:
            from pycomm3 import LogixDriver
            if _ab_client is not None and _ab_endpoint != endpoint_key:
                _close_allen_bradley_client()

            if _ab_client is None:
                path = f"{plc_ip}/{plc_slot}"
                client = LogixDriver(path, timeout=timeout)
                if hasattr(client, "open"):
                    try:
                        client.open()
                    except Exception as open_err:
                        print(f"[PLC] Allen-Bradley CIP connection to {path} failed: {open_err}")
                        try:
                            client.close()
                        except Exception:
                            pass
                        return None
                if hasattr(client, "connected") and not client.connected:
                    print(f"[PLC] Allen-Bradley CIP connection to {path} failed (not connected)")
                    try:
                        client.close()
                    except Exception:
                        pass
                    return None
                _ab_client = client
                _ab_endpoint = endpoint_key
            else:
                if hasattr(_ab_client, "connected") and not _ab_client.connected:
                    print(f"[PLC] Allen-Bradley connection dropped, reconnecting to {plc_ip}/{plc_slot}...")
                    if hasattr(_ab_client, "open"):
                        try:
                            _ab_client.open()
                        except Exception:
                            pass
                    if hasattr(_ab_client, "connected") and not _ab_client.connected:
                        _close_allen_bradley_client()
                        return None

            plc = _ab_client
            results = {}
            for sensor_name, tag_name in tags.items():
                if not tag_name:
                    print(f"[PLC] Tag not configured for sensor '{sensor_name}'")
                    results[sensor_name] = None
                    continue
                tag = plc.read(tag_name)
                if tag and getattr(tag, 'error', None) is None:
                    try:
                        val = float(tag.value)
                        if math.isnan(val) or math.isinf(val):
                            print(f"[PLC] Non-finite value read for tag '{tag_name}' on sensor '{sensor_name}'")
                            results[sensor_name] = None
                        else:
                            results[sensor_name] = round(val, 4)
                    except (ValueError, TypeError):
                        print(f"[PLC] Non-numeric value for tag '{tag_name}': {getattr(tag, 'value', None)}")
                        results[sensor_name] = None
                else:
                    err_msg = getattr(tag, 'error', 'No response')
                    print(f"[PLC] Failed to read tag '{tag_name}' for sensor '{sensor_name}': {err_msg}")
                    results[sensor_name] = None
            if results and all(v is None for v in results.values()):
                _close_allen_bradley_client()
            return results
        except Exception as e:
            print(f"[PLC] Allen-Bradley error: {e}")
            _close_allen_bradley_client()
            return None

def parse_modbus_tag(tag):
    """
    Parse a Modbus register tag definition into (address, data_type, word_order).
    Supported formats:
      - 16-bit integer (scaled / 1000.0): 100, "100" -> address 100, 'int', 'big'
      - Modicon 4xxxx notation: "40001" -> address 0, 'int', 'big'
      - 32-bit Float (Big-endian ABCD): "100:float", "100:float32", "100:f", "FLOAT:100"
      - 32-bit Float (Word-swapped CDAB): "100:float_le", "100:float_swapped", "100:float_cdab", "100:cdab"
      - Raw 16-bit unsigned int: "100:raw", "100:uint16"
    """
    if tag is None:
        return None, None, None

    tag_str = str(tag).strip()
    if not tag_str:
        return None, None, None

    data_type = "int"
    word_order = "big"

    lower = tag_str.lower()
    if lower.startswith("float:") or lower.startswith("f32:") or lower.startswith("f:"):
        data_type = "float"
        tag_str = tag_str.split(":", 1)[1].strip()
    elif lower.startswith("float_swapped:") or lower.startswith("float_cdab:") or lower.startswith("float_le:"):
        data_type = "float"
        word_order = "little"
        tag_str = tag_str.split(":", 1)[1].strip()
    elif ":" in tag_str:
        parts = tag_str.split(":", 1)
        tag_str = parts[0].strip()
        type_spec = parts[1].strip().lower()
        if type_spec in ("float", "float32", "f", "f32", "be", "abcd"):
            data_type = "float"
            word_order = "big"
        elif type_spec in ("float_le", "float_swapped", "float_cdab", "cdab", "le", "swapped"):
            data_type = "float"
            word_order = "little"
        elif type_spec in ("raw", "uint16"):
            data_type = "raw"
        elif type_spec in ("int", "int16"):
            data_type = "int"
        else:
            data_type = "int"

    try:
        reg_num = int(tag_str)
    except ValueError:
        return None, None, None

    if 40001 <= reg_num <= 49999:
        address = reg_num - 40001
    elif 400001 <= reg_num <= 465536:
        address = reg_num - 400001
    else:
        address = reg_num

    return address, data_type, word_order


def read_modbus():
    """Read registers from Modbus TCP PLC with connection reuse and error recovery."""
    global _modbus_client, _modbus_endpoint
    plc_ip = current_config.get("plc_ip")
    if not plc_ip:
        print("[PLC] Modbus error: plc_ip not configured")
        return None

    modbus_port = int(current_config.get("modbus_port", 502))
    tags = current_config.get("tags", {})
    if not tags:
        print("[PLC] Modbus error: no tags configured")
        return None
    timeout = max(1.0, min(30.0, float(current_config.get("timeout") or PLC_TIMEOUT)))
    endpoint_key = (plc_ip, modbus_port, timeout)

    with _plc_lock:
        try:
            from pymodbus.client import ModbusTcpClient

            if _modbus_client is not None:
                if _modbus_endpoint != endpoint_key or (isinstance(ModbusTcpClient, type) and not isinstance(_modbus_client, ModbusTcpClient)):
                    _close_modbus_client()

            if _modbus_client is None:
                client = ModbusTcpClient(plc_ip, port=modbus_port, timeout=timeout)
                try:
                    connected = client.connect()
                except Exception as conn_err:
                    print(f"[PLC] Modbus error: {conn_err}")
                    try:
                        client.close()
                    except Exception:
                        pass
                    return None

                if not connected:
                    print(f"[PLC] Modbus connection to {plc_ip}:{modbus_port} failed")
                    try:
                        client.close()
                    except Exception:
                        pass
                    return None
                _modbus_client = client
                _modbus_endpoint = endpoint_key
            else:
                is_connected = getattr(_modbus_client, "connected", None)
                if is_connected is None:
                    is_connected = getattr(_modbus_client, "is_socket_open", lambda: True)()
                if not is_connected:
                    print(f"[PLC] Modbus socket disconnected, reconnecting to {plc_ip}:{modbus_port}...")
                    try:
                        reconnected = _modbus_client.connect()
                    except Exception as reconn_err:
                        print(f"[PLC] Modbus reconnection error: {reconn_err}")
                        _close_modbus_client()
                        return None
                    if not reconnected:
                        print(f"[PLC] Modbus reconnection to {plc_ip}:{modbus_port} failed")
                        _close_modbus_client()
                        return None

            client = _modbus_client
            results = {}
            for sensor_name, tag in tags.items():
                if not tag:
                    print(f"[PLC] Modbus tag not configured for sensor '{sensor_name}'")
                    results[sensor_name] = None
                    continue

                address, data_type, word_order = parse_modbus_tag(tag)
                if address is None:
                    print(f"[PLC] Invalid Modbus tag format: '{tag}' for sensor '{sensor_name}'")
                    results[sensor_name] = None
                    continue

                if data_type == "float":
                    # Read 2 contiguous 16-bit holding registers for 32-bit float
                    response = client.read_holding_registers(address, count=2)
                    if response is None or response.isError() or not hasattr(response, "registers") or len(response.registers) < 2:
                        print(f"[PLC] Failed to read float registers at address {address} for sensor '{sensor_name}'")
                        results[sensor_name] = None
                    else:
                        r0, r1 = response.registers[0], response.registers[1]
                        if word_order == "little":  # CDAB (word-swapped)
                            raw_bytes = struct.pack(">HH", r1, r0)
                        else:  # ABCD (standard big-endian)
                            raw_bytes = struct.pack(">HH", r0, r1)
                        val = struct.unpack(">f", raw_bytes)[0]
                        if math.isnan(val) or math.isinf(val):
                            print(f"[PLC] Non-finite float at address {address} for sensor '{sensor_name}'")
                            results[sensor_name] = None
                        else:
                            results[sensor_name] = round(float(val), 4)

                elif data_type == "raw":
                    response = client.read_holding_registers(address, count=1)
                    if response is None or response.isError() or not hasattr(response, "registers") or not response.registers:
                        print(f"[PLC] Failed to read raw register at address {address} for sensor '{sensor_name}'")
                        results[sensor_name] = None
                    else:
                        results[sensor_name] = float(response.registers[0])

                else:
                    # Default: standard 16-bit register scaled by 1/1000.0 (e.g. 130 -> 0.1300 g)
                    response = client.read_holding_registers(address, count=1)
                    if response is None or response.isError() or not hasattr(response, "registers") or not response.registers:
                        print(f"[PLC] Failed to read int register at address {address} for sensor '{sensor_name}'")
                        results[sensor_name] = None
                    else:
                        results[sensor_name] = round(response.registers[0] / 1000.0, 4)

            if results and all(v is None for v in results.values()):
                _close_modbus_client()

            return results
        except Exception as e:
            print(f"[PLC] Modbus error: {e}")
            _close_modbus_client()
            return None

def read_opcua():
    """Read tags from OPC-UA server with session reuse and error recovery."""
    global _opcua_client, _opcua_endpoint
    endpoint = current_config.get("opcua_endpoint")
    if not endpoint:
        print("[PLC] OPC-UA error: opcua_endpoint not configured")
        return None

    tags = current_config.get("tags", {})
    if not tags:
        print("[PLC] OPC-UA error: no tags configured")
        return None

    timeout = max(1.0, min(30.0, float(current_config.get("timeout") or PLC_TIMEOUT)))
    endpoint_key = (endpoint, timeout)

    with _plc_lock:
        try:
            from asyncua.sync import Client

            if _opcua_client is not None and _opcua_endpoint != endpoint_key:
                _close_opcua_client()

            if _opcua_client is None:
                client = Client(url=endpoint, timeout=timeout)
                if hasattr(client, "connect"):
                    client.connect()
                elif hasattr(client, "__enter__"):
                    client.__enter__()
                _opcua_client = client
                _opcua_endpoint = endpoint_key

            client = _opcua_client
            results = {}
            for sensor_name, node_id in tags.items():
                if not node_id:
                    print(f"[PLC] Node ID not configured for sensor '{sensor_name}'")
                    results[sensor_name] = None
                    continue
                try:
                    node = client.get_node(node_id)
                    value = node.read_value()
                    val = float(value)
                    if math.isnan(val) or math.isinf(val):
                        print(f"[PLC] Non-finite value for node '{node_id}' on sensor '{sensor_name}'")
                        results[sensor_name] = None
                    else:
                        results[sensor_name] = round(val, 4)
                except Exception as node_err:
                    print(f"[PLC] Failed to read node '{node_id}' for sensor '{sensor_name}': {node_err}")
                    results[sensor_name] = None
            if results and all(v is None for v in results.values()):
                _close_opcua_client()
            return results
        except Exception as e:
            print(f"[PLC] OPC-UA error: {e}")
            _close_opcua_client()
            return None

def read_simulated_sensors():
    """Simulate sensor readings for testing"""
    if not hasattr(read_simulated_sensors, "start_time"):
        read_simulated_sensors.start_time = time.time()

    elapsed = time.time() - read_simulated_sensors.start_time
    degradation = min(elapsed / 300, 1.0)

    return {
        "bearing1_rms": round(0.13 + degradation * 0.05 + random.uniform(-0.005, 0.005), 4),
        "bearing2_rms": round(0.13 + degradation * 0.04 + random.uniform(-0.005, 0.005), 4),
        "bearing3_rms": round(0.13 + degradation * 0.45 + random.uniform(-0.005, 0.005), 4),
        "bearing4_rms": round(0.12 + degradation * 0.08 + random.uniform(-0.005, 0.005), 4),
    }

def read_sensors():
    """Main sensor reading function.

    Returns a complete dictionary of sensor readings if all channels were read successfully,
    or None if acquisition failed or hardware was unreachable.
    Hardware PLCs never fall back silently to simulation and follow exponential backoff.
    """
    plc_type = current_config.get("plc_type", "simulation")

    if plc_type == "simulation":
        return read_simulated_sensors()

    # Hardware PLC: check if currently in exponential backoff window
    now = time.time()
    proto_info = _plc_backoffs.get(plc_type)
    if proto_info and now < proto_info["next_retry"]:
        remaining = proto_info["next_retry"] - now
        print(f"[PLC] {plc_type} connection in backoff ({remaining:.1f}s remaining); skipping hardware polling")
        return None

    if plc_type == "allen_bradley":
        raw = read_allen_bradley()
        if raw is None:
            print("[PLC] Allen-Bradley connection/read failure — hardware unavailable")
            _record_plc_failure("allen_bradley")
            return None
        if any(v is None for v in raw.values()):
            failed_ch = [k for k, v in raw.items() if v is None]
            print(f"[PLC] Allen-Bradley partial read failure on channels {failed_ch} — rejecting telemetry")
            _record_plc_failure("allen_bradley")
            return None
        _record_plc_success("allen_bradley")
        return raw

    elif plc_type == "modbus":
        raw = read_modbus()
        if raw is None:
            print("[PLC] Modbus connection/read failure — hardware unavailable")
            _record_plc_failure("modbus")
            return None
        if any(v is None for v in raw.values()):
            failed_ch = [k for k, v in raw.items() if v is None]
            print(f"[PLC] Modbus partial read failure on channels {failed_ch} — rejecting telemetry")
            _record_plc_failure("modbus")
            return None
        _record_plc_success("modbus")
        return raw

    elif plc_type == "opcua":
        raw = read_opcua()
        if raw is None:
            print("[PLC] OPC-UA connection/read failure — hardware unavailable")
            _record_plc_failure("opcua")
            return None
        if any(v is None for v in raw.values()):
            failed_ch = [k for k, v in raw.items() if v is None]
            print(f"[PLC] OPC-UA partial read failure on channels {failed_ch} — rejecting telemetry")
            _record_plc_failure("opcua")
            return None
        _record_plc_success("opcua")
        return raw

    else:
        print(f"[PLC] Unknown or unsupported plc_type '{plc_type}' — acquisition aborted")
        return None

# ─────────────────────────────────────────
# Heartbeat & Network functions
# ─────────────────────────────────────────

def get_plc_connection_status() -> str:
    """Determine operational connection status of the active PLC protocol."""
    plc_type = current_config.get("plc_type", "simulation")
    if plc_type == "simulation":
        return "simulating"

    if _is_plc_in_backoff(plc_type):
        return "in_backoff"

    with _plc_lock:
        if plc_type == "modbus":
            if _modbus_client is not None:
                is_open = False
                if hasattr(_modbus_client, "is_socket_open"):
                    try:
                        is_open = bool(_modbus_client.is_socket_open())
                    except Exception:
                        pass
                elif hasattr(_modbus_client, "connected"):
                    is_open = bool(_modbus_client.connected)
                return "connected" if is_open else "disconnected"
            return "disconnected"

        elif plc_type == "allen_bradley":
            if _ab_client is not None and getattr(_ab_client, "connected", False):
                return "connected"
            return "disconnected"

        elif plc_type == "opcua":
            if _opcua_client is not None:
                return "connected"
            return "disconnected"

    return "unknown"

def get_buffer_depth() -> int:
    """Safely return current offline telemetry buffer depth."""
    with _buffer_lock:
        if not os.path.exists(BUFFER_FILE):
            return 0
        try:
            with open(BUFFER_FILE, "r") as f:
                data = json.load(f)
                return len(data) if isinstance(data, list) else 0
        except Exception:
            return 0

def send_heartbeat() -> bool:
    """
    Dispatch operational heartbeat to OpenPMX backend.
    Does NOT store to offline buffer on failure (heartbeats are transient operational indicators).
    """
    plc_status = get_plc_connection_status()
    buffer_depth = get_buffer_depth()
    payload = {
        "machine_id": MACHINE_ID,
        "agent_id": AGENT_ID,
        "timestamp": datetime.utcnow().isoformat(),
        "plc_status": plc_status,
        "plc_type": current_config.get("plc_type", "simulation"),
        "buffer_depth": buffer_depth,
        "backend_connected": True,
    }

    try:
        response = requests.post(
            f"{API_URL}/heartbeat",
            json=payload,
            headers=get_auth_headers(),
            timeout=BACKEND_TIMEOUT
        )
        if response.status_code == 200:
            log_diagnostic(
                "HEARTBEAT",
                f"Heartbeat acknowledged by backend (PLC: {plc_status}, buffer: {buffer_depth})",
                level="debug"
            )
            return True
        elif response.status_code in (401, 403):
            log_diagnostic("HEARTBEAT", f"Authentication failure (HTTP {response.status_code}): Invalid or rejected OPENPMX_EDGE_API_KEY", level="error")
            raise EdgeAuthenticationError(f"Backend rejected edge API key on POST /heartbeat (HTTP {response.status_code})")
        elif response.status_code == 404:
            log_diagnostic("HEARTBEAT", f"Machine '{MACHINE_ID}' not registered on backend (HTTP 404)", level="warning")
            raise MachineNotFoundError(f"Machine '{MACHINE_ID}' is not registered on backend")
        else:
            log_diagnostic("HEARTBEAT", f"Heartbeat failed: HTTP {response.status_code}", level="warning")
            return False
    except (EdgeAuthenticationError, MachineNotFoundError):
        raise
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
        log_diagnostic("HEARTBEAT", f"Cannot reach backend for heartbeat: {e}", level="warning")
        return False
    except Exception as e:
        log_diagnostic("HEARTBEAT", f"Unexpected heartbeat error: {e}", level="error")
        return False

def send_reading(reading):
    """Send reading to backend"""
    payload = {
        "machine_id": MACHINE_ID,
        "timestamp": datetime.utcnow().isoformat(),
        **reading
    }
    try:
        response = requests.post(
            f"{API_URL}/ingest",
            json=payload,
            headers=get_auth_headers(),
            timeout=BACKEND_TIMEOUT
        )
        if response.status_code == 200:
            result = response.json()
            plc_type = current_config.get("plc_type", "simulation")
            if VERBOSE_LOGGING:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] "
                      f"Health: {result.get('overall_health', 0)}/100 | "
                      f"Alert: {result.get('alert', False)} | "
                      f"PLC: {plc_type}")
            else:
                log_diagnostic("INGEST", f"Telemetry sent to backend — Health: {result.get('overall_health', 0)}/100", level="debug")
            return True
        elif response.status_code in (401, 403):
            log_diagnostic("INGEST", f"Authentication failure (HTTP {response.status_code}): Invalid or rejected OPENPMX_EDGE_API_KEY", level="error")
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Authentication failure (HTTP {response.status_code}): Invalid or rejected OPENPMX_EDGE_API_KEY")
            raise EdgeAuthenticationError(f"Backend rejected edge API key on POST /ingest (HTTP {response.status_code})")
        elif response.status_code == 404:
            log_diagnostic("INGEST", f"Ingest rejected (HTTP 404): Machine '{MACHINE_ID}' is not registered or is inactive on backend. Reading not buffered.", level="warning")
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Ingest rejected (HTTP 404): Machine '{MACHINE_ID}' is not registered or is inactive on backend. Reading not buffered.")
            raise MachineNotFoundError(f"Machine '{MACHINE_ID}' is not registered or inactive on backend (HTTP 404)")
        elif response.status_code >= 500:
            log_diagnostic("INGEST", f"Backend transient server error (HTTP {response.status_code}) — buffering reading for retry", level="warning")
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Backend transient server error (HTTP {response.status_code}) — buffering reading for retry")
            return False
        else:
            # Permanent client error (e.g. HTTP 400, 422)
            log_diagnostic("INGEST", f"Ingest failed permanently (HTTP {response.status_code}): Client error", level="error")
            print(f"[{datetime.now().strftime('%H:%M:%S')}] Ingest failed permanently (HTTP {response.status_code}): Client error")
            return None
    except (EdgeAuthenticationError, MachineNotFoundError):
        raise
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        log_diagnostic("INGEST", "Cannot reach backend — buffering reading", level="warning")
        print(f"[{datetime.now().strftime('%H:%M:%S')}] Cannot reach backend — buffering")
        return False
    except Exception as e:
        log_diagnostic("INGEST", f"Ingest error: {e}", level="error")
        print(f"Error: {e}")
        return None

def _quarantine_corrupt_buffer(path):
    """Quarantine a corrupted buffer file by renaming it with a timestamp suffix."""
    try:
        if os.path.exists(path):
            corrupt_path = f"{path}.corrupt.{int(time.time())}"
            os.replace(path, corrupt_path)
            print(f"[BUFFER] Corrupt buffer quarantined to: {corrupt_path}")
    except Exception as e:
        print(f"[BUFFER] Failed to quarantine corrupt buffer: {e}")

def _atomic_write_buffer(buffer_data, target_path=None):
    """Atomically write buffer data to disk via a temporary file with fsync."""
    path = target_path or BUFFER_FILE
    dir_name = os.path.dirname(os.path.abspath(path))
    os.makedirs(dir_name, exist_ok=True)
    temp_path = f"{path}.tmp.{os.getpid()}"
    try:
        with open(temp_path, "w") as f:
            json.dump(buffer_data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_path, path)
    except Exception as e:
        print(f"[BUFFER] Failed to atomically write buffer: {e}")
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass
        raise

def load_buffer(target_path=None):
    """Load readings from the offline buffer file. Quarantines corrupt files."""
    path = target_path or BUFFER_FILE
    with _buffer_lock:
        if not os.path.exists(path):
            return []
        try:
            if os.path.getsize(path) == 0:
                return []
            with open(path, "r") as f:
                data = json.load(f)
                if not isinstance(data, list):
                    print(f"[BUFFER] Buffer contents not a list (got {type(data).__name__}), quarantining")
                    _quarantine_corrupt_buffer(path)
                    return []
                return data
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as err:
            print(f"[BUFFER] Corrupted buffer file detected ({err}), quarantining")
            _quarantine_corrupt_buffer(path)
            return []
        except Exception as e:
            print(f"[BUFFER] Error reading buffer: {e}")
            return []

def save_to_buffer(reading, target_path=None):
    """Save an un-sent reading to the offline buffer with FIFO trimming."""
    if reading is None:
        return
    path = target_path or BUFFER_FILE
    with _buffer_lock:
        buffer = load_buffer(target_path=path)
        buffer.append({"timestamp": datetime.utcnow().isoformat(), **reading})
        buffer = buffer[-BUFFER_MAX:]
        _atomic_write_buffer(buffer, target_path=path)
        log_diagnostic("BUFFER", f"Saved reading to offline buffer (depth: {len(buffer)}/{BUFFER_MAX})", level="warning")

def flush_buffer(target_path=None):
    """Flush buffered readings to the backend with concurrency-safe reconciliation."""
    path = target_path or BUFFER_FILE
    with _buffer_lock:
        buffer = load_buffer(target_path=path)
    if not buffer:
        return

    # Process in bounded chunks to avoid overwhelming backend connection limits
    chunk = buffer[:FLUSH_CHUNK_SIZE]
    log_diagnostic("BUFFER", f"Flushing chunk of {len(chunk)} buffered readings (of {len(buffer)} total)...", level="info")
    print(f"Flushing chunk of {len(chunk)} buffered readings (of {len(buffer)} total)...")
    sent = 0
    for i, reading in enumerate(chunk):
        payload = {"machine_id": MACHINE_ID, **reading}
        try:
            response = requests.post(
                f"{API_URL}/ingest",
                json=payload,
                headers=get_auth_headers(),
                timeout=BACKEND_TIMEOUT
            )
            if response.status_code == 200:
                sent += 1
                if i < len(chunk) - 1 and FLUSH_PACE_DELAY > 0:
                    time.sleep(FLUSH_PACE_DELAY)
            elif response.status_code in (401, 403):
                log_diagnostic("BUFFER", f"Authentication failure during flush (HTTP {response.status_code})", level="error")
                print(f"Authentication failure during buffer flush (HTTP {response.status_code}): Invalid or rejected OPENPMX_EDGE_API_KEY")
                raise EdgeAuthenticationError(f"Backend rejected edge API key during buffer flush (HTTP {response.status_code})")
            elif response.status_code == 404:
                print(f"[BUFFER] Ingest rejected during buffer flush (HTTP 404): Machine '{MACHINE_ID}' is not registered on backend. Preserving buffer until machine is registered.")
                break
            elif response.status_code in (400, 422):
                # Permanent validation error on historic unprocessable reading: prune to avoid buffer deadlocks
                log_diagnostic("BUFFER", f"Ingest rejected permanently (HTTP {response.status_code}) on malformed buffered reading; dropping record", level="error")
                print(f"[BUFFER] Ingest rejected permanently (HTTP {response.status_code}) on malformed buffered reading; dropping record")
                sent += 1
            elif response.status_code >= 500:
                # Transient 5xx server error: break flush, retry remaining later
                log_diagnostic("BUFFER", f"Backend transient server error (HTTP {response.status_code}) during flush; pausing", level="warning")
                print(f"[BUFFER] Backend transient server error (HTTP {response.status_code}) during flush; pausing")
                break
            else:
                # Other HTTP error (e.g. 503 model not trained), break and retry later
                break
        except EdgeAuthenticationError:
            raise
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            # Network outage resumed during flush; preserve remaining buffer
            break
        except Exception:
            break

    if sent > 0:
        with _buffer_lock:
            # Re-read disk buffer to safely handle any concurrent appends during network transmission
            current = load_buffer(target_path=path)
            remaining = current[sent:]
            if not remaining:
                if os.path.exists(path):
                    try:
                        os.remove(path)
                    except Exception:
                        _atomic_write_buffer([], target_path=path)
                log_diagnostic("BUFFER", f"Buffer flushed — {sent} readings sent", level="info")
                print(f"Buffer flushed — {sent} readings sent")
            else:
                _atomic_write_buffer(remaining, target_path=path)
                log_diagnostic("BUFFER", f"Buffer partially flushed — {sent} readings sent, {len(remaining)} remaining", level="info")
                print(f"Buffer partially flushed — {sent} readings sent, {len(remaining)} remaining")

def check_backend():
    try:
        response = requests.get(f"{API_URL}/health", timeout=5)
        data = response.json()
        return data.get("predictor_trained", False)
    except Exception:
        return False

# ─────────────────────────────────────────
# Main loop
# ─────────────────────────────────────────

def main():
    print("=" * 50)
    print("OpenPMX Edge Agent Starting...")
    print(f"Machine ID : {MACHINE_ID}")
    print(f"Backend    : {API_URL}")
    print("=" * 50)

    print("Checking backend connection...")
    while not check_backend():
        print("Backend not ready — retrying in 10 seconds...")
        time.sleep(10)

    print("Backend connected!")

    try:
        # Load initial PLC config from backend
        fetch_plc_config()
        print(f"PLC Type   : {current_config.get('plc_type', 'simulation')}")

        flush_buffer()
        print("Starting sensor readings...\n")

        config_check_counter = 0
        CONFIG_CHECK_INTERVAL = 3  # Check config every 3 readings (30 seconds)
        last_heartbeat_time = 0.0

        # Dispatch initial heartbeat
        try:
            send_heartbeat()
            last_heartbeat_time = time.time()
        except Exception as e:
            log_diagnostic("HEARTBEAT", f"Initial heartbeat failed: {e}", level="warning")

        while True:
            # Periodically dispatch operational heartbeat
            now = time.time()
            if now - last_heartbeat_time >= HEARTBEAT_INTERVAL:
                try:
                    send_heartbeat()
                    last_heartbeat_time = now
                except MachineNotFoundError as e:
                    log_diagnostic("HEARTBEAT", f"Heartbeat machine not registered: {e}", level="warning")
                except Exception as e:
                    log_diagnostic("HEARTBEAT", f"Periodic heartbeat failed: {e}", level="warning")

            # Periodically check for config changes
            config_check_counter += 1
            if config_check_counter >= CONFIG_CHECK_INTERVAL:
                config_check_counter = 0
                fetch_plc_config()

            # Read sensors using current config
            reading = read_sensors()
            if reading is None:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Sensor acquisition failed or incomplete; skipping cycle without sending or buffering")
                time.sleep(READ_INTERVAL)
                continue
            try:
                status = send_reading(reading)
                if status is False:
                    # Genuine connection error or timeout: buffer offline
                    save_to_buffer(reading)
                    time.sleep(READ_INTERVAL)
                    if check_backend():
                        flush_buffer()
            except MachineNotFoundError as e:
                # HTTP 404: Unregistered/inactive machine. Reading is NOT buffered.
                # Operator can register machine in dashboard; agent continues polling.
                print(f"[{datetime.now().strftime('%H:%M:%S')}] [MACHINE NOT REGISTERED] {e}. Please register '{MACHINE_ID}' in OpenPMX dashboard.")

            time.sleep(READ_INTERVAL)

    except EdgeAuthenticationError as e:
        print(f"\n[FATAL] Edge authentication error: {e}")
        print("[FATAL] Stopping edge agent to prevent buffer flood. Please configure a valid OPENPMX_EDGE_API_KEY.")
        return
    except KeyboardInterrupt:
        print("\nEdge agent stopped")
        close_all_plc_connections()
        return
    except Exception as e:
        print(f"Unexpected error: {e}")
        time.sleep(READ_INTERVAL)
    finally:
        close_all_plc_connections()

if __name__ == "__main__":
    main()