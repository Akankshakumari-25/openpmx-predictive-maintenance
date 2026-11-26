# OpenPMX Edge Agent Configuration
import os

# Edge API key for authenticating with backend (header X-API-Key)
OPENPMX_EDGE_API_KEY = os.getenv("OPENPMX_EDGE_API_KEY", "").strip()
if not OPENPMX_EDGE_API_KEY:
    raise RuntimeError(
        "OPENPMX_EDGE_API_KEY environment variable is missing or blank. "
        "The edge agent requires a valid API key to authenticate with the OpenPMX backend."
    )
EDGE_API_KEY = OPENPMX_EDGE_API_KEY

# Backend API URL
API_URL = os.getenv("OPENPMX_BACKEND_URL", "").strip() or os.getenv("API_URL", "").strip() or "http://localhost:8000"

# Machine identification
MACHINE_ID = os.getenv("OPENPMX_MACHINE_ID", "").strip() or "machine_001"

# How often to read sensors (seconds)
READ_INTERVAL = 10

# ─────────────────────────────────────────
# PLC Configuration
# ─────────────────────────────────────────
# PLC type: "simulation", "allen_bradley", "modbus", "opcua" (Siemens S7 is not yet supported)
PLC_TYPE = "simulation"

# PLC IP address
PLC_IP = "192.168.1.10"

# PLC slot (Allen-Bradley only)
PLC_SLOT = 0

# OPC-UA endpoint (OPC-UA only)
OPCUA_ENDPOINT = "opc.tcp://192.168.1.10:4840"

# Modbus port (Modbus TCP only)
MODBUS_PORT = 502

# Tag names to read from PLC
# Format depends on PLC type:
# Allen-Bradley: "Program:MainProgram.TagName"
# Siemens: "DB1.DBD0"
# Modbus: register number (integer)
# OPC-UA: "ns=2;s=TagName"
PLC_TAGS = {
    "bearing1_rms": "Program:MainProgram.Bearing1_RMS",
    "bearing2_rms": "Program:MainProgram.Bearing2_RMS",
    "bearing3_rms": "Program:MainProgram.Bearing3_RMS",
    "bearing4_rms": "Program:MainProgram.Bearing4_RMS",
}

# Local buffer — deterministic absolute path anchored to edge directory or explicit env override
EDGE_DIR = os.path.abspath(os.path.dirname(__file__))
BUFFER_FILE = os.getenv("OPENPMX_BUFFER_FILE") or os.path.join(EDGE_DIR, "buffer.json")
BUFFER_MAX = 1000

# ─────────────────────────────────────────
# Timeouts, Backoff & Network Resilience
# ─────────────────────────────────────────
PLC_TIMEOUT = float(os.getenv("OPENPMX_PLC_TIMEOUT", "5.0"))
BACKEND_TIMEOUT = float(os.getenv("OPENPMX_BACKEND_TIMEOUT", "5.0"))

# Exponential backoff parameters for PLC reconnection (seconds)
PLC_RECONNECT_BASE_DELAY = float(os.getenv("OPENPMX_PLC_RECONNECT_BASE_DELAY", "2.0"))
PLC_RECONNECT_MAX_DELAY = float(os.getenv("OPENPMX_PLC_RECONNECT_MAX_DELAY", "60.0"))

# Buffer flush chunking and pacing (rate limiting)
FLUSH_CHUNK_SIZE = int(os.getenv("OPENPMX_FLUSH_CHUNK_SIZE", "50"))
FLUSH_PACE_DELAY = float(os.getenv("OPENPMX_FLUSH_PACE_DELAY", "0.05"))

# ─────────────────────────────────────────
# Operational Heartbeat & Diagnostic Logging
# ─────────────────────────────────────────
AGENT_ID = os.getenv("OPENPMX_AGENT_ID", "edge_agent_001").strip() or "edge_agent_001"
HEARTBEAT_INTERVAL = float(os.getenv("OPENPMX_HEARTBEAT_INTERVAL", "30.0"))
VERBOSE_LOGGING = os.getenv("OPENPMX_VERBOSE_LOGGING", "false").strip().lower() in ("true", "1", "yes")
