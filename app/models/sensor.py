from pydantic import BaseModel
from datetime import datetime
from typing import Optional, Dict, Any

class SensorReading(BaseModel):
    """Incoming sensor data from a machine"""
    machine_id: str
    timestamp: datetime
    bearing1_rms: float
    bearing2_rms: float
    bearing3_rms: float
    bearing4_rms: float

class HealthResponse(BaseModel):
    """Response sent back to the factory device"""
    machine_id: str
    timestamp: datetime
    overall_health: float
    alert: bool
    bearings: dict
    message: str

class AgentHeartbeat(BaseModel):
    """Heartbeat event from an edge agent representing operational status"""
    machine_id: str
    agent_id: Optional[str] = "openpmx-edge-agent"
    timestamp: datetime
    plc_status: str  # "connected", "disconnected", "in_backoff", "simulating", "unknown"
    plc_type: str    # "simulation", "allen_bradley", "modbus", "opcua"
    buffer_depth: int = 0
    backend_connected: bool = True
    extra: Optional[Dict[str, Any]] = None

class HeartbeatResponse(BaseModel):
    """Acknowledgement response sent back to edge agent"""
    status: str
    machine_id: str
    timestamp: datetime
    acknowledged: bool
