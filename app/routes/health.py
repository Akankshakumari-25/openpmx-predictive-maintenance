from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect, Depends, UploadFile, File, status
from sqlalchemy.orm import Session
from datetime import datetime
from typing import List, Dict, Optional
from app.models.sensor import SensorReading, HealthResponse, AgentHeartbeat, HeartbeatResponse
from app.core.predictor import predictor
from app.core.database import (
    get_db,
    SensorReadingDB,
    AlertDB,
    DowntimeEventDB,
    MachineDB,
    UserDB,
    MachineNoteDB,
    SessionLocal,
    MachineAlertConfigDB,
    AlertCooldownDB,
    check_and_reserve_cooldown,
    release_cooldown_reservation,
)
from app.core.notifications import send_alert_email, send_daily_summary_email
from app.core.work_order import generate_work_order
from app.core.monthly_report import generate_monthly_report
from app.core.version import get_version, check_for_updates
from app.core.logger import logger
from app.core.auth import get_current_user, get_technician_or_admin, get_admin_user, verify_edge_api_key, verify_edge_or_admin, verify_token
from app.core.config import get_read_path, get_write_path
from fastapi.responses import FileResponse, StreamingResponse
import asyncio
import json
import pandas as pd
import io
import os
import csv


router = APIRouter()

# Store all connected WebSocket clients
class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[WebSocket, datetime] = {}

    async def connect(self, websocket: WebSocket, expires_at: datetime):
        self.active_connections[websocket] = expires_at
        logger.info(f"WebSocket client authenticated. Total connections: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        self.active_connections.pop(websocket, None)
        logger.info(f"WebSocket client disconnected. Total connections: {len(self.active_connections)}")

    async def broadcast(self, message: dict):
        """Send data to ALL connected authenticated dashboards simultaneously"""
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

        # Clean up disconnected or expired clients
        for conn, reason in to_remove:
            self.active_connections.pop(conn, None)
            if reason:
                try:
                    await conn.close(code=status.WS_1008_POLICY_VIOLATION, reason=reason)
                except Exception:
                    pass

manager = ConnectionManager()

@router.get("/")
def root():
    return {
        "name": "OpenPMX",
        "version": "0.1.0",
        "description": "Open-source predictive maintenance platform",
        "status": "running"
    }

@router.get("/health")
def api_health():
    return {
        "status": "ok",
        "predictor_trained": predictor.is_trained,
        "active_connections": len(manager.active_connections)
    }

@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint — authenticated dashboard connects here for real-time updates"""
    await websocket.accept()

    # 1. First-message authentication with 5.0s deadline
    try:
        raw_auth = await asyncio.wait_for(websocket.receive_text(), timeout=5.0)
    except (asyncio.TimeoutError, WebSocketDisconnect):
        logger.warning("WebSocket handshake timed out or client disconnected before auth")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return
    except Exception as e:
        logger.warning(f"WebSocket error during auth handshake: {type(e).__name__}")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    # 2. Parse & validate auth message structure
    try:
        auth_data = json.loads(raw_auth)
    except Exception:
        logger.warning("WebSocket auth failed: invalid JSON payload")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    if not isinstance(auth_data, dict) or auth_data.get("type") != "auth":
        logger.warning("WebSocket auth failed: message type is not 'auth'")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    token = auth_data.get("token")
    if not token or not isinstance(token, str) or not token.strip():
        logger.warning("WebSocket auth failed: token missing or not a non-empty string")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    token = token.strip()

    # 3. Verify JWT token signature, algorithm, and expiry using shared auth helper
    payload = verify_token(token)
    if not payload or not payload.get("username"):
        logger.warning("WebSocket auth failed: invalid or unverifiable token")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    # 4. Obtain expiry directly from the verified payload
    exp_val = payload.get("exp")
    if exp_val is None or isinstance(exp_val, bool) or not isinstance(exp_val, (int, float)):
        logger.warning("WebSocket auth failed: missing, non-numeric, or boolean 'exp' claim in verified token")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    try:
        expires_at = datetime.utcfromtimestamp(float(exp_val))
    except Exception as e:
        logger.warning(f"WebSocket auth failed: unable to parse 'exp' timestamp: {e}")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    if datetime.utcnow() >= expires_at:
        logger.warning("WebSocket auth failed: verified token is already expired")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    # 5. Verify user exists and is active in database with short-lived session
    db = SessionLocal()
    try:
        user = db.query(UserDB).filter(
            UserDB.username == payload["username"],
            UserDB.is_active == True
        ).first()
    except Exception as e:
        logger.error(f"Database error during WebSocket user lookup: {type(e).__name__}")
        user = None
    finally:
        db.close()

    if not user:
        logger.warning("WebSocket auth failed: user not found or inactive")
        try:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
        except Exception:
            pass
        return

    # 6. Authenticated — register with ConnectionManager
    await manager.connect(websocket, expires_at)
    try:
        # Send welcome message
        await websocket.send_json({
            "type": "connected",
            "message": "Connected to OpenPMX real-time feed",
            "predictor_trained": predictor.is_trained
        })

        # 7. Keep connection alive with prompt idle expiry bounded by remaining lifetime
        while True:
            now = datetime.utcnow()
            remaining = (expires_at - now).total_seconds()
            if remaining <= 0:
                logger.info(f"WebSocket session expired for user {payload['username']}")
                try:
                    await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
                except Exception:
                    pass
                break

            wait_timeout = min(35.0, remaining)
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=wait_timeout)
            except asyncio.TimeoutError:
                # Idle timeout: check if token expired
                if datetime.utcnow() >= expires_at:
                    logger.info(f"WebSocket session expired for user {payload['username']}")
                    try:
                        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
                    except Exception:
                        pass
                    break
                continue

            # Message received — check token expiry
            if datetime.utcnow() >= expires_at:
                logger.info(f"WebSocket session expired for user {payload['username']}")
                try:
                    await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication failed")
                except Exception:
                    pass
                break

            if data == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug(f"WebSocket connection error: {type(e).__name__}")
    finally:
        manager.disconnect(websocket)

@router.post("/ingest")
async def ingest_reading(
    reading: SensorReading,
    db: Session = Depends(get_db),
    edge_key = Depends(verify_edge_api_key)
):
    """
    Receive sensor readings from edge device (Raspberry Pi)
    Automatically scores, saves to database, and broadcasts to all dashboards
    """
    if not predictor.is_trained:
        raise HTTPException(
            status_code=503,
            detail="Predictor not trained yet. Call /train first."
        )
    logger.debug(f"Ingest received from {reading.machine_id} — B1:{reading.bearing1_rms} B2:{reading.bearing2_rms} B3:{reading.bearing3_rms} B4:{reading.bearing4_rms}")

    # Look up registered machine in database
    machine = db.query(MachineDB).filter(
        MachineDB.machine_id == reading.machine_id,
        MachineDB.is_active == True
    ).first()

    if not machine:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Machine '{reading.machine_id}' is not registered or is inactive"
        )

    # Run ML prediction
    result = predictor.predict(
        bearing1=reading.bearing1_rms,
        bearing2=reading.bearing2_rms,
        bearing3=reading.bearing3_rms,
        bearing4=reading.bearing4_rms
    )

    # Build message
    if result["overall_health"] >= 75:
        message = "All bearings healthy. No action required."
    elif result["overall_health"] >= 50:
        message = "Some bearings showing wear. Schedule inspection soon."
    elif result["overall_health"] >= 25:
        message = "Warning! Bearing degradation detected. Inspect immediately."
    else:
        message = "Critical! Imminent bearing failure. Stop machine now."

    # Save reading to database
    db_reading = SensorReadingDB(
        machine_id=reading.machine_id,
        timestamp=reading.timestamp,
        bearing1_rms=reading.bearing1_rms,
        bearing2_rms=reading.bearing2_rms,
        bearing3_rms=reading.bearing3_rms,
        bearing4_rms=reading.bearing4_rms,
        bearing1_health=result["bearings"]["bearing1"]["health_score"],
        bearing2_health=result["bearings"]["bearing2"]["health_score"],
        bearing3_health=result["bearings"]["bearing3"]["health_score"],
        bearing4_health=result["bearings"]["bearing4"]["health_score"],
        overall_health=result["overall_health"],
        alert=result["alert"],
        message=message
    )
    db.add(db_reading)

    # Save alert to database if triggered
    if result["alert"]:
        # Find which bearing is most critical
        critical_bearing = min(
            result["bearings"].items(),
            key=lambda x: x[1]["health_score"]
        )[0]
        db_alert = AlertDB(
            machine_id=reading.machine_id,
            timestamp=reading.timestamp,
            overall_health=result["overall_health"],
            message=message,
            bearing_affected=critical_bearing
        )
        db.add(db_alert)
    if result["alert"]:
        logger.warning(f"ALERT triggered for {reading.machine_id} — Health: {result['overall_health']}/100 — {message}")



 # Downtime detection
    # If health drops below 25 — machine is effectively down
    DOWNTIME_THRESHOLD = 25
    
    # Check if there's an active downtime event
    active_downtime = db.query(DowntimeEventDB).filter(
        DowntimeEventDB.machine_id == reading.machine_id,
        DowntimeEventDB.resolved == False
    ).first()

    if result["overall_health"] < DOWNTIME_THRESHOLD:
        # Machine is down — create downtime event if not already active
        if not active_downtime:
            db_downtime = DowntimeEventDB(
                machine_id=reading.machine_id,
                start_time=reading.timestamp,
                health_at_start=result["overall_health"],
                cause=message,
                resolved=False
            )
            db.add(db_downtime)
    else:
        # Machine is back up — resolve active downtime event
        if active_downtime:
            active_downtime.end_time = reading.timestamp
            duration = (reading.timestamp - active_downtime.start_time).total_seconds() / 60
            active_downtime.duration_minutes = round(duration, 2)
            active_downtime.resolved = True

        # Update machine last seen and health
    if machine:
        machine.last_seen = reading.timestamp
        machine.overall_health = result["overall_health"]
        machine.status = "critical" if result["alert"] else "healthy"

    db.commit()

    # Build response
    response = {
        "type": "reading",
        "machine_id": reading.machine_id,
        "timestamp": reading.timestamp.isoformat(),
        "overall_health": result["overall_health"],
        "alert": result["alert"],
        "bearings": result["bearings"],
        "message": message
    }

    # Send email alert if critical or warning — with scoped per-machine & per-alert-type cooldown
    if result["alert"]:
        try:
            import json
            import os
            from fastapi_mail import ConnectionConfig

            # Determine alert severity type
            alert_type = "critical" if result["overall_health"] < 25 else "warning"

            # Query per-machine alert configuration from database
            cfg = db.query(MachineAlertConfigDB).filter(
                MachineAlertConfigDB.machine_id == reading.machine_id
            ).first()

            recipients = []
            smtp_server = "smtp.gmail.com"
            smtp_port = 465
            smtp_username = ""
            use_ssl = True
            cooldown_hours = 1.0

            if cfg:
                try:
                    recipients = json.loads(cfg.emails) if cfg.emails else []
                except Exception:
                    recipients = [cfg.emails] if cfg.emails else []
                smtp_server = cfg.smtp_server or smtp_server
                smtp_port = cfg.smtp_port or smtp_port
                smtp_username = cfg.smtp_username or smtp_username
                use_ssl = cfg.use_ssl if cfg.use_ssl is not None else use_ssl
                cooldown_hours = float(cfg.cooldown_hours) if cfg.cooldown_hours else 1.0
            else:
                # Non-destructive fallback to legacy alert_config.json
                alert_cfg_file = get_read_path("alert_config.json")
                if os.path.exists(alert_cfg_file):
                    with open(alert_cfg_file, "r") as f:
                        legacy_cfg = json.load(f)
                    if legacy_cfg.get("machine_id", "machine_001") == reading.machine_id:
                        recipients = legacy_cfg.get("emails", [])
                        smtp_server = legacy_cfg.get("smtp_server", smtp_server)
                        smtp_port = int(legacy_cfg.get("smtp_port", smtp_port))
                        smtp_username = legacy_cfg.get("smtp_username", smtp_username)
                        use_ssl = bool(legacy_cfg.get("use_ssl", use_ssl))
                        cooldown_hours = float(legacy_cfg.get("cooldown_hours", 1.0))

            if recipients:
                # Check and atomically reserve cooldown slot for this (machine_id, alert_type)
                token = check_and_reserve_cooldown(
                    db=db,
                    machine_id=reading.machine_id,
                    alert_type=alert_type,
                    cooldown_hours=cooldown_hours
                )

                if token:
                    sent = False
                    try:
                        # Resolve SMTP credentials securely: environment takes precedence
                        password = (
                            os.getenv("SMTP_PASSWORD")
                            or os.getenv("MAIL_PASSWORD")
                            or ""
                        )
                        dynamic_conf = None
                        if smtp_username and password:
                            dynamic_conf = ConnectionConfig(
                                MAIL_USERNAME=smtp_username,
                                MAIL_PASSWORD=password,
                                MAIL_FROM=smtp_username,
                                MAIL_PORT=int(smtp_port),
                                MAIL_SERVER=smtp_server,
                                MAIL_FROM_NAME="OpenPMX Alert System",
                                MAIL_STARTTLS=False,
                                MAIL_SSL_TLS=bool(use_ssl),
                                USE_CREDENTIALS=True,
                                VALIDATE_CERTS=True
                            )

                        sent = await send_alert_email(
                            recipients=recipients,
                            machine_id=reading.machine_id,
                            overall_health=result["overall_health"],
                            message=message,
                            bearings=result["bearings"],
                            timestamp=reading.timestamp.isoformat(),
                            conf=dynamic_conf
                        )
                    except Exception as e:
                        logger.error(f"Email notification failed for machine {reading.machine_id}: {e}")
                        sent = False

                    if not sent:
                        # Concurrency-safe release of this specific reservation attempt
                        logger.warning(
                            f"Notification delivery unsuccessful for machine '{reading.machine_id}' "
                            f"(type: {alert_type}); safely releasing cooldown reservation"
                        )
                        release_cooldown_reservation(
                            db=db,
                            machine_id=reading.machine_id,
                            alert_type=alert_type,
                            token=token
                        )
                else:
                    logger.info(
                        f"Alert email cooldown active for machine '{reading.machine_id}', "
                        f"type '{alert_type}' ({cooldown_hours}h) — skipping alert email"
                    )
        except Exception as e:
            logger.error(f"Email notification failed for machine {reading.machine_id}: {e}")
            
    # Broadcast to ALL connected dashboards in real-time
    await manager.broadcast(response)

    return response

@router.post("/heartbeat", response_model=HeartbeatResponse)
async def record_heartbeat(
    heartbeat: AgentHeartbeat,
    db: Session = Depends(get_db),
    edge_key = Depends(verify_edge_api_key)
):
    """
    Receive operational heartbeat from edge agent.
    Updates machine last_seen timestamp and broadcasts operational status
    to dashboards via WebSocket without corrupting ML predictor state or sensor telemetry.
    """
    machine = db.query(MachineDB).filter(
        MachineDB.machine_id == heartbeat.machine_id,
        MachineDB.is_active == True
    ).first()

    if not machine:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Machine '{heartbeat.machine_id}' is not registered or is inactive"
        )

    # Update machine last_agent_heartbeat timestamp (preserves machine.last_seen strictly for sensor telemetry)
    machine.last_agent_heartbeat = heartbeat.timestamp
    db.commit()

    # Hardened operational payload for WebSocket dashboard clients
    # Strictly whitelist safe operational fields; omit unvalidated/arbitrary metadata
    ts_val = heartbeat.timestamp.isoformat() if isinstance(heartbeat.timestamp, datetime) else str(heartbeat.timestamp)
    safe_data = {
        "machine_id": str(heartbeat.machine_id),
        "agent_id": str(heartbeat.agent_id or "openpmx-edge-agent"),
        "timestamp": ts_val,
        "plc_status": str(heartbeat.plc_status),
        "plc_type": str(heartbeat.plc_type),
        "buffer_depth": int(heartbeat.buffer_depth or 0),
        "backend_connected": bool(heartbeat.backend_connected)
    }

    await manager.broadcast({
        "type": "heartbeat",
        "data": safe_data
    })

    return HeartbeatResponse(
        status="ok",
        machine_id=heartbeat.machine_id,
        timestamp=heartbeat.timestamp,
        acknowledged=True
    )

@router.get("/history/{machine_id}")
def get_history(
    machine_id: str,
    limit: int = 100,
    hours: int = None,
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):
    """Get readings for a machine with optional time range"""
    query = db.query(SensorReadingDB)\
        .filter(SensorReadingDB.machine_id == machine_id)

    if hours:
        from datetime import timedelta
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        query = query.filter(SensorReadingDB.timestamp >= cutoff)

    readings = query.order_by(SensorReadingDB.timestamp.desc())\
        .limit(limit)\
        .all()

    return {
        "machine_id": machine_id,
        "readings": [
            {
                "timestamp": r.timestamp.isoformat(),
                "overall_health": r.overall_health,
                "bearing1_health": r.bearing1_health,
                "bearing2_health": r.bearing2_health,
                "bearing3_health": r.bearing3_health,
                "bearing4_health": r.bearing4_health,
                "alert": r.alert
            }
            for r in reversed(readings)
        ]
    }

@router.get("/alerts/{machine_id}")
def get_alerts(machine_id: str, limit: int = 50, db: Session = Depends(get_db), current_user = Depends(get_current_user)):
    """Get recent alerts for a machine"""
    alerts = db.query(AlertDB)\
        .filter(AlertDB.machine_id == machine_id)\
        .order_by(AlertDB.timestamp.desc())\
        .limit(limit)\
        .all()

    return {
        "machine_id": machine_id,
        "alerts": [
            {
                "timestamp": a.timestamp.isoformat(),
                "overall_health": a.overall_health,
                "message": a.message,
                "bearing_affected": a.bearing_affected
            }
            for a in alerts
        ]
    }

@router.post("/predict", response_model=HealthResponse)
def predict_health(reading: SensorReading, current_user = Depends(get_current_user)):
    """Manual prediction endpoint — used by dashboard buttons"""
    if not predictor.is_trained:
        raise HTTPException(
            status_code=503,
            detail="Predictor not trained yet. Call /train first."
        )

    result = predictor.predict(
        bearing1=reading.bearing1_rms,
        bearing2=reading.bearing2_rms,
        bearing3=reading.bearing3_rms,
        bearing4=reading.bearing4_rms
    )

    if result["overall_health"] >= 75:
        message = "All bearings healthy. No action required."
    elif result["overall_health"] >= 50:
        message = "Some bearings showing wear. Schedule inspection soon."
    elif result["overall_health"] >= 25:
        message = "Warning! Bearing degradation detected. Inspect immediately."
    else:
        message = "Critical! Imminent bearing failure. Stop machine now."

    return HealthResponse(
        machine_id=reading.machine_id,
        timestamp=reading.timestamp,
        overall_health=result["overall_health"],
        alert=result["alert"],
        bearings=result["bearings"],
        message=message
    )

@router.post("/train")
def train_predictor(current_user = Depends(get_admin_user)):
    import os
    import sys
    import traceback

    if getattr(sys, 'frozen', False):
        base_dir = os.path.join(os.environ.get('APPDATA', os.path.expanduser('~')), 'OpenPMX')
    else:
        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    data_path = os.path.join(base_dir, "data")
    os.makedirs(data_path, exist_ok=True)
    
    # ... rest of function

    print(f"Looking for data at: {data_path}")
    print(f"Data path exists: {os.path.exists(data_path)}")

    if os.path.exists(data_path):
        print(f"Contents: {os.listdir(data_path)}")

    try:
        if not os.path.exists(data_path):
            os.makedirs(data_path, exist_ok=True)

        predictor.train(data_path)

        return {
            "status": "trained",
            "message": "Predictor trained successfully on NASA bearing dataset",
            "baseline_mean": predictor.baseline_mean.tolist(),
            "thresholds": predictor.dynamic_thresholds.tolist()
        }
    except Exception as e:
        print(f"Training error: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/upload-csv")
async def upload_csv(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user = Depends(get_admin_user)
):
    """
    Upload a CSV file with sensor data.
    Auto-detects sensor columns and trains model on manufacturer's own data.
    """
    # Read the uploaded file
    contents = await file.read()
    
    try:
        df = pd.read_csv(io.StringIO(contents.decode('utf-8')))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid CSV file: {str(e)}")

    # Check minimum rows
    if len(df) < 10:
        raise HTTPException(
            status_code=400,
            detail="CSV needs at least 10 rows of data"
        )

    # Auto-detect numeric sensor columns
    numeric_cols = df.select_dtypes(include=['float64', 'int64']).columns.tolist()
    
    # Remove timestamp-like columns
    sensor_cols = [c for c in numeric_cols if not any(
        t in c.lower() for t in ['time', 'date', 'index', 'id', 'unnamed']
    )]

    if len(sensor_cols) == 0:
        raise HTTPException(
            status_code=400,
            detail="No numeric sensor columns found in CSV"
        )

    # Limit to 4 columns for now
    sensor_cols = sensor_cols[:4]

    # Train model on uploaded data
    sensor_data = df[sensor_cols].dropna().values

    # Calculate baseline from first 50% of data
    split = max(int(len(sensor_data) * 0.5), 5)
    baseline = sensor_data[:split]

    baseline_mean = baseline.mean(axis=0)
    baseline_std = baseline.std(axis=0)
    dynamic_thresholds = baseline_mean + 3 * baseline_std

    # Pad to 4 sensors if less than 4 columns
    while len(baseline_mean) < 4:
        baseline_mean = list(baseline_mean) + [baseline_mean[0]]
        baseline_std = list(baseline_std) + [baseline_std[0]]
        dynamic_thresholds = list(dynamic_thresholds) + [dynamic_thresholds[0]]

    import numpy as np
    predictor.baseline_mean = np.array(baseline_mean[:4])
    predictor.baseline_std = np.array(baseline_std[:4])
    predictor.dynamic_thresholds = np.array(dynamic_thresholds[:4])
    predictor.is_trained = True

    # Return analysis results
    latest = sensor_data[-1]
    while len(latest) < 4:
        latest = list(latest) + [latest[0]]
    latest = latest[:4]

    result = predictor.predict(
        bearing1=float(latest[0]),
        bearing2=float(latest[1]),
        bearing3=float(latest[2]),
        bearing4=float(latest[3])
    )

    return {
        "status": "trained",
        "message": f"Model trained on {len(sensor_data)} rows of your data",
        "columns_detected": sensor_cols,
        "total_rows": len(df),
        "training_rows": split,
        "baseline_mean": predictor.baseline_mean.tolist(),
        "thresholds": predictor.dynamic_thresholds.tolist(),
        "latest_health": result
    }

@router.get("/downtime/{machine_id}")
def get_downtime(machine_id: str, limit: int = 20, db: Session = Depends(get_db), current_user = Depends(get_current_user)):
    """Get downtime events for a machine"""
    events = db.query(DowntimeEventDB)\
        .filter(DowntimeEventDB.machine_id == machine_id)\
        .order_by(DowntimeEventDB.start_time.desc())\
        .limit(limit)\
        .all()

    return {
        "machine_id": machine_id,
        "downtime_events": [
            {
                "id": e.id,
                "start_time": e.start_time.isoformat(),
                "end_time": e.end_time.isoformat() if e.end_time else None,
                "duration_minutes": e.duration_minutes,
                "cause": e.cause,
                "health_at_start": e.health_at_start,
                "resolved": e.resolved
            }
            for e in events
        ]
    }

@router.get("/oee/{machine_id}")
def get_oee(machine_id: str, hours: int = 24, db: Session = Depends(get_db), current_user = Depends(get_current_user)):
    """Calculate OEE for a machine over the last N hours"""
    from datetime import timedelta
    
    now = datetime.utcnow()
    start_time = now - timedelta(hours=hours)
    total_minutes = hours * 60

    # Get all downtime events in the period
    downtime_events = db.query(DowntimeEventDB).filter(
        DowntimeEventDB.machine_id == machine_id,
        DowntimeEventDB.start_time >= start_time
    ).all()

    # Calculate total downtime
    total_downtime = sum(
        e.duration_minutes for e in downtime_events
        if e.duration_minutes is not None
    )

    # Add ongoing downtime if machine is currently down
    active = db.query(DowntimeEventDB).filter(
        DowntimeEventDB.machine_id == machine_id,
        DowntimeEventDB.resolved == False
    ).first()

    if active:
        ongoing = (now - active.start_time).total_seconds() / 60
        total_downtime += ongoing

    # Calculate OEE components
    uptime_minutes = max(total_minutes - total_downtime, 0)
    availability = round((uptime_minutes / total_minutes) * 100, 1)

    # For now performance and quality default to 100%
    # These can be connected to production data later
    performance = 100.0
    quality = 100.0
    oee = round((availability / 100) * (performance / 100) * (quality / 100) * 100, 1)

    return {
        "machine_id": machine_id,
        "period_hours": hours,
        "oee": oee,
        "availability": availability,
        "performance": performance,
        "quality": quality,
        "total_downtime_minutes": round(total_downtime, 1),
        "uptime_minutes": round(uptime_minutes, 1),
        "downtime_events_count": len(downtime_events),
        "machine_currently_down": active is not None
    }

@router.post("/configure-alerts")
async def configure_alerts(
    request: dict,
    db: Session = Depends(get_db),
    current_user = Depends(get_admin_user)
):
    """Configure email settings for alerts per machine"""
    import json
    machine_id = request.get("machine_id") or "machine_001"

    # Validate machine is registered and active
    machine = db.query(MachineDB).filter(
        MachineDB.machine_id == machine_id,
        MachineDB.is_active == True
    ).first()
    if not machine:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Machine '{machine_id}' is not registered or is inactive"
        )

    emails = request.get("emails", [])
    if isinstance(emails, str):
        emails = [e.strip() for e in emails.split(",") if e.strip()]

    smtp_server = request.get("smtp_server", "smtp.gmail.com")
    try:
        smtp_port = int(request.get("smtp_port", 465))
    except (ValueError, TypeError):
        smtp_port = 465
    smtp_username = request.get("smtp_username", "")
    use_ssl = bool(request.get("use_ssl", True))
    try:
        cooldown_hours = float(request.get("cooldown_hours", 1.0))
    except (ValueError, TypeError):
        cooldown_hours = 1.0

    # Store in database per machine (passwords omitted from SQLite storage for security)
    cfg = db.query(MachineAlertConfigDB).filter(
        MachineAlertConfigDB.machine_id == machine_id
    ).first()

    if cfg:
        cfg.emails = json.dumps(emails)
        cfg.smtp_server = smtp_server
        cfg.smtp_port = smtp_port
        cfg.smtp_username = smtp_username
        cfg.use_ssl = use_ssl
        cfg.cooldown_hours = cooldown_hours
        cfg.updated_at = datetime.utcnow()
    else:
        cfg = MachineAlertConfigDB(
            machine_id=machine_id,
            emails=json.dumps(emails),
            smtp_server=smtp_server,
            smtp_port=smtp_port,
            smtp_username=smtp_username,
            use_ssl=use_ssl,
            cooldown_hours=cooldown_hours,
            updated_at=datetime.utcnow()
        )
        db.add(cfg)
    db.commit()

    return {
        "status": "configured",
        "machine_id": machine_id,
        "emails": emails,
        "smtp_server": smtp_server,
        "smtp_port": smtp_port,
        "smtp_username": smtp_username,
        "use_ssl": use_ssl,
        "cooldown_hours": cooldown_hours
    }

@router.get("/configure-alerts")
async def get_alert_config(
    machine_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user = Depends(get_admin_user)
):
    """Get current email configuration per machine or default machine"""
    import json
    import os
    target_machine = machine_id or "machine_001"

    # If machine_id was explicitly provided, validate it exists
    if machine_id is not None:
        machine = db.query(MachineDB).filter(
            MachineDB.machine_id == target_machine,
            MachineDB.is_active == True
        ).first()
        if not machine:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Machine '{target_machine}' is not registered or is inactive"
            )

    cfg = db.query(MachineAlertConfigDB).filter(
        MachineAlertConfigDB.machine_id == target_machine
    ).first()

    if cfg:
        try:
            emails = json.loads(cfg.emails) if cfg.emails else []
        except Exception:
            emails = [cfg.emails] if cfg.emails else []
        has_password = bool(os.getenv("SMTP_PASSWORD") or os.getenv("MAIL_PASSWORD"))
        return {
            "machine_id": cfg.machine_id,
            "emails": emails,
            "smtp_server": cfg.smtp_server,
            "smtp_port": cfg.smtp_port,
            "smtp_username": cfg.smtp_username,
            "smtp_password": "***" if has_password else "",
            "use_ssl": cfg.use_ssl,
            "cooldown_hours": cfg.cooldown_hours,
            "configured": bool(emails)
        }

    # Non-destructive fallback: check legacy alert_config.json
    alert_cfg_path = get_read_path("alert_config.json")
    if os.path.exists(alert_cfg_path):
        try:
            with open(alert_cfg_path, "r") as f:
                legacy = json.load(f)
            if not machine_id or legacy.get("machine_id", "machine_001") == target_machine:
                legacy_emails = legacy.get("emails", [])
                has_pw = bool(legacy.get("smtp_password") or os.getenv("SMTP_PASSWORD") or os.getenv("MAIL_PASSWORD"))
                return {
                    "machine_id": target_machine,
                    "emails": legacy_emails,
                    "smtp_server": legacy.get("smtp_server", "smtp.gmail.com"),
                    "smtp_port": int(legacy.get("smtp_port", 465)),
                    "smtp_username": legacy.get("smtp_username", ""),
                    "smtp_password": "***" if has_pw else "",
                    "use_ssl": bool(legacy.get("use_ssl", True)),
                    "cooldown_hours": float(legacy.get("cooldown_hours", 1.0)),
                    "configured": bool(legacy_emails)
                }
        except Exception:
            pass

    return {
        "machine_id": target_machine,
        "emails": [],
        "configured": False
    }

@router.post("/test-alert")
async def test_alert(email: str, current_user = Depends(get_admin_user)):
    """Send a test alert email"""
    try:
        success = await send_alert_email(
            recipients=[email],
            machine_id="machine_001",
            overall_health=0.0,
            message="Critical! Imminent bearing failure. Stop machine now.",
            bearings={
                "bearing1": {"health_score": 80.5, "status": "healthy"},
                "bearing2": {"health_score": 85.7, "status": "healthy"},
                "bearing3": {"health_score": 0.0, "status": "critical"},
                "bearing4": {"health_score": 38.7, "status": "warning"}
            },
            timestamp="2026-01-15T08:30:00"
        )
        if not success:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to send test alert email: SMTP service unavailable or unconfigured"
            )
        return {"status": "sent", "email": email}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Test alert email delivery failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send test alert email"
        )


@router.post("/generate-work-order")
async def create_work_order(reading: SensorReading, current_user = Depends(get_technician_or_admin)):
    """Generate a PDF maintenance work order"""
    if not predictor.is_trained:
        raise HTTPException(status_code=503, detail="Predictor not trained yet")

    result = predictor.predict(
        bearing1=reading.bearing1_rms,
        bearing2=reading.bearing2_rms,
        bearing3=reading.bearing3_rms,
        bearing4=reading.bearing4_rms
    )

    if result["overall_health"] >= 75:
        message = "All bearings healthy. No action required."
    elif result["overall_health"] >= 50:
        message = "Some bearings showing wear. Schedule inspection soon."
    elif result["overall_health"] >= 25:
        message = "Warning! Bearing degradation detected. Inspect immediately."
    else:
        message = "Critical! Imminent bearing failure. Stop machine now."

    pdf_path = generate_work_order(
        machine_id=reading.machine_id,
        overall_health=result["overall_health"],
        message=message,
        bearings=result["bearings"],
        timestamp=reading.timestamp.isoformat()
    )

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=os.path.basename(pdf_path)
    )

@router.post("/cleanup-database")
def cleanup_database(days_to_keep: int = 90, current_user = Depends(get_admin_user)):
    """Manually trigger database cleanup"""
    try:
        from app.core.database import cleanup_old_data
        result = cleanup_old_data(days_to_keep=days_to_keep)
        logger.info(f"Manual database cleanup triggered: {result}")
        return {
            "status": "success",
            "message": f"Deleted data older than {days_to_keep} days",
            **result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/database-stats")
def database_stats(db: Session = Depends(get_db), current_user = Depends(get_admin_user)):
    """Get database size and record counts"""
    import os
    
    readings_count = db.query(SensorReadingDB).count()
    alerts_count = db.query(AlertDB).count()
    downtime_count = db.query(DowntimeEventDB).count()
    
    # Get database file size
    db_path = os.path.join(os.path.dirname(__file__), 
                           "..", "..", "data", "openpmx.db")
    db_path = os.path.abspath(db_path)
    db_size_mb = os.path.getsize(db_path) / (1024 * 1024) if os.path.exists(db_path) else 0

    return {
        "readings_count": readings_count,
        "alerts_count": alerts_count,
        "downtime_events_count": downtime_count,
        "database_size_mb": round(db_size_mb, 2),
        "database_path": db_path
    }

@router.get("/config")
def get_config(current_user = Depends(get_current_user)):
    """Get current configuration"""
    from app.core.config import config
    # Return config without sensitive data
    safe_config = {
        "machine": config["machine"],
        "backend": config["backend"],
        "database": {"retention_days": config["database"]["retention_days"]},
        "model": config["model"],
        "alerts": {"downtime_threshold": config["alerts"]["downtime_threshold"],
                   "email_cooldown_hours": config["alerts"]["email_cooldown_hours"]},
        "edge": config["edge"],
        "dashboard": config["dashboard"]
    }
    return safe_config

@router.get("/machines")
def get_machines(db: Session = Depends(get_db), current_user = Depends(get_current_user)):
    """Get all registered machines"""
    machines = db.query(MachineDB).filter(MachineDB.is_active == True).all()
    return {
        "machines": [
            {
                "machine_id": m.machine_id,
                "name": m.name,
                "location": m.location,
                "description": m.description,
                "overall_health": m.overall_health,
                "status": m.status,
                "last_seen": m.last_seen.isoformat() if m.last_seen else None,
                "last_agent_heartbeat": m.last_agent_heartbeat.isoformat() if getattr(m, "last_agent_heartbeat", None) else None,
                "created_at": m.created_at.isoformat()
            }
            for m in machines
        ]
    }

@router.post("/machines")
def register_machine(
    machine_id: str,
    name: str,
    location: str = "",
    description: str = "",
    db: Session = Depends(get_db),
    current_user = Depends(get_admin_user)
):
    """Register a new machine"""
    # Check if already exists
    existing = db.query(MachineDB).filter(
        MachineDB.machine_id == machine_id
    ).first()

    if existing:
        existing.name = name
        existing.location = location
        existing.description = description
        existing.is_active = True
        db.commit()
        return {"status": "updated", "machine_id": machine_id}

    machine = MachineDB(
        machine_id=machine_id,
        name=name,
        location=location,
        description=description
    )
    db.add(machine)
    db.commit()
    logger.info(f"New machine registered: {machine_id} — {name}")
    return {"status": "registered", "machine_id": machine_id}

@router.delete("/machines/{machine_id}")
def delete_machine(machine_id: str, db: Session = Depends(get_db), current_user = Depends(get_admin_user)):
    """Deactivate a machine"""
    machine = db.query(MachineDB).filter(
        MachineDB.machine_id == machine_id
    ).first()
    if not machine:
        raise HTTPException(status_code=404, detail="Machine not found")
    machine.is_active = False
    db.commit()
    return {"status": "deactivated", "machine_id": machine_id}

@router.get("/version")
def get_current_version():
    """Get current version"""
    return {"version": get_version()}

@router.get("/check-updates")
async def check_updates(current_user = Depends(get_current_user)):
    """Check GitHub for latest version"""
    return await check_for_updates()

@router.post("/generate-monthly-report")
async def create_monthly_report(
    machine_id: str = "machine_001",
    hourly_rate: float = 1000,
    repair_cost: float = 5000,
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):
    """Generate a monthly PDF maintenance report"""
    import os

    # Get OEE data
    from datetime import timedelta
    now = datetime.utcnow()
    start_time = now - timedelta(days=30)
    total_minutes = 30 * 24 * 60

    downtime_events_db = db.query(DowntimeEventDB).filter(
        DowntimeEventDB.machine_id == machine_id,
        DowntimeEventDB.start_time >= start_time
    ).all()

    total_downtime = sum(e.duration_minutes for e in downtime_events_db if e.duration_minutes)
    uptime_minutes = max(total_minutes - total_downtime, 0)
    availability = round((uptime_minutes / total_minutes) * 100, 1)
    oee = round((availability / 100) * 100, 1)

    oee_data = {
        "oee": oee,
        "availability": availability,
        "uptime_minutes": uptime_minutes,
        "total_downtime_minutes": total_downtime,
        "downtime_events_count": len(downtime_events_db)
    }

    # Get downtime events
    downtime_list = [
        {
            "start_time": e.start_time.isoformat(),
            "duration_minutes": e.duration_minutes,
            "resolved": e.resolved,
            "cause": e.cause
        }
        for e in downtime_events_db
    ]

    # Get alerts
    alerts_db = db.query(AlertDB).filter(
        AlertDB.machine_id == machine_id,
        AlertDB.timestamp >= start_time
    ).order_by(AlertDB.timestamp.desc()).limit(20).all()

    alerts_list = [
        {
            "timestamp": a.timestamp.isoformat(),
            "overall_health": a.overall_health,
            "bearing_affected": a.bearing_affected,
            "message": a.message
        }
        for a in alerts_db
    ]

    # Get readings count
    readings_count = db.query(SensorReadingDB).filter(
        SensorReadingDB.machine_id == machine_id,
        SensorReadingDB.timestamp >= start_time
    ).count()

    # Generate PDF
    pdf_path = generate_monthly_report(
        machine_id=machine_id,
        oee_data=oee_data,
        downtime_events=downtime_list,
        alerts=alerts_list,
        readings_count=readings_count,
        hourly_rate=hourly_rate,
        repair_cost=repair_cost
    )

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=os.path.basename(pdf_path)
    )

@router.get("/plc-config")
def get_plc_config(auth = Depends(verify_edge_or_admin)):
    """Get current PLC configuration"""
    import json
    import os
    config_path = get_read_path("plc_config.json")
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            return json.load(f)
    return {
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
        }
    }

@router.post("/plc-config")
def save_plc_config(config: dict, current_user = Depends(get_admin_user)):
    """Save PLC configuration"""
    import json
    import time
    
    # Add timestamp so edge agent knows config changed
    config["updated_at"] = time.time()
    
    write_path = get_write_path("plc_config.json")
    with open(write_path, "w") as f:
        json.dump(config, f, indent=2)
    logger.info(f"PLC config saved: {config.get('plc_type')} at {config.get('plc_ip')}")
    return {"status": "saved", "config": config}

@router.post("/browse-plc-tags")
async def browse_plc_tags(config: dict, current_user = Depends(get_admin_user)):
    """
    Connect to PLC and return list of available tags
    """
    plc_type = config.get("plc_type")
    plc_ip = config.get("plc_ip")
    plc_slot = config.get("plc_slot", 0)

    if not plc_ip:
        raise HTTPException(status_code=400, detail="PLC IP address required")

    # Test mode
    if plc_ip == "0.0.0.0":
        print("TEST MODE - returning simulated tags")
        test_tags = [
            {"name": "Machine_Insight_B1", "type": "REAL", "dimensions": 0},
            {"name": "Machine_Insight_B2", "type": "REAL", "dimensions": 0},
            {"name": "Machine_Insight_B3", "type": "REAL", "dimensions": 0},
            {"name": "Machine_Insight_B4", "type": "REAL", "dimensions": 0},
            {"name": "Motor_Temperature", "type": "REAL", "dimensions": 0},
            {"name": "Pump_Pressure", "type": "REAL", "dimensions": 0},
            {"name": "Conveyor_Speed", "type": "REAL", "dimensions": 0},
            {"name": "Vibration_X", "type": "REAL", "dimensions": 0},
            {"name": "Vibration_Y", "type": "REAL", "dimensions": 0},
            {"name": "Current_Draw", "type": "REAL", "dimensions": 0},
        ]
        return {"status": "connected", "tags": test_tags, "count": len(test_tags)}

    if plc_type == "allen_bradley":
        try:
            from pycomm3 import LogixDriver
            tags = []
            with LogixDriver(f"{plc_ip}/{plc_slot}", init_tags=True, init_program_tags=True) as plc:
                if not plc.connected:
                    raise HTTPException(status_code=500, detail=f"Could not connect to PLC at {plc_ip}")
                plc_tags = plc.get_tag_list()
                for tag in plc_tags:
                    tags.append({
                        "name": tag.tag_name,
                        "type": str(tag.data_type),
                        "dimensions": tag.dimensions
                    })
            logger.info(f"Found {len(tags)} tags on PLC {plc_ip}")
            return {"status": "connected", "tags": tags, "count": len(tags)}
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"PLC connection failed: {str(e)}")

    elif plc_type == "modbus":
        tags = [{"name": str(i), "type": "HOLDING_REGISTER", "dimensions": 0}
                for i in range(1, 101)]
        return {"status": "connected", "tags": tags, "count": len(tags)}

    elif plc_type == "opcua":
        try:
            from asyncua.sync import Client
            endpoint = config.get("opcua_endpoint")
            tags = []
            with Client(url=endpoint) as client:
                root = client.get_root_node()
                objects = root.get_child(["0:Objects"])
                for node in objects.get_children():
                    try:
                        name = node.read_browse_name().Name
                        tags.append({
                            "name": f"ns=2;s={name}",
                            "type": "OPC-UA Node",
                            "dimensions": 0
                        })
                    except Exception:
                        pass
            return {"status": "connected", "tags": tags, "count": len(tags)}
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"OPC-UA connection failed: {str(e)}")

    else:
        raise HTTPException(status_code=400, detail="Unsupported PLC type for tag browsing")


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: int,
    acknowledged_by: str,
    note: str = "",
    db: Session = Depends(get_db),
    current_user = Depends(get_technician_or_admin)
):
    """Acknowledge an alert"""
    alert = db.query(AlertDB).filter(AlertDB.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.acknowledged = True
    alert.acknowledged_by = acknowledged_by
    alert.acknowledged_at = datetime.utcnow()
    alert.acknowledgement_note = note
    db.commit()

    logger.info(f"Alert {alert_id} acknowledged by {acknowledged_by}")
    return {"status": "acknowledged", "alert_id": alert_id}

@router.get("/alerts/{machine_id}/unacknowledged")
def get_unacknowledged_alerts(machine_id: str, db: Session = Depends(get_db), current_user = Depends(get_current_user)):
    """Get unacknowledged alerts for a machine"""
    alerts = db.query(AlertDB).filter(
        AlertDB.machine_id == machine_id,
        AlertDB.acknowledged == False
    ).order_by(AlertDB.timestamp.desc()).all()

    return {
        "machine_id": machine_id,
        "unacknowledged_count": len(alerts),
        "alerts": [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat(),
                "overall_health": a.overall_health,
                "message": a.message,
                "bearing_affected": a.bearing_affected
            }
            for a in alerts
        ]
    }

@router.get("/thresholds")
def get_thresholds(current_user = Depends(get_current_user)):
    """Get current sensor thresholds"""
    if not predictor.is_trained:
        raise HTTPException(status_code=503, detail="Predictor not trained yet")
    
    return {
        "baseline_mean": predictor.baseline_mean.tolist(),
        "dynamic_thresholds": predictor.dynamic_thresholds.tolist(),
        "bearings": {
            f"bearing{i+1}": {
                "baseline_mean": round(float(predictor.baseline_mean[i]), 4),
                "threshold": round(float(predictor.dynamic_thresholds[i]), 4)
            }
            for i in range(4)
        }
    }

@router.post("/thresholds")
def update_thresholds(thresholds: dict, current_user = Depends(get_admin_user)):
    """Update sensor thresholds manually"""
    import numpy as np
    
    if not predictor.is_trained:
        raise HTTPException(status_code=503, detail="Predictor not trained yet")

    try:
        new_thresholds = [
            float(thresholds.get("bearing1", predictor.dynamic_thresholds[0])),
            float(thresholds.get("bearing2", predictor.dynamic_thresholds[1])),
            float(thresholds.get("bearing3", predictor.dynamic_thresholds[2])),
            float(thresholds.get("bearing4", predictor.dynamic_thresholds[3]))
        ]
        predictor.dynamic_thresholds = np.array(new_thresholds)
        predictor.save_model()
        logger.info(f"Thresholds updated: {new_thresholds}")
        return {
            "status": "updated",
            "thresholds": new_thresholds
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/notes/{machine_id}")
def get_notes(machine_id: str, limit: int = 50, db: Session = Depends(get_db), current_user = Depends(get_current_user)):
    """Get maintenance notes for a machine"""
    notes = db.query(MachineNoteDB)\
        .filter(MachineNoteDB.machine_id == machine_id)\
        .order_by(MachineNoteDB.created_at.desc())\
        .limit(limit)\
        .all()
    return {
        "machine_id": machine_id,
        "notes": [
            {
                "id": n.id,
                "note": n.note,
                "author": n.author,
                "category": n.category,
                "created_at": n.created_at.isoformat()
            }
            for n in notes
        ]
    }

@router.post("/notes/{machine_id}")
def add_note(
        machine_id: str,
        note: str,
        author: str,
        category: str = "general",
        db: Session = Depends(get_db),
        current_user = Depends(get_technician_or_admin)
    ):
        """Add a maintenance note for a machine"""
        db_note = MachineNoteDB(
            machine_id=machine_id,
            note=note,
            author=author,
            category=category
        )
        db.add(db_note)
        db.commit()
        logger.info(f"Note added for {machine_id} by {author}")
        return {"status": "added", "machine_id": machine_id}

@router.delete("/notes/{note_id}")
def delete_note(note_id: int, db: Session = Depends(get_db), current_user = Depends(get_admin_user)):
        """Delete a maintenance note"""
        note = db.query(MachineNoteDB).filter(MachineNoteDB.id == note_id).first()
        if not note:
            raise HTTPException(status_code=404, detail="Note not found")
        db.delete(note)
        db.commit()
        return {"status": "deleted"}


@router.get("/export/{machine_id}")
def export_data(
    machine_id: str,
    hours: int = 24,
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):
    """Export sensor readings to CSV"""
    from datetime import timedelta

    cutoff = datetime.utcnow() - timedelta(hours=hours)
    readings = db.query(SensorReadingDB)\
        .filter(
            SensorReadingDB.machine_id == machine_id,
            SensorReadingDB.timestamp >= cutoff
        )\
        .order_by(SensorReadingDB.timestamp.asc())\
        .all()

    # Create CSV in memory
    output = io.StringIO()
    writer = csv.writer(output)

    # Header
    writer.writerow([
        "Timestamp", "Machine ID",
        "Bearing 1 RMS", "Bearing 2 RMS", "Bearing 3 RMS", "Bearing 4 RMS",
        "Bearing 1 Health", "Bearing 2 Health", "Bearing 3 Health", "Bearing 4 Health",
        "Overall Health", "Alert", "Message"
    ])

    # Data rows
    for r in readings:
        writer.writerow([
            r.timestamp.isoformat(),
            r.machine_id,
            r.bearing1_rms, r.bearing2_rms, r.bearing3_rms, r.bearing4_rms,
            r.bearing1_health, r.bearing2_health, r.bearing3_health, r.bearing4_health,
            r.overall_health,
            "Yes" if r.alert else "No",
            r.message
        ])

    output.seek(0)
    filename = f"openpmx_{machine_id}_{hours}h_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )