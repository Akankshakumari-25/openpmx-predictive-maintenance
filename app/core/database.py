from sqlalchemy import create_engine, Column, Float, String, Boolean, DateTime, Integer, UniqueConstraint
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
import os

# Database file location
import sys

def get_base_dir():
    if getattr(sys, 'frozen', False):
        return os.path.join(os.environ.get('APPDATA', os.path.expanduser('~')), 'OpenPMX')
    else:
        return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

BASE_DIR = get_base_dir()
DB_PATH = os.path.join(BASE_DIR, "data", "openpmx.db")
os.makedirs(os.path.join(BASE_DIR, "data"), exist_ok=True)

# Create engine
engine = create_engine(f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False})

# Base class for models
Base = declarative_base()

# Session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# --- Database Models ---

class SensorReadingDB(Base):
    __tablename__ = "readings"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    bearing1_rms = Column(Float)
    bearing2_rms = Column(Float)
    bearing3_rms = Column(Float)
    bearing4_rms = Column(Float)
    bearing1_health = Column(Float)
    bearing2_health = Column(Float)
    bearing3_health = Column(Float)
    bearing4_health = Column(Float)
    overall_health = Column(Float)
    alert = Column(Boolean, default=False)
    message = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)

class AlertDB(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    overall_health = Column(Float)
    message = Column(String)
    bearing_affected = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)
        # New acknowledgement fields
    acknowledged = Column(Boolean, default=False)
    acknowledged_by = Column(String, nullable=True)
    acknowledged_at = Column(DateTime, nullable=True)
    acknowledgement_note = Column(String, nullable=True)

class DowntimeEventDB(Base):
    __tablename__ = "downtime_events"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, index=True)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime, nullable=True)
    duration_minutes = Column(Float, nullable=True)
    cause = Column(String, nullable=True)
    health_at_start = Column(Float, nullable=True)
    resolved = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class MachineDB(Base):
    __tablename__ = "machines"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, unique=True, index=True)
    name = Column(String)
    location = Column(String, nullable=True)
    description = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, nullable=True)
    last_agent_heartbeat = Column(DateTime, nullable=True)
    overall_health = Column(Float, nullable=True)
    status = Column(String, default="unknown")

class UserDB(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    role = Column(String, default="viewer")  # admin, technician, viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login = Column(DateTime, nullable=True)

class MachineNoteDB(Base):
    __tablename__ = "machine_notes"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, index=True)
    note = Column(String)
    author = Column(String)
    category = Column(String, default="general")  # general, maintenance, repair, inspection
    created_at = Column(DateTime, default=datetime.utcnow)

class MachineAlertConfigDB(Base):
    __tablename__ = "alert_configurations"

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, unique=True, index=True, nullable=False)
    emails = Column(String, nullable=False)  # JSON-encoded list of email addresses
    smtp_server = Column(String, default="smtp.gmail.com")
    smtp_port = Column(Integer, default=465)
    smtp_username = Column(String, nullable=True)
    # Note: smtp_password is not stored in plaintext in SQLite per security policy.
    # Credentials are protected and resolved from environment or secure storage.
    use_ssl = Column(Boolean, default=True)
    cooldown_hours = Column(Float, default=1.0)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class AlertCooldownDB(Base):
    __tablename__ = "alert_cooldowns"
    __table_args__ = (
        UniqueConstraint("machine_id", "alert_type", name="uq_machine_alert_type"),
    )

    id = Column(Integer, primary_key=True, index=True)
    machine_id = Column(String, index=True, nullable=False)
    alert_type = Column(String, index=True, nullable=False)  # "critical", "warning", "downtime"
    last_sent = Column(DateTime, default=datetime.utcnow, nullable=False)
    reservation_token = Column(String, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

def check_and_reserve_cooldown(
    db,
    machine_id: str,
    alert_type: str = "critical",
    cooldown_hours: float = 1.0
):
    """
    Atomically check if cooldown has expired and reserve the notification slot.
    Uses unique (machine_id, alert_type) constraint, atomic SQL update, and reservation tokens.
    Returns a unique reservation token (str) if slot reserved (truthy), None if suppressed (falsy).
    """
    import uuid
    from datetime import timedelta
    from sqlalchemy.exc import IntegrityError, OperationalError

    now = datetime.utcnow()
    cutoff = now - timedelta(hours=cooldown_hours)
    token = uuid.uuid4().hex

    try:
        existing = db.query(AlertCooldownDB).filter(
            AlertCooldownDB.machine_id == machine_id,
            AlertCooldownDB.alert_type == alert_type
        ).first()

        if existing is not None:
            # Atomic conditional update: only succeeds if cooldown has expired
            updated = db.query(AlertCooldownDB).filter(
                AlertCooldownDB.machine_id == machine_id,
                AlertCooldownDB.alert_type == alert_type,
                AlertCooldownDB.last_sent <= cutoff
            ).update({"last_sent": now, "updated_at": now, "reservation_token": token})
            db.commit()
            return token if updated > 0 else None
        else:
            # First alert for this machine and type: attempt atomic insertion
            try:
                new_entry = AlertCooldownDB(
                    machine_id=machine_id,
                    alert_type=alert_type,
                    last_sent=now,
                    updated_at=now,
                    reservation_token=token
                )
                db.add(new_entry)
                db.commit()
                return token
            except IntegrityError:
                db.rollback()
                return None

    except OperationalError as e:
        db.rollback()
        print(f"Database operational error in cooldown check: {e}")
        return None
    except Exception as e:
        db.rollback()
        print(f"Error in check_and_reserve_cooldown: {e}")
        return None

def release_cooldown_reservation(
    db,
    machine_id: str,
    alert_type: str = "critical",
    token: str = None
) -> bool:
    """
    Safely and concurrency-reliably releases a cooldown reservation if and only if
    the database record still holds the matching reservation token.
    If another request or cycle has updated the record in the meantime, this is a safe no-op.
    """
    if not token:
        return False

    try:
        from sqlalchemy.exc import OperationalError
    except (ImportError, AttributeError):
        import sqlite3
        OperationalError = sqlite3.OperationalError
    try:
        from sqlalchemy import text
    except (ImportError, AttributeError):
        text = lambda s: s

    try:
        deleted = db.query(AlertCooldownDB).filter(
            AlertCooldownDB.machine_id == machine_id,
            AlertCooldownDB.alert_type == alert_type,
            AlertCooldownDB.reservation_token == token
        ).delete(synchronize_session=False)
        db.commit()
        return bool(deleted > 0)
    except OperationalError as e:
        db.rollback()
        print(f"Database operational error releasing cooldown for {machine_id}: {e}")
        return False
    except Exception as e:
        db.rollback()
        print(f"Error releasing cooldown for {machine_id}: {e}")
        return False

def migrate_legacy_alert_config(db):
    """
    Safely and non-destructively migrate legacy alert_config.json if database table is empty.
    Preserves existing alert_config.json on disk untouched.
    Idempotent: does nothing if alert_configurations table already has records.
    """
    import json
    from app.core.config import get_read_path
    try:
        count = db.query(MachineAlertConfigDB).count()
        if count == 0:
            cfg_path = get_read_path("alert_config.json")
            if os.path.exists(cfg_path):
                with open(cfg_path, "r") as f:
                    legacy_cfg = json.load(f)
                emails = legacy_cfg.get("emails", [])
                if emails:
                    target_machine = legacy_cfg.get("machine_id") or "machine_001"
                    raw_emails = json.dumps(emails) if isinstance(emails, list) else json.dumps([str(emails)])
                    db_cfg = MachineAlertConfigDB(
                        machine_id=target_machine,
                        emails=raw_emails,
                        smtp_server=legacy_cfg.get("smtp_server", "smtp.gmail.com"),
                        smtp_port=int(legacy_cfg.get("smtp_port", 465)),
                        smtp_username=legacy_cfg.get("smtp_username", ""),
                        use_ssl=bool(legacy_cfg.get("use_ssl", True)),
                        cooldown_hours=1.0
                    )
                    db.add(db_cfg)
                    db.commit()
                    print(f"Migrated legacy alert_config.json to database for {target_machine}")
    except Exception as e:
        db.rollback()
        print(f"Legacy alert configuration migration skipped or failed: {e}")

def migrate_alert_cooldowns_schema(target_engine=None):
    """
    Ensure the reservation_token column exists on alert_cooldowns for existing databases.
    Idempotent and safe to run repeatedly.
    Preserves all existing cooldown rows and timestamps.
    """
    eng = target_engine or engine
    if eng is None:
        return

    try:
        from sqlalchemy.exc import OperationalError
    except (ImportError, AttributeError):
        import sqlite3
        OperationalError = sqlite3.OperationalError
    try:
        from sqlalchemy import text
    except (ImportError, AttributeError):
        text = lambda s: s

    is_engine = hasattr(eng, "connect")
    conn = eng.connect() if is_engine else eng
    try:
        query = text("PRAGMA table_info(alert_cooldowns)") if is_engine else "PRAGMA table_info(alert_cooldowns)"
        res = conn.execute(query)
        rows = res.fetchall() if hasattr(res, "fetchall") else list(res)
        if rows:
            col_names = [row[1] for row in rows]
            if "reservation_token" not in col_names:
                alter_cmd = text("ALTER TABLE alert_cooldowns ADD COLUMN reservation_token TEXT") if is_engine else "ALTER TABLE alert_cooldowns ADD COLUMN reservation_token TEXT"
                try:
                    conn.execute(alter_cmd)
                    if hasattr(conn, "commit"):
                        conn.commit()
                    print("Migrated alert_cooldowns schema: added reservation_token column")
                except OperationalError as e:
                    if "duplicate column name" in str(e).lower():
                        pass
                    else:
                        raise
                except Exception as e:
                    if "duplicate column name" in str(e).lower():
                        pass
                    else:
                        raise
    finally:
        if is_engine and hasattr(conn, "close"):
            conn.close()

def migrate_machines_schema(target_engine=None):
    """
    Ensure the last_agent_heartbeat column exists on machines for existing databases.
    Idempotent and safe to run repeatedly.
    Preserves all existing machine rows, timestamps, and last_seen values.
    """
    eng = target_engine or engine
    if eng is None:
        return

    try:
        from sqlalchemy.exc import OperationalError
    except (ImportError, AttributeError):
        import sqlite3
        OperationalError = sqlite3.OperationalError
    try:
        from sqlalchemy import text
    except (ImportError, AttributeError):
        text = lambda s: s

    is_engine = hasattr(eng, "connect")
    conn = eng.connect() if is_engine else eng
    try:
        query = text("PRAGMA table_info(machines)") if is_engine else "PRAGMA table_info(machines)"
        res = conn.execute(query)
        rows = res.fetchall() if hasattr(res, "fetchall") else list(res)
        if rows:
            col_names = [row[1] for row in rows]
            if "last_agent_heartbeat" not in col_names:
                alter_cmd = text("ALTER TABLE machines ADD COLUMN last_agent_heartbeat DATETIME") if is_engine else "ALTER TABLE machines ADD COLUMN last_agent_heartbeat DATETIME"
                try:
                    conn.execute(alter_cmd)
                    if hasattr(conn, "commit"):
                        conn.commit()
                    print("Migrated machines schema: added last_agent_heartbeat column")
                except OperationalError as e:
                    if "duplicate column name" in str(e).lower():
                        pass
                    else:
                        raise
                except Exception as e:
                    if "duplicate column name" in str(e).lower():
                        pass
                    else:
                        raise
    finally:
        if is_engine and hasattr(conn, "close"):
            conn.close()

def init_db():
    """Create all tables, migrate legacy config, and create default admin user"""
    Base.metadata.create_all(bind=engine)
    migrate_alert_cooldowns_schema(engine)
    migrate_machines_schema(engine)
    print(f"Database initialized at: {DB_PATH}")
    
    db = SessionLocal()
    try:
        from app.core.auth import get_password_hash, verify_password
        
        # Idempotent legacy migration if needed
        migrate_legacy_alert_config(db)

        user_count = db.query(UserDB).count()
        if user_count == 0:
            # Create default admin
            hashed = get_password_hash("admin123")
            admin = UserDB(
                username="admin",
                email="admin@openpmx.io",
                hashed_password=hashed,
                role="admin",
                is_active=True
            )
            db.add(admin)
            db.commit()
            print("Default admin user created")
            print(f"Password hash: {hashed[:20]}...")
            
            # Verify the password works immediately
            test = verify_password("admin123", hashed)
            print(f"Password verification test: {test}")
        else:
            print(f"Users already exist: {user_count}")
            
    except Exception as e:
        print(f"Could not create default admin: {e}")
        import traceback
        traceback.print_exc()
    finally:
        db.close()

def get_db():
    """Get database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def cleanup_old_data(days_to_keep: int = 90):
    """
    Delete readings and alerts older than N days
    Runs automatically to prevent database from growing too large
    """
    from datetime import timedelta
    
    db = SessionLocal()
    try:
        cutoff_date = datetime.utcnow() - timedelta(days=days_to_keep)
        
        # Delete old readings
        old_readings = db.query(SensorReadingDB)\
            .filter(SensorReadingDB.created_at < cutoff_date)\
            .count()
        
        db.query(SensorReadingDB)\
            .filter(SensorReadingDB.created_at < cutoff_date)\
            .delete()

        # Delete old alerts
        old_alerts = db.query(AlertDB)\
            .filter(AlertDB.created_at < cutoff_date)\
            .count()
        
        db.query(AlertDB)\
            .filter(AlertDB.created_at < cutoff_date)\
            .delete()

        # Delete old resolved downtime events
        old_downtime = db.query(DowntimeEventDB)\
            .filter(
                DowntimeEventDB.created_at < cutoff_date,
                DowntimeEventDB.resolved == True
            ).count()

        db.query(DowntimeEventDB)\
            .filter(
                DowntimeEventDB.created_at < cutoff_date,
                DowntimeEventDB.resolved == True
            ).delete()

        db.commit()

        print(f"Database cleanup complete:")
        print(f"  Deleted {old_readings} old readings")
        print(f"  Deleted {old_alerts} old alerts")
        print(f"  Deleted {old_downtime} old downtime events")

        return {
            "deleted_readings": old_readings,
            "deleted_alerts": old_alerts,
            "deleted_downtime": old_downtime,
            "cutoff_date": cutoff_date.isoformat()
        }
    except Exception as e:
        db.rollback()
        print(f"Cleanup failed: {e}")
        raise e
    finally:
        db.close()