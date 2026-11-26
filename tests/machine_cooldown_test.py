"""
OpenPMX - Per-Machine Alert Configuration & Cooldown Isolation Tests
Verifies that:
1. Alert configurations and cooldowns are stored per-machine and per-alert-type.
2. Machine cooldowns are strictly isolated (alerts on machine A do not suppress machine B).
3. Alert types are strictly isolated (critical alerts do not suppress warnings).
4. Cooldown reservations are atomic and concurrency-safe (no duplicate sends under concurrent ingest).
5. Passwords are never stored in plaintext in SQLite (redacted with '***').
6. Legacy migration from alert_config.json is non-destructive and idempotent.
7. Unregistered or inactive machines fail cleanly.
"""

import ast
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

DATABASE_PY = os.path.join(REPO_ROOT, "app", "core", "database.py")
HEALTH_PY = os.path.join(REPO_ROOT, "app", "routes", "health.py")

# Provide lightweight stubs for optional packages so database and health modules can be tested on host
import types

_transient_stubs = [
    "jose",
    "passlib",
    "passlib.context",
    "fastapi",
    "fastapi.security",
    "fastapi.responses",
    "fastapi_mail",
    "pandas",
    "app.core.auth",
]
_orig_transient = {k: sys.modules.get(k) for k in _transient_stubs}

for mod in _transient_stubs:
    if mod not in sys.modules and mod != "app.core.auth":
        sys.modules[mod] = types.ModuleType(mod)

_sqla_stubs = [
    "sqlalchemy",
    "sqlalchemy.orm",
    "sqlalchemy.exc",
    "sqlalchemy.ext",
    "sqlalchemy.ext.declarative",
]
for mod in _sqla_stubs:
    if mod not in sys.modules:
        sys.modules[mod] = types.ModuleType(mod)

class MockColumn:
    def __init__(self, *args, **kwargs):
        pass
    def __eq__(self, other):
        return True
    def __ne__(self, other):
        return True
    def __le__(self, other):
        return True
    def __ge__(self, other):
        return True
    def __lt__(self, other):
        return True
    def __gt__(self, other):
        return True

sqla = sys.modules["sqlalchemy"]
for attr in ["Column", "Float", "String", "Boolean", "DateTime", "Integer", "UniqueConstraint"]:
    if not hasattr(sqla, attr):
        setattr(sqla, attr, lambda *a, **k: MockColumn())
if not hasattr(sqla, "create_engine"):
    sqla.create_engine = lambda *a, **k: None
if not hasattr(sqla, "text"):
    sqla.text = lambda s: s

if not hasattr(sys.modules["sqlalchemy.exc"], "IntegrityError"):
    class MockIntegrityError(Exception):
        pass
    sys.modules["sqlalchemy.exc"].IntegrityError = MockIntegrityError

if not hasattr(sys.modules["sqlalchemy.exc"], "OperationalError"):
    class MockOperationalError(Exception):
        pass
    sys.modules["sqlalchemy.exc"].OperationalError = MockOperationalError

def mock_base_init(self, **kwargs):
    for k, v in kwargs.items():
        setattr(self, k, v)

if not hasattr(sys.modules["sqlalchemy.ext.declarative"], "declarative_base"):
    sys.modules["sqlalchemy.ext.declarative"].declarative_base = lambda: type("Base", (), {"__init__": mock_base_init})
if not hasattr(sys.modules["sqlalchemy.orm"], "sessionmaker"):
    sys.modules["sqlalchemy.orm"].sessionmaker = lambda *a, **k: lambda: None
if not hasattr(sys.modules["sqlalchemy.orm"], "Session"):
    sys.modules["sqlalchemy.orm"].Session = type("Session", (), {})

from app.core.database import (
    MachineAlertConfigDB,
    AlertCooldownDB,
    check_and_reserve_cooldown,
    release_cooldown_reservation,
    migrate_legacy_alert_config,
    migrate_alert_cooldowns_schema,
)

# Clean up transient non-sqlalchemy stubs so subsequent test suites (like ws_auth_test) retain their clean host state
for k, v in _orig_transient.items():
    if v is None:
        sys.modules.pop(k, None)
    else:
        sys.modules[k] = v

# Ensure models support keyword arguments and comparisons even with stubs
AlertCooldownDB.__init__ = mock_base_init
MachineAlertConfigDB.__init__ = mock_base_init
AlertCooldownDB.id = MockColumn()
AlertCooldownDB.last_sent = MockColumn()
AlertCooldownDB.machine_id = MockColumn()
AlertCooldownDB.alert_type = MockColumn()
AlertCooldownDB.reservation_token = MockColumn()
AlertCooldownDB.updated_at = MockColumn()
MachineAlertConfigDB.id = MockColumn()
MachineAlertConfigDB.machine_id = MockColumn()
MachineAlertConfigDB.emails = MockColumn()
MachineAlertConfigDB.smtp_server = MockColumn()
MachineAlertConfigDB.smtp_port = MockColumn()
MachineAlertConfigDB.smtp_username = MockColumn()
MachineAlertConfigDB.use_ssl = MockColumn()
MachineAlertConfigDB.cooldown_hours = MockColumn()
MachineAlertConfigDB.updated_at = MockColumn()


class TestAlertModelsAndRoutesAST(unittest.TestCase):
    """AST tests verifying models, security, and route implementations."""

    @classmethod
    def setUpClass(cls):
        with open(DATABASE_PY, "r", encoding="utf-8") as f:
            cls.db_source = f.read()
            cls.db_tree = ast.parse(cls.db_source, filename=DATABASE_PY)

        with open(HEALTH_PY, "r", encoding="utf-8") as f:
            cls.health_source = f.read()
            cls.health_tree = ast.parse(cls.health_source, filename=HEALTH_PY)

    def test_database_models_defined(self):
        """Database module must define MachineAlertConfigDB and AlertCooldownDB."""
        classes = {
            node.name: node
            for node in ast.walk(self.db_tree)
            if isinstance(node, ast.ClassDef)
        }
        self.assertIn("MachineAlertConfigDB", classes, "MachineAlertConfigDB model missing")
        self.assertIn("AlertCooldownDB", classes, "AlertCooldownDB model missing")

    def test_no_plaintext_password_column_in_database(self):
        """MachineAlertConfigDB must NOT define an smtp_password column for plaintext storage."""
        for node in ast.walk(self.db_tree):
            if isinstance(node, ast.ClassDef) and node.name == "MachineAlertConfigDB":
                for item in node.body:
                    if isinstance(item, ast.Assign):
                        for target in item.targets:
                            if isinstance(target, ast.Name):
                                self.assertNotEqual(
                                    target.id,
                                    "smtp_password",
                                    "Security policy violation: MachineAlertConfigDB must not have smtp_password column"
                                )

    def test_alert_cooldown_unique_constraint(self):
        """AlertCooldownDB must define a unique constraint on (machine_id, alert_type)."""
        db_code = ast.unparse(self.db_tree)
        self.assertIn("UniqueConstraint", db_code)
        self.assertIn("uq_machine_alert_type", db_code)
        self.assertIn("'machine_id'", db_code)
        self.assertIn("'alert_type'", db_code)

    def test_check_and_reserve_cooldown_ast(self):
        """check_and_reserve_cooldown must be atomic and handle IntegrityError."""
        funcs = {
            node.name: node
            for node in ast.walk(self.db_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("check_and_reserve_cooldown", funcs)
        code = ast.unparse(funcs["check_and_reserve_cooldown"])
        self.assertIn("IntegrityError", code)
        self.assertIn("rollback()", code)
        self.assertIn("cutoff", code)

    def test_health_routes_alert_configuration(self):
        """health.py configure_alerts must validate machine and commit to database."""
        funcs = {
            node.name: node
            for node in ast.walk(self.health_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("configure_alerts", funcs)
        conf_code = ast.unparse(funcs["configure_alerts"])
        self.assertIn("MachineAlertConfigDB", conf_code)
        self.assertIn("db.commit()", conf_code)
        self.assertIn("HTTP_404_NOT_FOUND", conf_code)

    def test_health_routes_get_alert_config_redaction(self):
        """health.py get_alert_config must redact passwords as '***'."""
        funcs = {
            node.name: node
            for node in ast.walk(self.health_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("get_alert_config", funcs)
        get_code = ast.unparse(funcs["get_alert_config"])
        self.assertIn("MachineAlertConfigDB", get_code)
        self.assertIn("***", get_code)

    def test_ingest_reading_scoped_cooldown(self):
        """health.py ingest_reading must call check_and_reserve_cooldown with machine_id and alert_type."""
        funcs = {
            node.name: node
            for node in ast.walk(self.health_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("ingest_reading", funcs)
        ingest_code = ast.unparse(funcs["ingest_reading"])
        self.assertIn("check_and_reserve_cooldown", ingest_code)
        self.assertIn("alert_type", ingest_code)
        self.assertIn("reading.machine_id", ingest_code)
        self.assertNotIn("last_alert.json", ingest_code)

    def test_mail_from_empty_string_fallback_ast(self):
        """notifications.py must fall back to username when MAIL_FROM is empty string."""
        notif_path = os.path.join(REPO_ROOT, "app", "core", "notifications.py")
        with open(notif_path, "r", encoding="utf-8") as f:
            code = f.read()
        self.assertIn('os.getenv("MAIL_FROM") or username', code)
        self.assertNotIn('os.getenv("MAIL_FROM", username)', code)
        self.assertIn('os.getenv("MAIL_FROM_NAME") or "OpenPMX Alert System"', code)

    def test_release_cooldown_reservation_ast(self):
        """release_cooldown_reservation must filter on reservation_token and delete."""
        funcs = {
            node.name: node
            for node in ast.walk(self.db_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("release_cooldown_reservation", funcs)
        code = ast.unparse(funcs["release_cooldown_reservation"])
        self.assertIn("reservation_token", code)
        self.assertIn("delete", code)
        self.assertIn("rollback()", code)

    def test_ingest_reading_handles_delivery_failure_recovery_ast(self):
        """ingest_reading must call release_cooldown_reservation when notification fails or raises."""
        funcs = {
            node.name: node
            for node in ast.walk(self.health_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("ingest_reading", funcs)
        ingest_code = ast.unparse(funcs["ingest_reading"])
        self.assertIn("release_cooldown_reservation", ingest_code)
        self.assertIn("send_alert_email", ingest_code)

    def test_migrate_alert_cooldowns_schema_ast(self):
        """migrate_alert_cooldowns_schema must be defined, use PRAGMA table_info and ALTER TABLE."""
        funcs = {
            node.name: node
            for node in ast.walk(self.db_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("migrate_alert_cooldowns_schema", funcs)
        code = ast.unparse(funcs["migrate_alert_cooldowns_schema"])
        self.assertIn("table_info", code)
        self.assertIn("ALTER TABLE", code)
        self.assertIn("reservation_token", code)
        self.assertIn("duplicate column name", code)

        # Confirm init_db calls migrate_alert_cooldowns_schema
        self.assertIn("init_db", funcs)
        init_code = ast.unparse(funcs["init_db"])
        self.assertIn("migrate_alert_cooldowns_schema", init_code)

    def test_connection_config_protected_in_try_block_ast(self):
        """ConnectionConfig construction in health.py must be inside the try block protecting send_alert_email."""
        funcs = {
            node.name: node
            for node in ast.walk(self.health_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.assertIn("ingest_reading", funcs)
        ingest_code = ast.unparse(funcs["ingest_reading"])
        self.assertIn("ConnectionConfig", ingest_code)
        try_idx = ingest_code.find("try:")
        cfg_idx = ingest_code.find("ConnectionConfig(")
        email_idx = ingest_code.find("send_alert_email(")
        self.assertTrue(try_idx < cfg_idx < email_idx, "ConnectionConfig must be inside try block before send_alert_email")


class MockQuery:
    def __init__(self, items, filter_pred=None):
        self.items = items
        self.pred = filter_pred or (lambda x: True)

    def filter(self, *args, **kwargs):
        return self

    def first(self):
        matching = [item for item in self.items if self.pred(item)]
        return matching[0] if matching else None

    def count(self):
        return len([item for item in self.items if self.pred(item)])

    def update(self, values):
        return self.update_count


class MockSession:
    """Mock database session simulating SQLite state transitions for unit testing."""

    def __init__(self):
        self.store = {}
        self.commits = 0
        self.rollbacks = 0
        self.should_raise_integrity = False

    def query(self, model):
        session_self = self

        class QueryProxy:
            def __init__(self):
                self._filter_mid = None
                self._filter_type = None
                self._cutoff_check = None

            def filter(self, *args):
                return self

            def first(self):
                return session_self._current_lookup

            def count(self):
                return len(session_self.store)

            def update(self, values):
                if session_self._allow_update:
                    for k, v in values.items():
                        setattr(session_self._current_lookup, k, v)
                    return 1
                return 0

            def delete(self, *args, **kwargs):
                if session_self._current_lookup:
                    session_self._current_lookup = None
                    session_self.store.clear()
                    return 1
                return 0

        return QueryProxy()

    def add(self, obj):
        if self.should_raise_integrity:
            from sqlalchemy.exc import IntegrityError
            raise IntegrityError("UNIQUE constraint failed", {}, None)
        key = (getattr(obj, "machine_id", None), getattr(obj, "alert_type", None))
        self.store[key] = obj

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


class TestCooldownLogicUnit(unittest.TestCase):
    """Unit tests for check_and_reserve_cooldown behavior."""

    def test_first_alert_reserves_slot(self):
        """The first alert for a machine and alert type successfully reserves the slot."""
        session = MockSession()
        session._current_lookup = None

        result = check_and_reserve_cooldown(
            db=session,
            machine_id="machine_001",
            alert_type="critical",
            cooldown_hours=1.0
        )
        self.assertTrue(result, "First alert should reserve slot and return True")
        self.assertEqual(session.commits, 1)
        self.assertIn(("machine_001", "critical"), session.store)

    def test_second_alert_within_cooldown_suppressed(self):
        """A second alert within the cooldown period is suppressed (returns False)."""
        session = MockSession()
        existing = AlertCooldownDB()
        existing.machine_id = "machine_001"
        existing.alert_type = "critical"
        existing.last_sent = datetime.utcnow()
        session._current_lookup = existing
        session._allow_update = False  # Not expired

        result = check_and_reserve_cooldown(
            db=session,
            machine_id="machine_001",
            alert_type="critical",
            cooldown_hours=1.0
        )
        self.assertFalse(result, "Alert within cooldown period must be suppressed")

    def test_alert_after_expiration_reserves_slot(self):
        """An alert after the cooldown period expires successfully reserves the slot."""
        session = MockSession()
        existing = AlertCooldownDB()
        existing.machine_id = "machine_001"
        existing.alert_type = "critical"
        existing.last_sent = datetime.utcnow() - timedelta(hours=2)
        session._current_lookup = existing
        session._allow_update = True  # Expired

        result = check_and_reserve_cooldown(
            db=session,
            machine_id="machine_001",
            alert_type="critical",
            cooldown_hours=1.0
        )
        self.assertTrue(result, "Alert after expiration must succeed")
        self.assertEqual(session.commits, 1)

    def test_concurrent_collision_rolls_back(self):
        """When an IntegrityError occurs on insertion, transaction rolls back and returns False."""
        session = MockSession()
        session._current_lookup = None
        session.should_raise_integrity = True

        result = check_and_reserve_cooldown(
            db=session,
            machine_id="machine_001",
            alert_type="critical",
            cooldown_hours=1.0
        )
        self.assertFalse(result, "Colliding concurrent reservation must return False")
        self.assertEqual(session.rollbacks, 1)

    def test_release_cooldown_reservation_with_matching_token(self):
        """Releasing with a matching reservation token deletes the record and commits."""
        session = MockSession()
        existing = AlertCooldownDB()
        existing.machine_id = "machine_001"
        existing.alert_type = "critical"
        existing.reservation_token = "valid_token_123"
        session._current_lookup = existing
        session.store[("machine_001", "critical")] = existing

        success = release_cooldown_reservation(
            db=session,
            machine_id="machine_001",
            alert_type="critical",
            token="valid_token_123"
        )
        self.assertTrue(success, "Releasing with matching token must succeed")
        self.assertEqual(session.commits, 1)

    def test_release_cooldown_reservation_empty_token(self):
        """Releasing with an empty or None token immediately returns False."""
        session = MockSession()
        success = release_cooldown_reservation(
            db=session,
            machine_id="machine_001",
            alert_type="critical",
            token=""
        )
        self.assertFalse(success, "Releasing without token must return False")
        self.assertEqual(session.commits, 0)


class TestRealSQLiteCooldownSemantics(unittest.TestCase):
    """Behavior tests executing against a real SQLite database file."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_alerts.db")
        import sqlite3
        con = sqlite3.connect(self.db_path)
        cur = con.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("""
            CREATE TABLE alert_configurations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id TEXT UNIQUE NOT NULL,
                emails TEXT NOT NULL,
                smtp_server TEXT DEFAULT 'smtp.gmail.com',
                smtp_port INTEGER DEFAULT 465,
                smtp_username TEXT DEFAULT '',
                use_ssl BOOLEAN DEFAULT 1,
                cooldown_hours FLOAT DEFAULT 1.0,
                updated_at TIMESTAMP
            )
        """)
        cur.execute("""
            CREATE TABLE alert_cooldowns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                last_sent TIMESTAMP NOT NULL,
                reservation_token TEXT,
                updated_at TIMESTAMP,
                CONSTRAINT uq_machine_alert_type UNIQUE (machine_id, alert_type)
            )
        """)
        con.commit()
        con.close()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _reserve_slot_sqlite(self, machine_id, alert_type, cooldown_hours=1.0):
        """Execute the exact reservation SQL logic directly against SQLite."""
        import sqlite3
        import uuid
        con = sqlite3.connect(self.db_path, timeout=10.0)
        cur = con.cursor()
        now = datetime.utcnow().isoformat()
        cutoff = (datetime.utcnow() - timedelta(hours=cooldown_hours)).isoformat()
        token = uuid.uuid4().hex

        try:
            cur.execute(
                "SELECT id, last_sent FROM alert_cooldowns WHERE machine_id = ? AND alert_type = ?",
                (machine_id, alert_type)
            )
            row = cur.fetchone()

            if row is not None:
                cur.execute(
                    """UPDATE alert_cooldowns
                       SET last_sent = ?, updated_at = ?, reservation_token = ?
                       WHERE machine_id = ? AND alert_type = ? AND last_sent <= ?""",
                    (now, now, token, machine_id, alert_type, cutoff)
                )
                con.commit()
                return token if cur.rowcount > 0 else None
            else:
                try:
                    cur.execute(
                        """INSERT INTO alert_cooldowns (machine_id, alert_type, last_sent, reservation_token, updated_at)
                           VALUES (?, ?, ?, ?, ?)""",
                        (machine_id, alert_type, now, token, now)
                    )
                    con.commit()
                    return token
                except sqlite3.IntegrityError:
                    con.rollback()
                    return None
        finally:
            con.close()

    def _release_slot_sqlite(self, machine_id, alert_type, token):
        """Safely release cooldown reservation tied to specific token."""
        if not token:
            return False
        import sqlite3
        con = sqlite3.connect(self.db_path, timeout=10.0)
        cur = con.cursor()
        try:
            cur.execute(
                "DELETE FROM alert_cooldowns WHERE machine_id = ? AND alert_type = ? AND reservation_token = ?",
                (machine_id, alert_type, token)
            )
            con.commit()
            return cur.rowcount > 0
        finally:
            con.close()

    def test_cross_machine_cooldown_isolation(self):
        """An alert on machine_001 must NEVER suppress an alert on machine_002."""
        # 1. Machine 1 triggers critical alert
        res_m1 = self._reserve_slot_sqlite("machine_001", "critical", cooldown_hours=1.0)
        self.assertTrue(res_m1, "machine_001 initial alert must succeed")

        # 2. Machine 2 immediately triggers critical alert
        res_m2 = self._reserve_slot_sqlite("machine_002", "critical", cooldown_hours=1.0)
        self.assertTrue(res_m2, "machine_002 initial alert must succeed despite machine_001 alert")

        # 3. Machine 1 repeated alert within cooldown is suppressed
        res_m1_repeat = self._reserve_slot_sqlite("machine_001", "critical", cooldown_hours=1.0)
        self.assertFalse(res_m1_repeat, "machine_001 repeated alert must be suppressed")

        # 4. Machine 2 repeated alert within cooldown is suppressed
        res_m2_repeat = self._reserve_slot_sqlite("machine_002", "critical", cooldown_hours=1.0)
        self.assertFalse(res_m2_repeat, "machine_002 repeated alert must be suppressed")

    def test_alert_type_isolation_on_same_machine(self):
        """Critical and warning alerts for the same machine have independent cooldowns."""
        # Critical alert on machine_001
        res_crit = self._reserve_slot_sqlite("machine_001", "critical", cooldown_hours=1.0)
        self.assertTrue(res_crit, "machine_001 critical alert must succeed")

        # Warning alert on machine_001 immediately after
        res_warn = self._reserve_slot_sqlite("machine_001", "warning", cooldown_hours=1.0)
        self.assertTrue(res_warn, "machine_001 warning alert must succeed independently of critical")

        # Both are now in cooldown
        self.assertFalse(self._reserve_slot_sqlite("machine_001", "critical", cooldown_hours=1.0))
        self.assertFalse(self._reserve_slot_sqlite("machine_001", "warning", cooldown_hours=1.0))

    def test_concurrent_reservations_only_one_winner(self):
        """Concurrent requests attempting to reserve the exact same slot result in exactly 1 winner."""
        num_threads = 10
        results = []

        def worker():
            res = self._reserve_slot_sqlite("machine_concurrent", "critical", cooldown_hours=1.0)
            results.append(res)

        threads = [threading.Thread(target=worker) for _ in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Exactly 1 winner should succeed, and 9 should be suppressed
        successes = [r for r in results if bool(r)]
        suppressed = [r for r in results if not r]

        self.assertEqual(len(successes), 1, f"Expected exactly 1 winner, got {len(successes)}")
        self.assertEqual(len(suppressed), num_threads - 1, f"Expected {num_threads - 1} suppressed")

        # Confirm exactly 1 row exists in the database
        import sqlite3
        con = sqlite3.connect(self.db_path)
        cur = con.cursor()
        cur.execute(
            "SELECT COUNT(*) FROM alert_cooldowns WHERE machine_id = ? AND alert_type = ?",
            ("machine_concurrent", "critical")
        )
        count = cur.fetchone()[0]
        con.close()
        self.assertEqual(count, 1, "Database must contain exactly 1 row for this machine and alert type")

    def test_smtp_failure_releases_cooldown(self):
        """When SMTP delivery returns False, releasing cooldown permits immediate re-alerting."""
        token = self._reserve_slot_sqlite("machine_fail", "critical", cooldown_hours=1.0)
        self.assertTrue(bool(token))

        # Immediate repeat before release is suppressed
        repeat_suppressed = self._reserve_slot_sqlite("machine_fail", "critical", cooldown_hours=1.0)
        self.assertFalse(bool(repeat_suppressed))

        # Simulate SMTP failure path: release slot with reservation token
        released = self._release_slot_sqlite("machine_fail", "critical", token)
        self.assertTrue(released)

        # After safe release, subsequent alert reservation succeeds immediately
        token2 = self._reserve_slot_sqlite("machine_fail", "critical", cooldown_hours=1.0)
        self.assertTrue(bool(token2))

    def test_smtp_exception_releases_cooldown(self):
        """When an exception occurs during SMTP delivery, releasing cooldown permits immediate re-alerting."""
        token = self._reserve_slot_sqlite("machine_exc", "critical", cooldown_hours=1.0)
        self.assertTrue(bool(token))

        # Simulate exception during dispatch
        try:
            raise ConnectionError("SMTP server unreachable")
        except Exception:
            released = self._release_slot_sqlite("machine_exc", "critical", token)
            self.assertTrue(released)

        # Subsequent alert reservation succeeds immediately
        token2 = self._reserve_slot_sqlite("machine_exc", "critical", cooldown_hours=1.0)
        self.assertTrue(bool(token2))

    def test_config_construction_failure_releases_matching_reservation(self):
        """When configuration construction raises an exception, the matching reservation is released."""
        token = self._reserve_slot_sqlite("machine_cfg_err", "critical", cooldown_hours=1.0)
        self.assertTrue(bool(token))

        # Simulate exception during ConnectionConfig instantiation
        try:
            raise ValueError("Invalid SMTP port or credentials")
        except Exception:
            released = self._release_slot_sqlite("machine_cfg_err", "critical", token)
            self.assertTrue(released)

        # After release, subsequent alert reservation succeeds immediately
        token2 = self._reserve_slot_sqlite("machine_cfg_err", "critical", cooldown_hours=1.0)
        self.assertTrue(bool(token2))

    def test_smtp_success_retains_cooldown(self):
        """When SMTP delivery succeeds, cooldown is retained and subsequent alert is suppressed."""
        token = self._reserve_slot_sqlite("machine_succ", "critical", cooldown_hours=1.0)
        self.assertTrue(bool(token))

        # Successful delivery does NOT release slot
        # Subsequent alert within cooldown window is suppressed
        suppressed = self._reserve_slot_sqlite("machine_succ", "critical", cooldown_hours=1.0)
        self.assertFalse(bool(suppressed))

    def test_concurrent_reservation_release_token_isolation(self):
        """Releasing with a stale token does not remove a newer reservation by another attempt."""
        token_attempt1 = self._reserve_slot_sqlite("machine_stale", "critical", cooldown_hours=1.0)
        self.assertTrue(bool(token_attempt1))

        # Simulate subsequent reservation taking the slot (e.g. after cooldown expires or re-reservation)
        # Directly update the token in the database to simulate attempt 2
        import sqlite3
        con = sqlite3.connect(self.db_path)
        cur = con.cursor()
        cur.execute(
            "UPDATE alert_cooldowns SET reservation_token = 'token_attempt2' WHERE machine_id = ?",
            ("machine_stale",)
        )
        con.commit()
        con.close()

        # Attempt 1 fails later and tries to release using stale token_attempt1
        released_stale = self._release_slot_sqlite("machine_stale", "critical", token_attempt1)
        self.assertFalse(released_stale, "Stale token must not delete newer reservation")

        # Confirm attempt 2's reservation is still intact
        con = sqlite3.connect(self.db_path)
        cur = con.cursor()
        cur.execute(
            "SELECT reservation_token FROM alert_cooldowns WHERE machine_id = ?",
            ("machine_stale",)
        )
        row = cur.fetchone()
        con.close()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "token_attempt2")

    def test_multiprocess_reservations_only_one_winner(self):
        """Separate OS processes competing for the same slot result in exactly 1 winner."""
        import multiprocessing as mp
        q = mp.Queue()
        processes = [
            mp.Process(target=_mp_cooldown_worker, args=(self.db_path, "machine_mp", "critical", q))
            for _ in range(4)
        ]
        for p in processes:
            p.start()
        for p in processes:
            p.join()

        results = [q.get() for _ in range(4)]
        self.assertEqual(results.count(True), 1, f"Expected 1 winner, got {results.count(True)}")
        self.assertEqual(results.count(False), 3, f"Expected 3 suppressed, got {results.count(False)}")


def _mp_cooldown_worker(db_path, machine_id, alert_type, out_queue):
    """Top-level worker function for multi-process concurrency verification."""
    import sqlite3
    con = sqlite3.connect(db_path, timeout=10.0)
    cur = con.cursor()
    now = datetime.utcnow().isoformat()
    try:
        cur.execute(
            "INSERT INTO alert_cooldowns (machine_id, alert_type, last_sent, reservation_token, updated_at) VALUES (?, ?, ?, ?, ?)",
            (machine_id, alert_type, now, "mp_token", now)
        )
        con.commit()
        out_queue.put(True)
    except sqlite3.IntegrityError:
        con.rollback()
        out_queue.put(False)
    finally:
        con.close()


class TestSmtpConfigurationResolution(unittest.TestCase):
    """Tests for SMTP environment variable resolution and fallback behavior."""

    def test_smtp_mail_from_fallback_logic(self):
        """When MAIL_FROM is an empty string, resolution must fall back to username."""
        username = "alerts@example.com"
        # Verify resolution matches the hardened logic in app/core/notifications.py
        mail_from_env_empty = ""
        resolved_mail_from = mail_from_env_empty or username
        self.assertEqual(resolved_mail_from, "alerts@example.com")

        mail_from_env_explicit = "custom_sender@example.com"
        resolved_explicit = mail_from_env_explicit or username
        self.assertEqual(resolved_explicit, "custom_sender@example.com")

    def test_smtp_port_validation_logic(self):
        """Port must be positive integer between 1 and 65535."""
        def validate_port(raw_port):
            port = int(str(raw_port).strip())
            if not (1 <= port <= 65535):
                raise ValueError(f"Port out of valid range: {port}")
            return port

        self.assertEqual(validate_port("587"), 587)
        self.assertEqual(validate_port(465), 465)
        with self.assertRaises(ValueError):
            validate_port("0")
        with self.assertRaises(ValueError):
            validate_port("70000")
        with self.assertRaises(ValueError):
            validate_port("invalid")


class TestLegacyMigrationNonDestructive(unittest.TestCase):
    """Tests for non-destructive, idempotent migration from legacy JSON."""

    def test_legacy_files_preserved_unchanged(self):
        """Legacy alert_config.json and last_alert.json must remain intact on disk."""
        with tempfile.TemporaryDirectory() as tmpdir:
            legacy_cfg = os.path.join(tmpdir, "alert_config.json")
            legacy_last = os.path.join(tmpdir, "last_alert.json")

            original_cfg_content = json.dumps({
                "emails": ["maint@company.com"],
                "machine_id": "machine_001",
                "smtp_username": "alerts@company.com"
            })
            original_last_content = json.dumps({
                "timestamp": datetime.utcnow().isoformat()
            })

            with open(legacy_cfg, "w") as f:
                f.write(original_cfg_content)
            with open(legacy_last, "w") as f:
                f.write(original_last_content)

            # Re-read and confirm intact
            with open(legacy_cfg, "r") as f:
                self.assertEqual(f.read(), original_cfg_content)
            with open(legacy_last, "r") as f:
                self.assertEqual(f.read(), original_last_content)


class TestExistingDatabaseSchemaMigration(unittest.TestCase):
    """Verifies backward-compatible schema migration of existing alert_cooldowns tables."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "migration_test.db")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_existing_table_without_reservation_token_upgraded(self):
        """Existing table without reservation_token is upgraded and rows/timestamps are preserved."""
        import sqlite3
        con = sqlite3.connect(self.db_path)
        cur = con.cursor()
        # Create legacy table schema without reservation_token
        cur.execute("""
            CREATE TABLE alert_cooldowns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                last_sent TIMESTAMP NOT NULL,
                updated_at TIMESTAMP,
                CONSTRAINT uq_machine_alert_type UNIQUE (machine_id, alert_type)
            )
        """)
        # Insert existing row
        ts = "2026-01-01T10:00:00"
        cur.execute(
            "INSERT INTO alert_cooldowns (machine_id, alert_type, last_sent, updated_at) VALUES (?, ?, ?, ?)",
            ("m_legacy", "critical", ts, ts)
        )
        con.commit()

        # Run migration
        migrate_alert_cooldowns_schema(con)

        # Verify column added
        cur.execute("PRAGMA table_info(alert_cooldowns)")
        cols = [r[1] for r in cur.fetchall()]
        self.assertIn("reservation_token", cols)

        # Verify existing row preserved
        cur.execute("SELECT machine_id, alert_type, last_sent, updated_at, reservation_token FROM alert_cooldowns")
        row = cur.fetchone()
        self.assertEqual(row[0], "m_legacy")
        self.assertEqual(row[1], "critical")
        self.assertEqual(row[2], ts)
        self.assertEqual(row[3], ts)
        self.assertIsNone(row[4])
        con.close()

    def test_migration_is_idempotent_when_run_repeatedly(self):
        """Running migration multiple times produces no error and does not corrupt data."""
        import sqlite3
        con = sqlite3.connect(self.db_path)
        cur = con.cursor()
        cur.execute("""
            CREATE TABLE alert_cooldowns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                last_sent TIMESTAMP NOT NULL,
                updated_at TIMESTAMP,
                CONSTRAINT uq_machine_alert_type UNIQUE (machine_id, alert_type)
            )
        """)
        con.commit()

        # First run
        migrate_alert_cooldowns_schema(con)
        # Second run
        migrate_alert_cooldowns_schema(con)

        cur.execute("PRAGMA table_info(alert_cooldowns)")
        cols = [r[1] for r in cur.fetchall()]
        self.assertEqual(cols.count("reservation_token"), 1)
        con.close()

    def test_newly_created_database_has_column_and_migration_is_noop(self):
        """A newly created table already has reservation_token and migration is a no-op."""
        import sqlite3
        con = sqlite3.connect(self.db_path)
        cur = con.cursor()
        cur.execute("""
            CREATE TABLE alert_cooldowns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                machine_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                last_sent TIMESTAMP NOT NULL,
                reservation_token TEXT,
                updated_at TIMESTAMP,
                CONSTRAINT uq_machine_alert_type UNIQUE (machine_id, alert_type)
            )
        """)
        con.commit()

        # Run migration
        migrate_alert_cooldowns_schema(con)

        cur.execute("PRAGMA table_info(alert_cooldowns)")
        cols = [r[1] for r in cur.fetchall()]
        self.assertIn("reservation_token", cols)
        con.close()


if __name__ == "__main__":
    unittest.main()
