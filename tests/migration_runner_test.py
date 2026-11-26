"""
OpenPMX - Safe Migration Adoption Runner Test Suite
Verifies:
1. Explicit database target requirement (no silent fallback).
2. Protection against targeting live database path (canonicalized).
3. Symlink rejection targeting protected paths.
4. Schema inspection and state detection (Empty, Exact Legacy, Migrated, Inconsistent).
5. Exact 6-table legacy baseline validation (deep column check).
6. SQLite consistent backup creation, integrity check, and SHA-256 digest.
7. Adoption of fresh empty database.
8. Adoption of exact legacy database (stamping 0001 then upgrading to head).
9. Preservation of all legacy rows, timestamps (last_seen), and NULL heartbeat.
10. Already-current database (HEAD) no-op behavior.
11. Upgrading from intermediate revisions (0001, 0002).
12. Rejection of partial or unknown schemas without modifying files.
13. Rejection of unknown alembic revisions.
14. Conservative failure reporting with manual recovery procedure.
"""

import os
import sys
import sqlite3
import tempfile
import unittest
import shutil
from unittest.mock import patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from app.core.migration_runner import (
    run_migration,
    inspect_database,
    create_sqlite_backup,
    resolve_and_validate_target,
    verify_head_physical_schema,
    DatabaseState,
    LIVE_DB_PATH,
    ALEMBIC_INI,
    HEAD_REVISION,
    BASELINE_REVISION,
    ProtectedDatabaseError,
    InvalidTargetError,
    InconsistentSchemaError,
    UnknownRevisionError,
    AlembicUnavailableError
)

try:
    import alembic
    from alembic import command
    from alembic.config import Config
    import sqlalchemy
    HAS_ALEMBIC_RUNTIME = True
except ImportError:
    HAS_ALEMBIC_RUNTIME = False


def create_exact_legacy_database(conn: sqlite3.Connection):
    """Helper to populate an exact 6-table legacy database matching revision 0001."""
    conn.executescript("""
        CREATE TABLE readings (
            id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            machine_id VARCHAR,
            timestamp DATETIME,
            bearing1_rms FLOAT,
            bearing2_rms FLOAT,
            bearing3_rms FLOAT,
            bearing4_rms FLOAT,
            bearing1_health FLOAT,
            bearing2_health FLOAT,
            bearing3_health FLOAT,
            bearing4_health FLOAT,
            overall_health FLOAT,
            alert BOOLEAN,
            message VARCHAR,
            created_at DATETIME
        );
        CREATE INDEX ix_readings_id ON readings (id);
        CREATE INDEX ix_readings_machine_id ON readings (machine_id);

        CREATE TABLE alerts (
            id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            machine_id VARCHAR,
            timestamp DATETIME,
            overall_health FLOAT,
            message VARCHAR,
            bearing_affected VARCHAR,
            created_at DATETIME,
            acknowledged BOOLEAN,
            acknowledged_by VARCHAR,
            acknowledged_at DATETIME,
            acknowledgement_note VARCHAR
        );
        CREATE INDEX ix_alerts_id ON alerts (id);
        CREATE INDEX ix_alerts_machine_id ON alerts (machine_id);

        CREATE TABLE downtime_events (
            id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            machine_id VARCHAR,
            start_time DATETIME,
            end_time DATETIME,
            duration_minutes FLOAT,
            cause VARCHAR,
            health_at_start FLOAT,
            resolved BOOLEAN,
            created_at DATETIME
        );
        CREATE INDEX ix_downtime_events_id ON downtime_events (id);
        CREATE INDEX ix_downtime_events_machine_id ON downtime_events (machine_id);

        CREATE TABLE machines (
            id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            machine_id VARCHAR,
            name VARCHAR,
            location VARCHAR,
            description VARCHAR,
            is_active BOOLEAN,
            created_at DATETIME,
            last_seen DATETIME,
            overall_health FLOAT,
            status VARCHAR
        );
        CREATE INDEX ix_machines_id ON machines (id);
        CREATE UNIQUE INDEX ix_machines_machine_id ON machines (machine_id);

        CREATE TABLE users (
            id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            username VARCHAR,
            email VARCHAR,
            hashed_password VARCHAR,
            role VARCHAR,
            is_active BOOLEAN,
            created_at DATETIME,
            last_login DATETIME
        );
        CREATE INDEX ix_users_id ON users (id);
        CREATE UNIQUE INDEX ix_users_username ON users (username);
        CREATE UNIQUE INDEX ix_users_email ON users (email);

        CREATE TABLE machine_notes (
            id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            machine_id VARCHAR,
            note VARCHAR,
            author VARCHAR,
            category VARCHAR,
            created_at DATETIME
        );
        CREATE INDEX ix_machine_notes_id ON machine_notes (id);
        CREATE INDEX ix_machine_notes_machine_id ON machine_notes (machine_id);
    """)


def create_revision_0002_database(conn: sqlite3.Connection):
    """Helper to populate an exact revision 0002 database."""
    create_exact_legacy_database(conn)
    conn.executescript("""
        CREATE TABLE alert_configurations (
            id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            machine_id VARCHAR NOT NULL,
            emails VARCHAR NOT NULL,
            smtp_server VARCHAR,
            smtp_port INTEGER,
            smtp_username VARCHAR,
            use_ssl BOOLEAN,
            cooldown_hours FLOAT,
            updated_at DATETIME
        );
        CREATE INDEX ix_alert_configurations_id ON alert_configurations (id);
        CREATE UNIQUE INDEX ix_alert_configurations_machine_id ON alert_configurations (machine_id);

        CREATE TABLE alert_cooldowns (
            id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            machine_id VARCHAR NOT NULL,
            alert_type VARCHAR NOT NULL,
            last_sent DATETIME NOT NULL,
            reservation_token VARCHAR,
            updated_at DATETIME,
            CONSTRAINT uq_machine_alert_type UNIQUE (machine_id, alert_type)
        );
        CREATE INDEX ix_alert_cooldowns_id ON alert_cooldowns (id);
        CREATE INDEX ix_alert_cooldowns_machine_id ON alert_cooldowns (machine_id);
        CREATE INDEX ix_alert_cooldowns_alert_type ON alert_cooldowns (alert_type);

        CREATE TABLE alembic_version (
            version_num VARCHAR(32) NOT NULL PRIMARY KEY
        );
        INSERT INTO alembic_version (version_num) VALUES ('0002_alert_configurations_and_cooldowns');
    """)


def create_revision_0003_database(conn: sqlite3.Connection):
    """Helper to populate an exact revision 0003 database."""
    create_revision_0002_database(conn)
    conn.execute("ALTER TABLE machines ADD COLUMN last_agent_heartbeat DATETIME;")
    conn.execute("UPDATE alembic_version SET version_num = '0003_machine_heartbeat_timestamp';")
    conn.commit()


class TestMigrationRunnerSecurityAndStateInspection(unittest.TestCase):
    """Tests path validation, live DB protection, symlink rejection, backup API, and state detection."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="openpmx_runner_test_")

    def tearDown(self):
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_explicit_target_required(self):
        """Omitting db_path or passing empty string raises InvalidTargetError without fallback."""
        for invalid in (None, "", "   "):
            with self.subTest(invalid=invalid):
                with self.assertRaises(InvalidTargetError):
                    resolve_and_validate_target(invalid)

    def test_live_database_path_strictly_rejected(self):
        """Resolving to the live database path without deliberate authorization raises ProtectedDatabaseError."""
        # Exact path
        with self.assertRaises(ProtectedDatabaseError):
            resolve_and_validate_target(LIVE_DB_PATH)

        # Relative path resolving to live database
        rel_path = os.path.relpath(LIVE_DB_PATH, os.getcwd())
        with self.assertRaises(ProtectedDatabaseError):
            resolve_and_validate_target(rel_path)

        # Path with redundant slashes / dots
        dirty_path = os.path.join(REPO_ROOT, "data", "..", "data", "openpmx.db")
        with self.assertRaises(ProtectedDatabaseError):
            resolve_and_validate_target(dirty_path)

    def test_symlink_resolving_to_live_db_rejected(self):
        """A symlink pointing to the live database is rejected."""
        symlink_path = os.path.join(self.temp_dir, "fake_live_link.db")
        try:
            os.symlink(LIVE_DB_PATH, symlink_path)
            with self.assertRaises(ProtectedDatabaseError):
                resolve_and_validate_target(symlink_path)
        except OSError:
            # Skip if OS / filesystem environment prohibits symlink creation
            pass

    def test_deliberate_production_authorization_mechanism(self):
        """Targeting live DB only succeeds when allow_production, token, and env var are all present."""
        expected_token = "AUTHORIZE_OPENPMX_PRODUCTION_MIGRATION"

        # Missing token
        with self.assertRaises(ProtectedDatabaseError):
            resolve_and_validate_target(LIVE_DB_PATH, allow_production=True, production_token="wrong")

        # Missing env var
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ProtectedDatabaseError):
                resolve_and_validate_target(LIVE_DB_PATH, allow_production=True, production_token=expected_token)

        # Authorized with all 3 conditions
        with patch.dict(os.environ, {"OPENPMX_AUTHORIZE_PRODUCTION_MIGRATION": expected_token}):
            canonical = resolve_and_validate_target(LIVE_DB_PATH, allow_production=True, production_token=expected_token)
            self.assertEqual(canonical, os.path.realpath(LIVE_DB_PATH))

    def test_backup_creation_and_integrity_verification(self):
        """create_sqlite_backup creates a verified backup via SQLite backup API with unique names."""
        db_path = os.path.join(self.temp_dir, "test_target.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.execute("INSERT INTO machines (machine_id, name) VALUES ('m1', 'Mill 1')")
        conn.commit()
        conn.close()

        backup1 = create_sqlite_backup(db_path)
        self.assertTrue(os.path.exists(backup1.backup_path))
        self.assertEqual(len(backup1.sha256), 64)

        # Check backup data matches
        bconn = sqlite3.connect(backup1.backup_path)
        row = bconn.execute("SELECT name FROM machines WHERE machine_id='m1'").fetchone()
        bconn.close()
        self.assertEqual(row[0], "Mill 1")

        # Second backup creates a separate unique filename (never overwrites)
        backup2 = create_sqlite_backup(db_path)
        self.assertNotEqual(backup1.backup_path, backup2.backup_path)
        self.assertTrue(os.path.exists(backup2.backup_path))

    def test_database_state_detection_empty(self):
        """Non-existent file, zero-byte file, or table-less DB detected as State A (EMPTY)."""
        non_existent = os.path.join(self.temp_dir, "non_existent.db")
        insp1 = inspect_database(non_existent)
        self.assertEqual(insp1.state, DatabaseState.EMPTY)

        zero_byte = os.path.join(self.temp_dir, "zero.db")
        open(zero_byte, "w").close()
        insp2 = inspect_database(zero_byte)
        self.assertEqual(insp2.state, DatabaseState.EMPTY)

        table_less = os.path.join(self.temp_dir, "tableless.db")
        conn = sqlite3.connect(table_less)
        conn.close()
        insp3 = inspect_database(table_less)
        self.assertEqual(insp3.state, DatabaseState.EMPTY)

    def test_database_state_detection_exact_legacy(self):
        """Exact 6 legacy tables matching 0001 detected as State B (EXACT_LEGACY)."""
        db_path = os.path.join(self.temp_dir, "legacy.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.close()

        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.EXACT_LEGACY)
        self.assertIsNone(insp.current_revision)

    def test_database_state_detection_migrated(self):
        """Database with alembic_version and recognized revision detected as State C (ALREADY_MIGRATED)."""
        db_path = os.path.join(self.temp_dir, "migrated.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.execute("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY);")
        conn.execute("INSERT INTO alembic_version (version_num) VALUES ('0001_legacy_baseline');")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.ALREADY_MIGRATED)
        self.assertEqual(insp.current_revision, "0001_legacy_baseline")

    def test_database_state_detection_inconsistent_partial_schema(self):
        """Databases with partial tables, missing columns, or unexpected columns detected as State D (INCONSISTENT)."""
        # Scenario 1: Only 5 tables (missing machine_notes)
        db1 = os.path.join(self.temp_dir, "partial1.db")
        conn1 = sqlite3.connect(db1)
        conn1.execute("CREATE TABLE readings (id INTEGER PRIMARY KEY);")
        conn1.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY);")
        conn1.execute("CREATE TABLE downtime_events (id INTEGER PRIMARY KEY);")
        conn1.execute("CREATE TABLE machines (id INTEGER PRIMARY KEY);")
        conn1.execute("CREATE TABLE users (id INTEGER PRIMARY KEY);")
        conn1.close()
        insp1 = inspect_database(db1)
        self.assertEqual(insp1.state, DatabaseState.INCONSISTENT)

        # Scenario 2: Legacy tables, but machines already has last_agent_heartbeat without alembic history
        db2 = os.path.join(self.temp_dir, "partial2.db")
        conn2 = sqlite3.connect(db2)
        create_exact_legacy_database(conn2)
        conn2.execute("ALTER TABLE machines ADD COLUMN last_agent_heartbeat DATETIME;")
        conn2.close()
        insp2 = inspect_database(db2)
        self.assertEqual(insp2.state, DatabaseState.INCONSISTENT)

        # Scenario 3: Unknown alembic version
        db3 = os.path.join(self.temp_dir, "unknown_rev.db")
        conn3 = sqlite3.connect(db3)
        conn3.execute("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY);")
        conn3.execute("INSERT INTO alembic_version (version_num) VALUES ('rogue_rev_999');")
        conn3.close()
        insp3 = inspect_database(db3)
        self.assertEqual(insp3.state, DatabaseState.INCONSISTENT)

    def test_dry_run_inspection_does_not_modify_database(self):
        """run_migration with dry_run=True returns inspection report without creating backups or writing DDL."""
        db_path = os.path.join(self.temp_dir, "dry_run_target.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.close()

        mtime_before = os.path.getmtime(db_path)
        res = run_migration(db_path, dry_run=True)

        self.assertTrue(res.success)
        self.assertEqual(res.initial_state, DatabaseState.EXACT_LEGACY)
        self.assertIsNone(res.backup_info)
        self.assertEqual(os.path.getmtime(db_path), mtime_before)

    def test_revision_0003_stamped_missing_alert_configurations_rejected(self):
        """Revision 0003 stamped but missing alert_configurations table is detected as INCONSISTENT."""
        db_path = os.path.join(self.temp_dir, "rev0003_missing_alert_config.db")
        conn = sqlite3.connect(db_path)
        create_revision_0003_database(conn)
        conn.execute("DROP TABLE alert_configurations;")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.INCONSISTENT)
        self.assertIn("alert_configurations", insp.details)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path)

    def test_revision_0003_stamped_missing_heartbeat_rejected(self):
        """Revision 0003 stamped but missing machines.last_agent_heartbeat is detected as INCONSISTENT."""
        db_path = os.path.join(self.temp_dir, "rev0003_missing_heartbeat.db")
        conn = sqlite3.connect(db_path)
        create_revision_0002_database(conn)
        # Stamped as 0003 without adding last_agent_heartbeat column
        conn.execute("UPDATE alembic_version SET version_num = '0003_machine_heartbeat_timestamp';")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.INCONSISTENT)
        self.assertIn("last_agent_heartbeat", insp.details)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path)

    def test_revision_0002_stamped_missing_required_table_rejected(self):
        """Revision 0002 stamped but missing alert_cooldowns table is detected as INCONSISTENT."""
        db_path = os.path.join(self.temp_dir, "rev0002_missing_table.db")
        conn = sqlite3.connect(db_path)
        create_revision_0002_database(conn)
        conn.execute("DROP TABLE alert_cooldowns;")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.INCONSISTENT)
        self.assertIn("alert_cooldowns", insp.details)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path)

    def test_revision_0001_stamped_missing_baseline_table_rejected(self):
        """Revision 0001 stamped but missing readings baseline table is detected as INCONSISTENT."""
        db_path = os.path.join(self.temp_dir, "rev0001_missing_table.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.execute("DROP TABLE readings;")
        conn.execute("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL PRIMARY KEY);")
        conn.execute("INSERT INTO alembic_version (version_num) VALUES ('0001_legacy_baseline');")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.INCONSISTENT)
        self.assertIn("readings", insp.details)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path)

    def test_legacy_table_incorrect_column_type_rejected(self):
        """Legacy table with an incorrect SQLite column type is detected as INCONSISTENT."""
        db_path = os.path.join(self.temp_dir, "legacy_wrong_type.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.execute("DROP TABLE machines;")
        # overall_health defined as VARCHAR instead of FLOAT
        conn.execute("""
            CREATE TABLE machines (
                id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                machine_id VARCHAR,
                name VARCHAR,
                location VARCHAR,
                description VARCHAR,
                is_active BOOLEAN,
                created_at DATETIME,
                last_seen DATETIME,
                overall_health VARCHAR,
                status VARCHAR
            );
        """)
        conn.execute("CREATE INDEX ix_machines_id ON machines (id);")
        conn.execute("CREATE UNIQUE INDEX ix_machines_machine_id ON machines (machine_id);")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.INCONSISTENT)
        self.assertIn("type mismatch", insp.details)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path)

    def test_legacy_table_missing_primary_key_or_unique_index_rejected(self):
        """Legacy table with missing primary key or unique index is detected as INCONSISTENT."""
        # Case A: Missing unique index on machines.machine_id (created as non-unique)
        db_path_idx = os.path.join(self.temp_dir, "legacy_missing_idx.db")
        conn = sqlite3.connect(db_path_idx)
        create_exact_legacy_database(conn)
        conn.execute("DROP INDEX ix_machines_machine_id;")
        conn.execute("CREATE INDEX ix_machines_machine_id ON machines (machine_id);")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path_idx)
        self.assertEqual(insp.state, DatabaseState.INCONSISTENT)
        self.assertIn("missing required unique index", insp.details)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path_idx)

        # Case B: Missing PK on readings (pk=0)
        db_path_pk = os.path.join(self.temp_dir, "legacy_missing_pk.db")
        conn = sqlite3.connect(db_path_pk)
        create_exact_legacy_database(conn)
        conn.execute("DROP TABLE readings;")
        conn.execute("""
            CREATE TABLE readings (
                id INTEGER,
                machine_id VARCHAR,
                timestamp DATETIME,
                bearing1_rms FLOAT,
                bearing2_rms FLOAT,
                bearing3_rms FLOAT,
                bearing4_rms FLOAT,
                bearing1_health FLOAT,
                bearing2_health FLOAT,
                bearing3_health FLOAT,
                bearing4_health FLOAT,
                overall_health FLOAT,
                alert BOOLEAN,
                message VARCHAR,
                created_at DATETIME
            );
        """)
        conn.execute("CREATE INDEX ix_readings_id ON readings (id);")
        conn.execute("CREATE INDEX ix_readings_machine_id ON readings (machine_id);")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path_pk)
        self.assertEqual(insp.state, DatabaseState.INCONSISTENT)
        self.assertIn("primary key mismatch", insp.details)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path_pk)

    def test_legacy_schema_incorrect_column_order_rejected(self):
        """Legacy table with altered column order is detected as INCONSISTENT."""
        db_path = os.path.join(self.temp_dir, "legacy_wrong_order.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.execute("DROP TABLE machines;")
        # Column order swapped: name before machine_id
        conn.execute("""
            CREATE TABLE machines (
                id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                name VARCHAR,
                machine_id VARCHAR,
                location VARCHAR,
                description VARCHAR,
                is_active BOOLEAN,
                created_at DATETIME,
                last_seen DATETIME,
                overall_health FLOAT,
                status VARCHAR
            );
        """)
        conn.execute("CREATE INDEX ix_machines_id ON machines (id);")
        conn.execute("CREATE UNIQUE INDEX ix_machines_machine_id ON machines (machine_id);")
        conn.commit()
        conn.close()

        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.INCONSISTENT)
        self.assertIn("column order/name mismatch", insp.details)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path)

    def test_backup_path_resolving_to_target_database_rejected(self):
        """create_sqlite_backup rejects any backup destination resolving or aliasing the target database."""
        db_path = os.path.join(self.temp_dir, "alias_target.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.close()

        # 1. backup_dir is the target database file itself
        with self.assertRaises(InvalidTargetError):
            create_sqlite_backup(db_path, backup_dir=db_path)

        # 2. backup destination filename resolves to target file
        with self.assertRaises(InvalidTargetError):
            create_sqlite_backup(
                db_path,
                backup_dir=os.path.dirname(db_path),
                backup_filename=os.path.basename(db_path)
            )


@unittest.skipUnless(HAS_ALEMBIC_RUNTIME, "Alembic runtime environment required for migration execution tests")
class TestAlembicAdoptionExecution(unittest.TestCase):
    """End-to-end tests executing actual Alembic migration commands on disposable SQLite databases."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="openpmx_exec_test_")

    def tearDown(self):
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_fresh_empty_database_adoption(self):
        """Adopting a fresh empty database upgrades directly to HEAD."""
        db_path = os.path.join(self.temp_dir, "fresh.db")

        result = run_migration(db_path)
        self.assertTrue(result.success)
        self.assertEqual(result.initial_state, DatabaseState.EMPTY)
        self.assertEqual(result.final_revision, HEAD_REVISION)

        # Verify all 8 tables and alembic_version exist
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
        tables = set(r[0] for r in cur.fetchall())
        conn.close()

        expected = {
            "readings", "alerts", "downtime_events", "machines",
            "users", "machine_notes", "alert_configurations", "alert_cooldowns",
            "alembic_version"
        }
        self.assertEqual(tables, expected)

    def test_exact_legacy_database_stamping_and_upgrade_preserves_records(self):
        """Adopting an existing legacy database stamps 0001, upgrades to head, and preserves all rows and last_seen."""
        db_path = os.path.join(self.temp_dir, "legacy_adopt.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)

        # Seed sample data matching live database volume
        for i in range(120):
            conn.execute("INSERT INTO readings (machine_id, bearing1_rms, overall_health) VALUES ('machine_001', ?, ?)", (0.1, 80.0))
            conn.execute("INSERT INTO alerts (machine_id, message) VALUES ('machine_001', 'Alert')", ())
        conn.execute("INSERT INTO downtime_events (machine_id, cause) VALUES ('machine_001', 'Maintenance')")
        conn.execute("INSERT INTO machines (machine_id, name, last_seen, status) VALUES ('machine_001', 'CNC Mill', '2026-01-01 12:00:00', 'healthy')")
        conn.execute("INSERT INTO users (username, email, hashed_password) VALUES ('admin', 'admin@openpmx.io', 'hash')")
        for j in range(3):
            conn.execute("INSERT INTO machine_notes (machine_id, note) VALUES ('machine_001', 'Note')", ())
        conn.commit()
        conn.close()

        # Run migration adoption
        result = run_migration(db_path)
        self.assertTrue(result.success)
        self.assertEqual(result.initial_state, DatabaseState.EXACT_LEGACY)
        self.assertEqual(result.final_revision, HEAD_REVISION)
        self.assertIsNotNone(result.backup_info)
        self.assertTrue(os.path.exists(result.backup_info.backup_path))

        # Verify all records and timestamps preserved
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        self.assertEqual(cur.execute("SELECT count(*) FROM readings").fetchone()[0], 120)
        self.assertEqual(cur.execute("SELECT count(*) FROM alerts").fetchone()[0], 120)
        self.assertEqual(cur.execute("SELECT count(*) FROM downtime_events").fetchone()[0], 1)
        self.assertEqual(cur.execute("SELECT count(*) FROM machines").fetchone()[0], 1)
        self.assertEqual(cur.execute("SELECT count(*) FROM users").fetchone()[0], 1)
        self.assertEqual(cur.execute("SELECT count(*) FROM machine_notes").fetchone()[0], 3)

        # Verify machines last_seen preserved and last_agent_heartbeat is NULL
        m_row = cur.execute("SELECT last_seen, last_agent_heartbeat FROM machines WHERE machine_id='machine_001'").fetchone()
        self.assertEqual(m_row["last_seen"], "2026-01-01 12:00:00")
        self.assertIsNone(m_row["last_agent_heartbeat"])

        # Verify new tables exist
        self.assertEqual(cur.execute("SELECT count(*) FROM alert_configurations").fetchone()[0], 0)
        self.assertEqual(cur.execute("SELECT count(*) FROM alert_cooldowns").fetchone()[0], 0)

        conn.close()

    def test_already_current_database_no_op(self):
        """Running adoption on a database already at HEAD performs no DDL and creates no backup."""
        db_path = os.path.join(self.temp_dir, "already_head.db")
        run_migration(db_path)  # Upgrades to head

        res = run_migration(db_path)
        self.assertTrue(res.success)
        self.assertEqual(res.initial_state, DatabaseState.ALREADY_MIGRATED)
        self.assertEqual(res.initial_revision, HEAD_REVISION)
        self.assertIsNone(res.backup_info, "Already current database should not create unnecessary backup")

    def test_upgrade_from_intermediate_revision(self):
        """Database at revision 0001 or 0002 upgrades cleanly to HEAD."""
        db_path = os.path.join(self.temp_dir, "intermediate.db")
        alembic_cfg = Config(ALEMBIC_INI)
        alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path}")

        # Upgrade to 0002 first
        command.upgrade(alembic_cfg, "0002_alert_configurations_and_cooldowns")
        insp = inspect_database(db_path)
        self.assertEqual(insp.current_revision, "0002_alert_configurations_and_cooldowns")

        # Run adoption runner
        res = run_migration(db_path)
        self.assertTrue(res.success)
        self.assertEqual(res.initial_revision, "0002_alert_configurations_and_cooldowns")
        self.assertEqual(res.final_revision, HEAD_REVISION)

    def test_successful_adoption_and_post_migration_physical_schema_verification(self):
        """Adopting a legacy database verifies physical schema of all 8 tables and indexes post-migration."""
        db_path = os.path.join(self.temp_dir, "adopt_verify.db")
        conn = sqlite3.connect(db_path)
        create_exact_legacy_database(conn)
        conn.execute("INSERT INTO machines (machine_id, name) VALUES ('m_1', 'Lathe')")
        conn.commit()
        conn.close()

        res = run_migration(db_path)
        self.assertTrue(res.success)
        self.assertEqual(res.final_revision, HEAD_REVISION)

        # Directly assert verify_head_physical_schema succeeds without exception
        verify_head_physical_schema(db_path)

        # Ensure inspection classifies it as ALREADY_MIGRATED with physical schema verified
        insp = inspect_database(db_path)
        self.assertEqual(insp.state, DatabaseState.ALREADY_MIGRATED)
        self.assertEqual(insp.current_revision, HEAD_REVISION)
        self.assertIn("Verified physical schema", insp.details)

    def test_inconsistent_schema_rejected_without_modification(self):
        """Inconsistent schema is rejected with InconsistentSchemaError and file is not modified."""
        db_path = os.path.join(self.temp_dir, "corrupt.db")
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE random_table (id INTEGER PRIMARY KEY);")
        conn.close()

        mtime_before = os.path.getmtime(db_path)
        with self.assertRaises(InconsistentSchemaError):
            run_migration(db_path)

        self.assertEqual(os.path.getmtime(db_path), mtime_before)


if __name__ == "__main__":
    unittest.main()
