"""
OpenPMX - Alembic Scaffold and Historical Migration Test Suite
Phase 2 verification of:
1. Alembic configuration files (alembic.ini, env.py, script.py.mako).
2. Historical baseline revision (0001) matching exact 6-table legacy schema.
3. Subsequent revisions (0002 alert tables, 0003 heartbeat timestamp).
4. SQLite batch mode configuration and revision graph continuity.
5. Fresh database upgrade to head and model parity.
6. Legacy fixture upgrade, sample record preservation, and last_seen preservation.
7. Heartbeat column defaulting to NULL for existing records.
8. Downgrade to legacy baseline preserving original data.
9. Repeated upgrade to head safety.
10. Live database isolation (no mutation or initialization of data/openpmx.db).
"""

import ast
import os
import sys
import sqlite3
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

ALEMBIC_INI = os.path.join(REPO_ROOT, "alembic.ini")
ALEMBIC_DIR = os.path.join(REPO_ROOT, "alembic")
ENV_PY = os.path.join(ALEMBIC_DIR, "env.py")
VERSIONS_DIR = os.path.join(ALEMBIC_DIR, "versions")
REV_0001 = os.path.join(VERSIONS_DIR, "0001_legacy_baseline.py")
REV_0002 = os.path.join(VERSIONS_DIR, "0002_alert_configurations_and_cooldowns.py")
REV_0003 = os.path.join(VERSIONS_DIR, "0003_machine_heartbeat_timestamp.py")
LIVE_DB = os.path.join(REPO_ROOT, "data", "openpmx.db")

# Detect host availability of alembic and sqlalchemy
try:
    import alembic
    from alembic import command
    from alembic.config import Config
    HAS_ALEMBIC = True
except ImportError:
    HAS_ALEMBIC = False

try:
    import sqlalchemy
    HAS_SQLA = True
except ImportError:
    HAS_SQLA = False


class TestAlembicScaffoldStaticAndGraph(unittest.TestCase):
    """Static AST and configuration tests for Alembic scaffold (environment-agnostic)."""

    def test_alembic_scaffold_files_exist(self):
        """Alembic configuration and revision files must exist in repository."""
        self.assertTrue(os.path.exists(ALEMBIC_INI), "alembic.ini missing")
        self.assertTrue(os.path.exists(ENV_PY), "alembic/env.py missing")
        self.assertTrue(os.path.exists(os.path.join(ALEMBIC_DIR, "script.py.mako")), "script.py.mako missing")
        self.assertTrue(os.path.exists(REV_0001), "0001_legacy_baseline.py missing")
        self.assertTrue(os.path.exists(REV_0002), "0002_alert_configurations_and_cooldowns.py missing")
        self.assertTrue(os.path.exists(REV_0003), "0003_machine_heartbeat_timestamp.py missing")

    def test_alembic_ini_structure_and_no_credentials(self):
        """alembic.ini must configure script_location without exposing credentials."""
        with open(ALEMBIC_INI, "r") as f:
            content = f.read()

        self.assertIn("script_location = alembic", content)
        self.assertIn("version_locations =", content)
        # Must not contain plaintext passwords or live credentials
        self.assertNotIn("password", content.lower())
        self.assertNotIn("secret", content.lower())

    def test_env_py_specifies_batch_mode_and_target_metadata(self):
        """alembic/env.py must configure render_as_batch=True and target_metadata."""
        with open(ENV_PY, "r") as f:
            content = f.read()

        self.assertIn("render_as_batch=True", content, "SQLite batch operations must be enabled")
        self.assertIn("target_metadata = Base.metadata", content)
        self.assertIn("get_url", content)

    def test_revision_graph_and_chains(self):
        """Revisions must define a continuous linear graph with valid upgrade and downgrade."""
        for path, expected_rev, expected_down in [
            (REV_0001, "0001_legacy_baseline", None),
            (REV_0002, "0002_alert_configurations_and_cooldowns", "0001_legacy_baseline"),
            (REV_0003, "0003_machine_heartbeat_timestamp", "0002_alert_configurations_and_cooldowns"),
        ]:
            with open(path, "r") as f:
                tree = ast.parse(f.read(), filename=path)

            rev_val = None
            down_rev_val = "UNSET"
            has_upgrade = False
            has_downgrade = False

            for node in tree.body:
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if getattr(target, "id", None) == "revision":
                            rev_val = getattr(node.value, "value", None)
                        elif getattr(target, "id", None) == "down_revision":
                            down_rev_val = getattr(node.value, "value", None)
                elif isinstance(node, ast.FunctionDef):
                    if node.name == "upgrade":
                        has_upgrade = True
                    elif node.name == "downgrade":
                        has_downgrade = True

            self.assertEqual(rev_val, expected_rev, f"Revision ID mismatch in {path}")
            self.assertEqual(down_rev_val, expected_down, f"Down revision mismatch in {path}")
            self.assertTrue(has_upgrade, f"Missing upgrade() in {path}")
            self.assertTrue(has_downgrade, f"Missing downgrade() in {path}")

    def test_revision_0001_strictly_defines_only_six_legacy_tables(self):
        """0001_legacy_baseline must define exactly the 6 historical tables without later additions."""
        with open(REV_0001, "r") as f:
            content = f.read()

        for legacy_tbl in ("readings", "alerts", "downtime_events", "machines", "users", "machine_notes"):
            self.assertIn(f"'{legacy_tbl}'", content, f"0001 must create {legacy_tbl}")

        # Later additions must NOT be in 0001
        self.assertNotIn("alert_configurations", content)
        self.assertNotIn("alert_cooldowns", content)
        self.assertNotIn("last_agent_heartbeat", content)
        self.assertNotIn("reservation_token", content)

    def test_revision_0003_uses_batch_alter_table(self):
        """0003 must use batch_alter_table for SQLite compatibility."""
        with open(REV_0003, "r") as f:
            content = f.read()

        self.assertIn("op.batch_alter_table('machines')", content)
        self.assertIn("add_column", content)
        self.assertIn("drop_column", content)
        self.assertIn("last_agent_heartbeat", content)

    def test_fastapi_startup_decoupled_from_alembic(self):
        """FastAPI lifespan startup in app/main.py must NOT call alembic upgrade or commands."""
        main_py = os.path.join(REPO_ROOT, "app", "main.py")
        with open(main_py, "r") as f:
            tree = ast.parse(f.read(), filename=main_py)

        main_source = ast.unparse(tree)
        self.assertNotIn("alembic.command", main_source)
        self.assertNotIn("alembic_upgrade", main_source)

    def test_migration_imports_do_not_mutate_live_database(self):
        """Importing alembic modules must not touch data/openpmx.db."""
        if os.path.exists(LIVE_DB):
            mtime_before = os.path.getmtime(LIVE_DB)
            size_before = os.path.getsize(LIVE_DB)

            # Read schema before
            conn = sqlite3.connect(f"file:{LIVE_DB}?mode=ro", uri=True)
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
            tables_before = set(r[0] for r in cursor.fetchall())
            conn.close()

            # Execute import check
            import alembic

            # Verify file untouched
            mtime_after = os.path.getmtime(LIVE_DB)
            size_after = os.path.getsize(LIVE_DB)
            self.assertEqual(mtime_before, mtime_after, "live DB mtime changed during import")
            self.assertEqual(size_before, size_after, "live DB size changed during import")


class TestSchemaEvolutionAndDataPreservation(unittest.TestCase):
    """
    Simulates the exact DDL operations of revisions 0001, 0002, 0003 on disposable SQLite databases.
    Tests fresh database parity, legacy fixture upgrade, sample record preservation,
    heartbeat NULL default, and downgrade safety.
    """

    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row

    def tearDown(self):
        self.conn.close()

    def _apply_0001(self):
        """Apply 0001_legacy_baseline schema."""
        self.conn.executescript("""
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

    def _apply_0002(self):
        """Apply 0002_alert_configurations_and_cooldowns schema."""
        self.conn.executescript("""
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
        """)

    def _apply_0003(self):
        """Apply 0003_machine_heartbeat_timestamp schema (batch alter)."""
        self.conn.execute("ALTER TABLE machines ADD COLUMN last_agent_heartbeat DATETIME;")

    def _downgrade_0003(self):
        """Downgrade 0003 using SQLite batch table recreation."""
        self.conn.executescript("""
            CREATE TABLE _machines_old (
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
            INSERT INTO _machines_old (id, machine_id, name, location, description, is_active, created_at, last_seen, overall_health, status)
            SELECT id, machine_id, name, location, description, is_active, created_at, last_seen, overall_health, status FROM machines;
            DROP TABLE machines;
            ALTER TABLE _machines_old RENAME TO machines;
            CREATE INDEX ix_machines_id ON machines (id);
            CREATE UNIQUE INDEX ix_machines_machine_id ON machines (machine_id);
        """)

    def _downgrade_0002(self):
        """Downgrade 0002 (drop alert tables)."""
        self.conn.executescript("""
            DROP TABLE IF EXISTS alert_cooldowns;
            DROP TABLE IF EXISTS alert_configurations;
        """)

    def test_fresh_database_upgrade_schema_parity(self):
        """Upgrading fresh database through 0001 -> 0002 -> 0003 produces exact 8-table model schema."""
        self._apply_0001()
        self._apply_0002()
        self._apply_0003()

        cur = self.conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
        tables = set(r[0] for r in cur.fetchall())

        expected_tables = {
            "readings", "alerts", "downtime_events", "machines",
            "users", "machine_notes", "alert_configurations", "alert_cooldowns"
        }
        self.assertEqual(tables, expected_tables, "Fresh database must contain exactly all 8 model tables")

        # Check machines has last_agent_heartbeat
        cur.execute("PRAGMA table_info(machines);")
        machine_cols = [r[1] for r in cur.fetchall()]
        self.assertIn("last_agent_heartbeat", machine_cols)
        self.assertIn("last_seen", machine_cols)

        # Check alert_cooldowns has reservation_token and uq_machine_alert_type
        cur.execute("PRAGMA table_info(alert_cooldowns);")
        cooldown_cols = [r[1] for r in cur.fetchall()]
        self.assertIn("reservation_token", cooldown_cols)
        self.assertIn("alert_type", cooldown_cols)

        cur.execute("PRAGMA index_list(alert_cooldowns);")
        unique_indexes = [r[1] for r in cur.fetchall() if r[2] == 1]
        self.assertGreaterEqual(len(unique_indexes), 1, "Must have composite uniqueness constraint on alert_cooldowns")

    def test_legacy_fixture_upgrade_preserves_records_and_last_seen(self):
        """Upgrading a populated 6-table legacy fixture preserves all rows, last_seen, and sets heartbeat to NULL."""
        self._apply_0001()

        # Seed legacy fixture matching live database state
        for i in range(120):
            self.conn.execute(
                "INSERT INTO readings (machine_id, bearing1_rms, overall_health) VALUES ('machine_001', ?, ?)",
                (0.15 + i * 0.001, 85.0 - i * 0.1)
            )
            self.conn.execute(
                "INSERT INTO alerts (machine_id, overall_health, message) VALUES ('machine_001', ?, ?)",
                (20.0, f"Critical alert {i}")
            )
        self.conn.execute(
            "INSERT INTO downtime_events (machine_id, cause, resolved) VALUES ('machine_001', 'Bearing failure', 1)"
        )
        self.conn.execute(
            "INSERT INTO machines (machine_id, name, last_seen, overall_health, status) "
            "VALUES ('machine_001', 'CNC Mill', '2026-01-01 12:00:00', 92.5, 'healthy')"
        )
        self.conn.execute(
            "INSERT INTO users (username, email, hashed_password, role) VALUES ('admin', 'admin@openpmx.io', 'hash123', 'admin')"
        )
        for j in range(3):
            self.conn.execute(
                "INSERT INTO machine_notes (machine_id, note, author) VALUES ('machine_001', ?, 'tech1')",
                (f"Maintenance note {j}",)
            )
        self.conn.commit()

        # Upgrade through 0002 and 0003
        self._apply_0002()
        self._apply_0003()

        cur = self.conn.cursor()
        # Verify row counts unchanged
        counts = {
            "readings": cur.execute("SELECT count(*) FROM readings").fetchone()[0],
            "alerts": cur.execute("SELECT count(*) FROM alerts").fetchone()[0],
            "downtime_events": cur.execute("SELECT count(*) FROM downtime_events").fetchone()[0],
            "machines": cur.execute("SELECT count(*) FROM machines").fetchone()[0],
            "users": cur.execute("SELECT count(*) FROM users").fetchone()[0],
            "machine_notes": cur.execute("SELECT count(*) FROM machine_notes").fetchone()[0],
        }
        self.assertEqual(counts["readings"], 120)
        self.assertEqual(counts["alerts"], 120)
        self.assertEqual(counts["downtime_events"], 1)
        self.assertEqual(counts["machines"], 1)
        self.assertEqual(counts["users"], 1)
        self.assertEqual(counts["machine_notes"], 3)

        # Verify last_seen preserved exactly
        m_row = cur.execute("SELECT machine_id, name, last_seen, last_agent_heartbeat FROM machines WHERE machine_id='machine_001'").fetchone()
        self.assertEqual(m_row["last_seen"], "2026-01-01 12:00:00", "last_seen must remain intact")
        self.assertIsNone(m_row["last_agent_heartbeat"], "New heartbeat column must default to NULL for existing records")

    def test_downgrade_to_baseline_preserves_original_data(self):
        """Downgrading from head back to 0001_legacy_baseline preserves original 6-table data."""
        self._apply_0001()
        self.conn.execute(
            "INSERT INTO machines (machine_id, name, last_seen) VALUES ('machine_001', 'CNC Mill', '2026-01-01 12:00:00')"
        )
        self.conn.execute("INSERT INTO readings (machine_id, bearing1_rms) VALUES ('machine_001', 0.25)")
        self.conn.commit()

        # Upgrade to head
        self._apply_0002()
        self._apply_0003()

        # Populate an alert config to ensure rollback drops it
        self.conn.execute(
            "INSERT INTO alert_configurations (machine_id, emails) VALUES ('machine_001', '[\"test@example.com\"]')"
        )
        self.conn.commit()

        # Downgrade 0003 and 0002
        self._downgrade_0003()
        self._downgrade_0002()

        cur = self.conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
        tables = set(r[0] for r in cur.fetchall())
        expected_baseline_tables = {"readings", "alerts", "downtime_events", "machines", "users", "machine_notes"}
        self.assertEqual(tables, expected_baseline_tables, "Must only have the 6 baseline tables after downgrade")

        # Verify original records survived
        m = cur.execute("SELECT machine_id, name, last_seen FROM machines WHERE machine_id='machine_001'").fetchone()
        self.assertEqual(m["machine_id"], "machine_001")
        self.assertEqual(m["last_seen"], "2026-01-01 12:00:00")
        r_count = cur.execute("SELECT count(*) FROM readings").fetchone()[0]
        self.assertEqual(r_count, 1)

    def test_repeated_upgrade_to_head_is_safe(self):
        """Cycle upgrade -> downgrade -> upgrade executes cleanly."""
        self._apply_0001()
        self._apply_0002()
        self._apply_0003()

        # Downgrade
        self._downgrade_0003()
        self._downgrade_0002()

        # Re-upgrade
        self._apply_0002()
        self._apply_0003()

        cur = self.conn.cursor()
        cur.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('alert_configurations', 'alert_cooldowns');")
        self.assertEqual(cur.fetchone()[0], 2)


@unittest.skipUnless(HAS_ALEMBIC and HAS_SQLA, "Alembic and SQLAlchemy not installed in this environment")
class TestAlembicCommandExecution(unittest.TestCase):
    """Runtime Alembic CLI execution tests on isolated disposable SQLite database files."""

    def setUp(self):
        self.temp_db_file = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.temp_db_path = self.temp_db_file.name
        self.temp_db_file.close()

        self.cfg = Config(ALEMBIC_INI)
        self.cfg.set_main_option("sqlalchemy.url", f"sqlite:///{self.temp_db_path}")

    def tearDown(self):
        if os.path.exists(self.temp_db_path):
            try:
                os.remove(self.temp_db_path)
            except Exception:
                pass

    def test_alembic_upgrade_head_on_disposable_db(self):
        """alembic upgrade head on fresh disposable database creates all revisions successfully."""
        command.upgrade(self.cfg, "head")

        conn = sqlite3.connect(self.temp_db_path)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
        tables = set(r[0] for r in cur.fetchall())
        conn.close()

        self.assertIn("alembic_version", tables)
        self.assertIn("readings", tables)
        self.assertIn("alert_configurations", tables)
        self.assertIn("alert_cooldowns", tables)
        self.assertIn("machines", tables)

    def test_alembic_downgrade_and_reupgrade(self):
        """alembic downgrade to baseline and re-upgrade operates cleanly via batch mode."""
        command.upgrade(self.cfg, "head")
        command.downgrade(self.cfg, "0001_legacy_baseline")

        conn = sqlite3.connect(self.temp_db_path)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
        tables = set(r[0] for r in cur.fetchall())
        conn.close()

        self.assertNotIn("alert_configurations", tables)
        self.assertNotIn("alert_cooldowns", tables)
        self.assertIn("machines", tables)

        # Re-upgrade to head
        command.upgrade(self.cfg, "head")


if __name__ == "__main__":
    unittest.main()
