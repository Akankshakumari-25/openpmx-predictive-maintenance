"""
OpenPMX Safe Alembic Adoption Runner

Provides a robust, guarded migration runner for OpenPMX with:
1. Explicit database target requirement (never silently falls back to live DB).
2. Canonical path resolution and strict protection against accidental live DB mutation.
3. Symlink rejection when resolving to protected database paths.
4. Deep schema state detection:
   - State A: Fresh empty database
   - State B: Exact historical 6-table legacy schema (matching 0001)
   - State C: Already migrated database with recognized alembic revision
   - State D: Inconsistent, partial, or unknown schema (strictly rejected)
5. SQLite consistent online backup API integration with integrity check and SHA-256 recording.
6. Safe baseline stamping and upgrade to head.
7. Conservative failure reporting and manual recovery guidance (never auto-overwrites).
"""

import os
import sys
import hashlib
import sqlite3
import uuid
from datetime import datetime
from enum import Enum
from typing import Optional, Dict, Any, List, Set, NamedTuple, Tuple

# Target repository root
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

ALEMBIC_INI = os.path.join(REPO_ROOT, "alembic.ini")
LIVE_DB_PATH = os.path.join(REPO_ROOT, "data", "openpmx.db")

RECOGNIZED_REVISIONS = {
    "0001_legacy_baseline",
    "0002_alert_configurations_and_cooldowns",
    "0003_machine_heartbeat_timestamp",
}
HEAD_REVISION = "0003_machine_heartbeat_timestamp"
BASELINE_REVISION = "0001_legacy_baseline"

# Exact column definitions (name, type, notnull, dflt_value, pk) for the 6 historical baseline tables
LEGACY_BASELINE_COLUMNS: Dict[str, Tuple[Tuple[str, str, int, Any, int], ...]] = {
    "readings": (
        ("id", "INTEGER", 1, None, 1),
        ("machine_id", "VARCHAR", 0, None, 0),
        ("timestamp", "DATETIME", 0, None, 0),
        ("bearing1_rms", "FLOAT", 0, None, 0),
        ("bearing2_rms", "FLOAT", 0, None, 0),
        ("bearing3_rms", "FLOAT", 0, None, 0),
        ("bearing4_rms", "FLOAT", 0, None, 0),
        ("bearing1_health", "FLOAT", 0, None, 0),
        ("bearing2_health", "FLOAT", 0, None, 0),
        ("bearing3_health", "FLOAT", 0, None, 0),
        ("bearing4_health", "FLOAT", 0, None, 0),
        ("overall_health", "FLOAT", 0, None, 0),
        ("alert", "BOOLEAN", 0, None, 0),
        ("message", "VARCHAR", 0, None, 0),
        ("created_at", "DATETIME", 0, None, 0),
    ),
    "alerts": (
        ("id", "INTEGER", 1, None, 1),
        ("machine_id", "VARCHAR", 0, None, 0),
        ("timestamp", "DATETIME", 0, None, 0),
        ("overall_health", "FLOAT", 0, None, 0),
        ("message", "VARCHAR", 0, None, 0),
        ("bearing_affected", "VARCHAR", 0, None, 0),
        ("created_at", "DATETIME", 0, None, 0),
        ("acknowledged", "BOOLEAN", 0, None, 0),
        ("acknowledged_by", "VARCHAR", 0, None, 0),
        ("acknowledged_at", "DATETIME", 0, None, 0),
        ("acknowledgement_note", "VARCHAR", 0, None, 0),
    ),
    "downtime_events": (
        ("id", "INTEGER", 1, None, 1),
        ("machine_id", "VARCHAR", 0, None, 0),
        ("start_time", "DATETIME", 0, None, 0),
        ("end_time", "DATETIME", 0, None, 0),
        ("duration_minutes", "FLOAT", 0, None, 0),
        ("cause", "VARCHAR", 0, None, 0),
        ("health_at_start", "FLOAT", 0, None, 0),
        ("resolved", "BOOLEAN", 0, None, 0),
        ("created_at", "DATETIME", 0, None, 0),
    ),
    "machines": (
        ("id", "INTEGER", 1, None, 1),
        ("machine_id", "VARCHAR", 0, None, 0),
        ("name", "VARCHAR", 0, None, 0),
        ("location", "VARCHAR", 0, None, 0),
        ("description", "VARCHAR", 0, None, 0),
        ("is_active", "BOOLEAN", 0, None, 0),
        ("created_at", "DATETIME", 0, None, 0),
        ("last_seen", "DATETIME", 0, None, 0),
        ("overall_health", "FLOAT", 0, None, 0),
        ("status", "VARCHAR", 0, None, 0),
    ),
    "users": (
        ("id", "INTEGER", 1, None, 1),
        ("username", "VARCHAR", 0, None, 0),
        ("email", "VARCHAR", 0, None, 0),
        ("hashed_password", "VARCHAR", 0, None, 0),
        ("role", "VARCHAR", 0, None, 0),
        ("is_active", "BOOLEAN", 0, None, 0),
        ("created_at", "DATETIME", 0, None, 0),
        ("last_login", "DATETIME", 0, None, 0),
    ),
    "machine_notes": (
        ("id", "INTEGER", 1, None, 1),
        ("machine_id", "VARCHAR", 0, None, 0),
        ("note", "VARCHAR", 0, None, 0),
        ("author", "VARCHAR", 0, None, 0),
        ("category", "VARCHAR", 0, None, 0),
        ("created_at", "DATETIME", 0, None, 0),
    ),
}

# Revision 0002 additions: alert_configurations and alert_cooldowns
ALERT_CONFIGURATIONS_COLUMNS: Tuple[Tuple[str, str, int, Any, int], ...] = (
    ("id", "INTEGER", 1, None, 1),
    ("machine_id", "VARCHAR", 1, None, 0),
    ("emails", "VARCHAR", 1, None, 0),
    ("smtp_server", "VARCHAR", 0, None, 0),
    ("smtp_port", "INTEGER", 0, None, 0),
    ("smtp_username", "VARCHAR", 0, None, 0),
    ("use_ssl", "BOOLEAN", 0, None, 0),
    ("cooldown_hours", "FLOAT", 0, None, 0),
    ("updated_at", "DATETIME", 0, None, 0),
)

ALERT_COOLDOWNS_COLUMNS: Tuple[Tuple[str, str, int, Any, int], ...] = (
    ("id", "INTEGER", 1, None, 1),
    ("machine_id", "VARCHAR", 1, None, 0),
    ("alert_type", "VARCHAR", 1, None, 0),
    ("last_sent", "DATETIME", 1, None, 0),
    ("reservation_token", "VARCHAR", 0, None, 0),
    ("updated_at", "DATETIME", 0, None, 0),
)

# Revision 0003 machines columns: baseline columns + last_agent_heartbeat
MACHINES_0003_COLUMNS: Tuple[Tuple[str, str, int, Any, int], ...] = LEGACY_BASELINE_COLUMNS["machines"] + (
    ("last_agent_heartbeat", "DATETIME", 0, None, 0),
)

# Required indexes (name, unique, columns) for historical baseline tables
LEGACY_REQUIRED_INDEXES: Dict[str, List[Tuple[Optional[str], bool, Tuple[str, ...]]]] = {
    "readings": [
        ("ix_readings_id", False, ("id",)),
        ("ix_readings_machine_id", False, ("machine_id",)),
    ],
    "alerts": [
        ("ix_alerts_id", False, ("id",)),
        ("ix_alerts_machine_id", False, ("machine_id",)),
    ],
    "downtime_events": [
        ("ix_downtime_events_id", False, ("id",)),
        ("ix_downtime_events_machine_id", False, ("machine_id",)),
    ],
    "machines": [
        ("ix_machines_id", False, ("id",)),
        ("ix_machines_machine_id", True, ("machine_id",)),
    ],
    "users": [
        ("ix_users_id", False, ("id",)),
        ("ix_users_username", True, ("username",)),
        ("ix_users_email", True, ("email",)),
    ],
    "machine_notes": [
        ("ix_machine_notes_id", False, ("id",)),
        ("ix_machine_notes_machine_id", False, ("machine_id",)),
    ],
}

ALERT_CONFIGURATIONS_INDEXES: List[Tuple[Optional[str], bool, Tuple[str, ...]]] = [
    ("ix_alert_configurations_id", False, ("id",)),
    ("ix_alert_configurations_machine_id", True, ("machine_id",)),
]

ALERT_COOLDOWNS_INDEXES: List[Tuple[Optional[str], bool, Tuple[str, ...]]] = [
    ("ix_alert_cooldowns_id", False, ("id",)),
    ("ix_alert_cooldowns_machine_id", False, ("machine_id",)),
    ("ix_alert_cooldowns_alert_type", False, ("alert_type",)),
    (None, True, ("machine_id", "alert_type")),  # UniqueConstraint on (machine_id, alert_type)
]

# Set representation of column names for backward compatibility
EXPECTED_BASELINE_COLUMNS: Dict[str, Set[str]] = {
    tbl: set(col[0] for col in cols) for tbl, cols in LEGACY_BASELINE_COLUMNS.items()
}


class DatabaseState(Enum):
    EMPTY = "EMPTY"                     # State A: No application tables
    EXACT_LEGACY = "EXACT_LEGACY"       # State B: Exact 6 legacy tables without alembic history
    ALREADY_MIGRATED = "ALREADY_MIGRATED" # State C: alembic_version present with recognized revision
    INCONSISTENT = "INCONSISTENT"       # State D: Partial, mismatched, or unknown schema


class BackupMetadata(NamedTuple):
    source_path: str
    backup_path: str
    sha256: str
    created_at: datetime


class DatabaseInspectionResult(NamedTuple):
    target_path: str
    state: DatabaseState
    tables: List[str]
    current_revision: Optional[str]
    details: str


class MigrationResult(NamedTuple):
    target_path: str
    initial_state: DatabaseState
    initial_revision: Optional[str]
    final_revision: str
    backup_info: Optional[BackupMetadata]
    success: bool
    message: str


# Custom Exceptions
class MigrationRunnerError(Exception):
    """Base error for migration runner."""
    pass


class ProtectedDatabaseError(MigrationRunnerError):
    """Raised when an operation targets the protected live database without authorization."""
    pass


class InvalidTargetError(MigrationRunnerError):
    """Raised when an explicit database target is missing, invalid, or a dangerous symlink."""
    pass


class InconsistentSchemaError(MigrationRunnerError):
    """Raised when the database has a partial, corrupted, or unrecognized schema."""
    pass


class UnknownRevisionError(MigrationRunnerError):
    """Raised when alembic_version contains an unmapped or unrecognized revision."""
    pass


class AlembicUnavailableError(MigrationRunnerError):
    """Raised when Alembic or SQLAlchemy packages are not installed in the environment."""
    pass


def resolve_and_validate_target(
    db_path: Optional[str],
    allow_production: bool = False,
    production_token: Optional[str] = None
) -> str:
    """
    Validates and canonicalizes the target database path.
    Enforces:
    - Target must be explicitly provided (no silent defaults).
    - Rejects symlinks pointing to the protected live database.
    - Strictly rejects the live database path unless deliberate authorization is supplied.
    """
    if db_path is None or not str(db_path).strip():
        raise InvalidTargetError(
            "Explicit database target path is required. "
            "Defaulting or falling back to the live database is strictly prohibited."
        )

    clean_path = str(db_path).strip()

    # Detect symlink directly
    is_symlink = os.path.islink(clean_path)

    real_target = os.path.realpath(os.path.abspath(clean_path))
    real_live = os.path.realpath(os.path.abspath(LIVE_DB_PATH))

    # Reject symlinks resolving to live database
    if is_symlink and real_target == real_live:
        raise ProtectedDatabaseError(
            f"Target path '{clean_path}' is a symlink resolving to the protected live database: {real_live}"
        )

    # Check for live database match
    if real_target == real_live:
        # Require explicit multi-token production authorization
        env_auth = os.getenv("OPENPMX_AUTHORIZE_PRODUCTION_MIGRATION", "").strip()
        expected_token = "AUTHORIZE_OPENPMX_PRODUCTION_MIGRATION"

        authorized = (
            allow_production is True and
            production_token == expected_token and
            env_auth == expected_token
        )

        if not authorized:
            raise ProtectedDatabaseError(
                f"Target database '{clean_path}' resolves to protected live database: {real_live}. "
                "Migration against the live database is prohibited in this phase without reviewed multi-token authorization."
            )

    return real_target


def _verify_table_columns_and_indexes(
    cur: sqlite3.Cursor,
    tbl: str,
    expected_cols: Tuple[Tuple[str, str, int, Any, int], ...],
    expected_indexes: Optional[List[Tuple[Optional[str], bool, Tuple[str, ...]]]] = None,
    allow_extra_indexes: bool = False
) -> List[str]:
    """
    Verifies that a table's physical structure matches the expected specification:
    - Exact column count
    - Exact column order and names
    - SQLite column types (case-insensitive)
    - Column nullability (notnull)
    - Primary key status (pk)
    - Column defaults (dflt_value)
    - Required unique and non-unique indexes
    - Optionally checks that no unexpected extra indexes exist
    """
    errors: List[str] = []
    cur.execute(f"PRAGMA table_info({tbl});")
    actual_rows = cur.fetchall()

    if len(actual_rows) != len(expected_cols):
        act_names = set(r[1] for r in actual_rows)
        exp_names = set(c[0] for c in expected_cols)
        missing = exp_names - act_names
        extra = act_names - exp_names
        msg = f"Table '{tbl}' column count mismatch: expected {len(expected_cols)}, found {len(actual_rows)}"
        if missing:
            msg += f" (missing columns: {missing})"
        if extra:
            msg += f" (extra columns: {extra})"
        errors.append(msg)
        return errors

    for i, (exp_name, exp_type, exp_notnull, exp_dflt, exp_pk) in enumerate(expected_cols):
        act_cid, act_name, act_type, act_notnull, act_dflt, act_pk = actual_rows[i]

        if act_name != exp_name:
            errors.append(
                f"Table '{tbl}' column order/name mismatch at index {i}: expected '{exp_name}', found '{act_name}'"
            )
            continue

        if act_type.upper() != exp_type.upper():
            errors.append(
                f"Table '{tbl}' column '{act_name}' type mismatch: expected {exp_type}, found {act_type}"
            )

        if act_notnull != exp_notnull:
            errors.append(
                f"Table '{tbl}' column '{act_name}' nullability mismatch: expected notnull={exp_notnull}, found {act_notnull}"
            )

        if act_pk != exp_pk:
            errors.append(
                f"Table '{tbl}' column '{act_name}' primary key mismatch: expected pk={exp_pk}, found {act_pk}"
            )

        if act_dflt != exp_dflt:
            errors.append(
                f"Table '{tbl}' column '{act_name}' default value mismatch: expected {exp_dflt}, found {act_dflt}"
            )

    if expected_indexes is not None:
        cur.execute(f"PRAGMA index_list({tbl});")
        idx_rows = cur.fetchall()
        actual_indexes = []
        for r in idx_rows:
            idx_name = r[1]
            idx_unique = bool(r[2])
            cur.execute(f"PRAGMA index_info({idx_name});")
            idx_cols = tuple(c[2] for c in cur.fetchall())
            actual_indexes.append({
                "name": idx_name,
                "unique": idx_unique,
                "columns": idx_cols
            })

        for exp_idx_name, exp_unique, exp_cols in expected_indexes:
            matched = False
            for act_idx in actual_indexes:
                if act_idx["unique"] == exp_unique and act_idx["columns"] == exp_cols:
                    if (
                        exp_idx_name is None
                        or exp_idx_name.startswith("sqlite_autoindex_")
                        or act_idx["name"] == exp_idx_name
                        or act_idx["name"].startswith("sqlite_autoindex_")
                    ):
                        matched = True
                        break
            if not matched:
                type_desc = "unique " if exp_unique else "non-unique "
                name_desc = (
                    f" (named '{exp_idx_name}')"
                    if exp_idx_name and not exp_idx_name.startswith("sqlite_autoindex_")
                    else ""
                )
                errors.append(
                    f"Table '{tbl}' missing required {type_desc}index on columns {exp_cols}{name_desc}"
                )

        if not allow_extra_indexes:
            # Check for unexpected extra indexes
            if len(actual_indexes) > len(expected_indexes):
                act_names = {a["name"] for a in actual_indexes}
                exp_names = {e[0] for e in expected_indexes if e[0]}
                extra = act_names - exp_names
                extra_filtered = {n for n in extra if not n.startswith("sqlite_autoindex_")}
                if extra_filtered:
                    errors.append(f"Table '{tbl}' has unexpected extra indexes: {extra_filtered}")

    return errors


def _verify_physical_schema_for_revision(
    cur: sqlite3.Cursor,
    tables: List[str],
    revision: str
) -> List[str]:
    """
    Verifies that the physical schema objects in the database genuinely match
    the claimed Alembic revision.
    """
    errors: List[str] = []
    table_set = set(tables)

    # Check for unexpected views or triggers
    cur.execute("SELECT name, type FROM sqlite_master WHERE type IN ('view', 'trigger');")
    unexpected_objects = cur.fetchall()
    if unexpected_objects:
        errors.append(f"Unexpected schema objects present: {unexpected_objects}")

    if revision == "0001_legacy_baseline":
        expected_tables = set(LEGACY_BASELINE_COLUMNS.keys()) | {"alembic_version"}
        if table_set != expected_tables:
            missing = expected_tables - table_set
            extra = table_set - expected_tables
            errors.append(f"Revision '0001' table set mismatch (missing: {missing}, extra: {extra})")
            return errors

        # Verify baseline tables
        for tbl, cols in LEGACY_BASELINE_COLUMNS.items():
            errs = _verify_table_columns_and_indexes(
                cur, tbl, cols,
                expected_indexes=LEGACY_REQUIRED_INDEXES.get(tbl),
                allow_extra_indexes=True
            )
            errors.extend(errs)

        # Confirm machines does NOT have last_agent_heartbeat
        cur.execute("PRAGMA table_info(machines);")
        machine_cols = [r[1] for r in cur.fetchall()]
        if "last_agent_heartbeat" in machine_cols:
            errors.append("Table 'machines' unexpectedly contains 'last_agent_heartbeat' in revision 0001")

        # Confirm 0002 tables do NOT exist
        if "alert_configurations" in table_set or "alert_cooldowns" in table_set:
            errors.append("Revision 0002 alert tables unexpectedly present in revision 0001")

    elif revision == "0002_alert_configurations_and_cooldowns":
        expected_tables = set(LEGACY_BASELINE_COLUMNS.keys()) | {
            "alert_configurations", "alert_cooldowns", "alembic_version"
        }
        if table_set != expected_tables:
            missing = expected_tables - table_set
            extra = table_set - expected_tables
            errors.append(f"Revision '0002' table set mismatch (missing: {missing}, extra: {extra})")
            return errors

        # Verify baseline tables
        for tbl, cols in LEGACY_BASELINE_COLUMNS.items():
            errs = _verify_table_columns_and_indexes(
                cur, tbl, cols,
                expected_indexes=LEGACY_REQUIRED_INDEXES.get(tbl),
                allow_extra_indexes=True
            )
            errors.extend(errs)

        cur.execute("PRAGMA table_info(machines);")
        machine_cols = [r[1] for r in cur.fetchall()]
        if "last_agent_heartbeat" in machine_cols:
            errors.append("Table 'machines' unexpectedly contains 'last_agent_heartbeat' in revision 0002")

        # Verify alert_configurations
        errs = _verify_table_columns_and_indexes(
            cur, "alert_configurations", ALERT_CONFIGURATIONS_COLUMNS,
            expected_indexes=ALERT_CONFIGURATIONS_INDEXES,
            allow_extra_indexes=True
        )
        errors.extend(errs)

        # Verify alert_cooldowns
        errs = _verify_table_columns_and_indexes(
            cur, "alert_cooldowns", ALERT_COOLDOWNS_COLUMNS,
            expected_indexes=ALERT_COOLDOWNS_INDEXES,
            allow_extra_indexes=True
        )
        errors.extend(errs)

    elif revision == "0003_machine_heartbeat_timestamp":
        expected_tables = set(LEGACY_BASELINE_COLUMNS.keys()) | {
            "alert_configurations", "alert_cooldowns", "alembic_version"
        }
        if table_set != expected_tables:
            missing = expected_tables - table_set
            extra = table_set - expected_tables
            errors.append(f"Revision '0003' table set mismatch (missing: {missing}, extra: {extra})")
            return errors

        # Verify baseline tables other than machines
        for tbl, cols in LEGACY_BASELINE_COLUMNS.items():
            if tbl == "machines":
                continue
            errs = _verify_table_columns_and_indexes(
                cur, tbl, cols,
                expected_indexes=LEGACY_REQUIRED_INDEXES.get(tbl),
                allow_extra_indexes=True
            )
            errors.extend(errs)

        # Verify machines with last_agent_heartbeat
        errs = _verify_table_columns_and_indexes(
            cur, "machines", MACHINES_0003_COLUMNS,
            expected_indexes=LEGACY_REQUIRED_INDEXES.get("machines"),
            allow_extra_indexes=True
        )
        errors.extend(errs)

        # Verify alert_configurations
        errs = _verify_table_columns_and_indexes(
            cur, "alert_configurations", ALERT_CONFIGURATIONS_COLUMNS,
            expected_indexes=ALERT_CONFIGURATIONS_INDEXES,
            allow_extra_indexes=True
        )
        errors.extend(errs)

        # Verify alert_cooldowns
        errs = _verify_table_columns_and_indexes(
            cur, "alert_cooldowns", ALERT_COOLDOWNS_COLUMNS,
            expected_indexes=ALERT_COOLDOWNS_INDEXES,
            allow_extra_indexes=True
        )
        errors.extend(errs)

    else:
        errors.append(f"Unrecognized revision identifier '{revision}'")

    return errors


def verify_head_physical_schema(db_path: str) -> None:
    """
    Directly asserts that all 8 expected application tables, required columns,
    required indexes, and machines.last_agent_heartbeat physically exist on the database.
    Raises RuntimeError on any discrepancy.
    """
    real_path = os.path.realpath(os.path.abspath(db_path))
    conn = sqlite3.connect(f"file:{real_path}?mode=ro", uri=True)
    cur = conn.cursor()
    try:
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
        tables = [r[0] for r in cur.fetchall()]

        cur.execute("SELECT version_num FROM alembic_version LIMIT 1;")
        row = cur.fetchone()
        version = row[0] if row else None
        if version != HEAD_REVISION:
            raise RuntimeError(
                f"Post-migration alembic_version mismatch: expected '{HEAD_REVISION}', found '{version}'"
            )

        errors = _verify_physical_schema_for_revision(cur, tables, HEAD_REVISION)
        if errors:
            raise RuntimeError(
                f"Post-migration physical schema verification failed: {'; '.join(errors)}"
            )
    finally:
        conn.close()


def create_sqlite_backup(
    db_path: str,
    backup_dir: Optional[str] = None,
    backup_filename: Optional[str] = None
) -> BackupMetadata:
    """
    Creates an online, transaction-consistent backup using SQLite's backup API.
    Verifies backup integrity and records SHA-256 digest. Never overwrites existing files.
    Rejects paths that alias or resolve to the target database.
    """
    real_path = os.path.realpath(os.path.abspath(db_path))
    if not os.path.exists(real_path):
        raise FileNotFoundError(f"Database file to back up does not exist: {real_path}")

    target_dir = os.path.dirname(real_path) or "."
    target_backup_dir = backup_dir or os.path.join(target_dir, "backups")
    real_backup_dir = os.path.realpath(os.path.abspath(target_backup_dir))

    # Reject backup directory resolving to the target database file
    if real_backup_dir == real_path:
        raise InvalidTargetError(
            f"Backup directory '{real_backup_dir}' aliases the target database file: {real_path}"
        )
    if os.path.exists(real_backup_dir) and not os.path.isdir(real_backup_dir):
        raise InvalidTargetError(
            f"Backup destination directory '{real_backup_dir}' is an existing file, not a directory."
        )

    os.makedirs(real_backup_dir, exist_ok=True)

    if backup_filename:
        filename = str(backup_filename).strip()
    else:
        timestamp_str = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        unique_suffix = uuid.uuid4().hex[:8]
        base_name = os.path.basename(real_path)
        filename = f"{base_name}.bak_{timestamp_str}_{unique_suffix}.db"

    backup_path = os.path.join(real_backup_dir, filename)
    real_backup_path = os.path.realpath(os.path.abspath(backup_path))

    # Reject backup destination path resolving to the target database file
    if real_backup_path == real_path:
        raise InvalidTargetError(
            f"Backup destination path '{real_backup_path}' aliases the target database file: {real_path}"
        )

    if os.path.exists(real_backup_path):
        raise FileExistsError(f"Backup destination file already exists: {real_backup_path}")

    # Use SQLite consistent backup API
    src_conn = sqlite3.connect(f"file:{real_path}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(real_backup_path)
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    # Verify backup integrity
    verify_conn = sqlite3.connect(f"file:{real_backup_path}?mode=ro", uri=True)
    try:
        cur = verify_conn.cursor()
        cur.execute("PRAGMA integrity_check;")
        res = cur.fetchone()
        if not res or res[0] != "ok":
            raise RuntimeError(f"Backup verification failed for {real_backup_path}: {res}")
    finally:
        verify_conn.close()

    # Compute SHA-256
    hasher = hashlib.sha256()
    with open(real_backup_path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    digest = hasher.hexdigest()

    return BackupMetadata(
        source_path=real_path,
        backup_path=real_backup_path,
        sha256=digest,
        created_at=datetime.utcnow()
    )


def inspect_database(db_path: str) -> DatabaseInspectionResult:
    """
    Deeply inspects the target database and categorizes its state:
    - State A (EMPTY): 0 application tables
    - State B (EXACT_LEGACY): Exactly the 6 legacy tables matching revision 0001
    - State C (ALREADY_MIGRATED): alembic_version present with recognized revision and verified physical schema
    - State D (INCONSISTENT): Mismatched columns, missing tables, unverified schema, or unknown revisions
    """
    real_path = os.path.realpath(os.path.abspath(db_path))

    if not os.path.exists(real_path) or os.path.getsize(real_path) == 0:
        return DatabaseInspectionResult(
            target_path=real_path,
            state=DatabaseState.EMPTY,
            tables=[],
            current_revision=None,
            details="Database file does not exist or has zero size (empty)."
        )

    conn = sqlite3.connect(f"file:{real_path}?mode=ro", uri=True)
    cur = conn.cursor()

    try:
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
        tables = [r[0] for r in cur.fetchall()]
        table_set = set(tables)

        if not tables:
            return DatabaseInspectionResult(
                target_path=real_path,
                state=DatabaseState.EMPTY,
                tables=[],
                current_revision=None,
                details="Database has SQLite header but zero application tables."
            )

        # Check for Alembic version table (State C)
        if "alembic_version" in table_set:
            try:
                cur.execute("SELECT version_num FROM alembic_version LIMIT 1;")
                row = cur.fetchone()
                version = row[0] if row else None
            except Exception as e:
                return DatabaseInspectionResult(
                    target_path=real_path,
                    state=DatabaseState.INCONSISTENT,
                    tables=tables,
                    current_revision=None,
                    details=f"alembic_version table exists but could not be read: {e}"
                )

            if version not in RECOGNIZED_REVISIONS:
                return DatabaseInspectionResult(
                    target_path=real_path,
                    state=DatabaseState.INCONSISTENT,
                    tables=tables,
                    current_revision=version,
                    details=f"Unrecognized Alembic revision '{version}'."
                )

            # Hardened State C verification: physical schema must match claimed revision
            schema_errors = _verify_physical_schema_for_revision(cur, tables, version)
            if schema_errors:
                return DatabaseInspectionResult(
                    target_path=real_path,
                    state=DatabaseState.INCONSISTENT,
                    tables=tables,
                    current_revision=version,
                    details=f"Database claimed revision '{version}' but physical schema is inconsistent: {'; '.join(schema_errors)}"
                )

            return DatabaseInspectionResult(
                target_path=real_path,
                state=DatabaseState.ALREADY_MIGRATED,
                tables=tables,
                current_revision=version,
                details=f"Verified physical schema for Alembic revision '{version}'."
            )

        # Check for Exact Legacy Schema (State B)
        legacy_expected = set(LEGACY_BASELINE_COLUMNS.keys())
        if table_set == legacy_expected:
            discrepancies: List[str] = []

            # Check for unexpected views or triggers
            cur.execute("SELECT name, type FROM sqlite_master WHERE type IN ('view', 'trigger');")
            unexpected_objects = cur.fetchall()
            if unexpected_objects:
                discrepancies.append(f"Unexpected schema objects present: {unexpected_objects}")

            # Verify every column, order, type, nullability, PK, default, and index on all 6 tables
            for tbl, cols in LEGACY_BASELINE_COLUMNS.items():
                errs = _verify_table_columns_and_indexes(
                    cur, tbl, cols,
                    expected_indexes=LEGACY_REQUIRED_INDEXES.get(tbl),
                    allow_extra_indexes=False
                )
                discrepancies.extend(errs)

            # Check that machines specifically does NOT have last_agent_heartbeat
            cur.execute("PRAGMA table_info(machines);")
            machine_cols = [r[1] for r in cur.fetchall()]
            if "last_agent_heartbeat" in machine_cols:
                discrepancies.append("Table 'machines' unexpectedly contains 'last_agent_heartbeat'")

            if not discrepancies:
                return DatabaseInspectionResult(
                    target_path=real_path,
                    state=DatabaseState.EXACT_LEGACY,
                    tables=tables,
                    current_revision=None,
                    details="Verified exact 6-table legacy baseline physical schema (matches revision 0001)."
                )
            else:
                return DatabaseInspectionResult(
                    target_path=real_path,
                    state=DatabaseState.INCONSISTENT,
                    tables=tables,
                    current_revision=None,
                    details=f"Tables match legacy names but physical schema diverges: {'; '.join(discrepancies)}"
                )

        # Any other combination of tables is Inconsistent / Partial (State D)
        return DatabaseInspectionResult(
            target_path=real_path,
            state=DatabaseState.INCONSISTENT,
            tables=tables,
            current_revision=None,
            details=f"Unrecognized table structure: found {tables}, expected empty, legacy 6 tables, or alembic_version."
        )

    finally:
        conn.close()


def run_migration(
    db_path: str,
    dry_run: bool = False,
    backup_dir: Optional[str] = None,
    allow_production: bool = False,
    production_token: Optional[str] = None
) -> MigrationResult:
    """
    Executes safe migration adoption against the target database.
    1. Validates and resolves path.
    2. Inspects database state.
    3. Handles State A (empty), State B (exact legacy), State C (migrated).
    4. Rejects State D (inconsistent).
    5. Backs up database before modifying.
    6. Stamps baseline and upgrades to head.
    7. Verifies final schema and revision.
    """
    real_path = resolve_and_validate_target(
        db_path=db_path,
        allow_production=allow_production,
        production_token=production_token
    )

    print(f"[MIGRATION RUNNER] Target database resolved to: {real_path}")

    inspection = inspect_database(real_path)
    print(f"[MIGRATION RUNNER] Detected database state: {inspection.state.value} ({inspection.details})")

    if dry_run:
        return MigrationResult(
            target_path=real_path,
            initial_state=inspection.state,
            initial_revision=inspection.current_revision,
            final_revision=inspection.current_revision or "NONE",
            backup_info=None,
            success=True,
            message=f"Dry run inspection complete. Target state: {inspection.state.value} ({inspection.details})"
        )

    # Reject Inconsistent / Partial Schema (State D)
    if inspection.state == DatabaseState.INCONSISTENT:
        raise InconsistentSchemaError(
            f"Cannot adopt database at '{real_path}'. Schema is partial, unrecognized, or corrupted: {inspection.details}"
        )

    # Check for Alembic package availability
    try:
        from alembic import command
        from alembic.config import Config
    except ImportError as e:
        raise AlembicUnavailableError(
            f"Alembic and SQLAlchemy must be installed to execute migrations: {e}"
        ) from e

    alembic_cfg = Config(ALEMBIC_INI)
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{real_path}")

    backup_info: Optional[BackupMetadata] = None

    # Handle State C: Already Migrated
    if inspection.state == DatabaseState.ALREADY_MIGRATED:
        current_rev = inspection.current_revision
        if current_rev == HEAD_REVISION:
            print(f"[MIGRATION RUNNER] Database is already at HEAD revision ({HEAD_REVISION}). No migrations needed.")
            return MigrationResult(
                target_path=real_path,
                initial_state=inspection.state,
                initial_revision=current_rev,
                final_revision=HEAD_REVISION,
                backup_info=None,
                success=True,
                message="Database is already up-to-date at head."
            )

        if current_rev not in RECOGNIZED_REVISIONS:
            raise UnknownRevisionError(f"Database has unknown revision '{current_rev}'. Aborting.")

        # Create pre-migration backup before upgrading
        backup_info = create_sqlite_backup(real_path, backup_dir=backup_dir)
        print(f"[MIGRATION RUNNER] Created verified pre-migration backup at: {backup_info.backup_path} (SHA-256: {backup_info.sha256[:16]}...)")

        try:
            print(f"[MIGRATION RUNNER] Upgrading database from revision {current_rev} to HEAD ({HEAD_REVISION})...")
            command.upgrade(alembic_cfg, "head")
        except Exception as e:
            _report_failure(real_path, backup_info, e)
            raise

    # Handle State B: Exact Legacy Database
    elif inspection.state == DatabaseState.EXACT_LEGACY:
        # Create and verify pre-migration backup
        backup_info = create_sqlite_backup(real_path, backup_dir=backup_dir)
        print(f"[MIGRATION RUNNER] Created verified pre-migration backup at: {backup_info.backup_path} (SHA-256: {backup_info.sha256[:16]}...)")

        try:
            # 1. Stamp only verified baseline revision 0001
            print(f"[MIGRATION RUNNER] Stamping verified baseline revision '{BASELINE_REVISION}'...")
            command.stamp(alembic_cfg, BASELINE_REVISION)

            # 2. Upgrade to head
            print(f"[MIGRATION RUNNER] Upgrading from baseline to HEAD ({HEAD_REVISION})...")
            command.upgrade(alembic_cfg, "head")
        except Exception as e:
            _report_failure(real_path, backup_info, e)
            raise

    # Handle State A: Fresh Empty Database
    elif inspection.state == DatabaseState.EMPTY:
        # Backup only if file exists and has content
        if os.path.exists(real_path) and os.path.getsize(real_path) > 0:
            backup_info = create_sqlite_backup(real_path, backup_dir=backup_dir)
            print(f"[MIGRATION RUNNER] Backed up initial file to: {backup_info.backup_path}")

        try:
            print(f"[MIGRATION RUNNER] Upgrading fresh empty database to HEAD ({HEAD_REVISION})...")
            command.upgrade(alembic_cfg, "head")
        except Exception as e:
            _report_failure(real_path, backup_info, e)
            raise

    # Verify post-migration physical schema and revision
    post_inspection = inspect_database(real_path)
    if post_inspection.state != DatabaseState.ALREADY_MIGRATED or post_inspection.current_revision != HEAD_REVISION:
        raise RuntimeError(
            f"Post-migration verification failed: expected revision '{HEAD_REVISION}', "
            f"found state '{post_inspection.state.value}' (revision: '{post_inspection.current_revision}'): {post_inspection.details}"
        )

    # Explicit direct physical schema check
    verify_head_physical_schema(real_path)

    print(f"[MIGRATION RUNNER] Migration completed successfully. Final revision: {HEAD_REVISION}")
    return MigrationResult(
        target_path=real_path,
        initial_state=inspection.state,
        initial_revision=inspection.current_revision,
        final_revision=HEAD_REVISION,
        backup_info=backup_info,
        success=True,
        message=f"Successfully migrated from {inspection.state.value} to {HEAD_REVISION}."
    )


def _report_failure(target_path: str, backup_info: Optional[BackupMetadata], error: Exception) -> None:
    """Formats and prints conservative manual recovery instructions on failure."""
    lines = [
        "\n" + "=" * 72,
        "[MIGRATION FAILED] Migration execution encountered an unhandled error:",
        f"  Error: {error}",
        "=" * 72,
        "MANUAL RECOVERY PROCEDURE:",
        f"1. Target database remains preserved at: {target_path}",
    ]
    if backup_info:
        lines.extend([
            f"2. Verified pre-migration backup is stored at: {backup_info.backup_path}",
            f"   Backup SHA-256 Digest: {backup_info.sha256}",
            "3. To restore the database manually from the backup:",
            f"   sqlite3 \"{backup_info.backup_path}\" \".backup '{target_path}'\"",
            f"   (or copy file: cp \"{backup_info.backup_path}\" \"{target_path}\")",
            "4. Verify database integrity after manual restore:",
            f"   sqlite3 \"{target_path}\" \"PRAGMA integrity_check;\"",
        ])
    else:
        lines.append("2. No pre-migration backup was created because the database was empty.")
    lines.append("=" * 72 + "\n")
    print("\n".join(lines), file=sys.stderr)
