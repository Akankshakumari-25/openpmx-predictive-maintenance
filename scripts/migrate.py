#!/usr/bin/env python3
"""
OpenPMX Database Migration CLI

Usage:
  # Inspect database state without modifying
  python scripts/migrate.py --db-path /path/to/test.db --inspect

  # Execute migration adoption on a target database
  python scripts/migrate.py --db-path /path/to/test.db
"""

import argparse
import sys
import os

# Add repo root to sys.path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from app.core.migration_runner import (
    run_migration,
    inspect_database,
    resolve_and_validate_target,
    MigrationRunnerError,
    ProtectedDatabaseError,
    InconsistentSchemaError,
    InvalidTargetError,
    UnknownRevisionError,
    AlembicUnavailableError
)


def main():
    parser = argparse.ArgumentParser(
        description="OpenPMX Safe Database Migration Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument(
        "--db-path",
        required=True,
        help="Explicit path to target SQLite database file. (Required; never defaults to live DB)."
    )
    parser.add_argument(
        "--inspect",
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="Inspect target database schema and report state without applying any changes."
    )
    parser.add_argument(
        "--backup-dir",
        default=None,
        help="Optional custom directory for pre-migration backups."
    )
    parser.add_argument(
        "--authorize-production",
        default=None,
        help="Deliberate authorization token required to migrate the live production database."
    )

    args = parser.parse_args()

    try:
        result = run_migration(
            db_path=args.db_path,
            dry_run=args.dry_run,
            backup_dir=args.backup_dir,
            allow_production=bool(args.authorize_production),
            production_token=args.authorize_production
        )
        print(f"\n[SUCCESS] {result.message}")
        if result.backup_info:
            print(f"[BACKUP] Stored at: {result.backup_info.backup_path} (SHA-256: {result.backup_info.sha256})")
        sys.exit(0)

    except ProtectedDatabaseError as e:
        print(f"\n[SECURITY REJECTION] {e}", file=sys.stderr)
        sys.exit(2)
    except InconsistentSchemaError as e:
        print(f"\n[SCHEMA REJECTION] {e}", file=sys.stderr)
        sys.exit(3)
    except (InvalidTargetError, UnknownRevisionError, AlembicUnavailableError) as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"\n[FATAL] Migration execution failed: {e}", file=sys.stderr)
        sys.exit(4)


if __name__ == "__main__":
    main()
