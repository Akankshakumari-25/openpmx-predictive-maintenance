"""
OpenPMX Phase 1, Step 3B: Persistence & Storage Regression Test Suite

Verifies:
1. DATA_DIR and storage helper behavior (reading, writing, directory creation, traversal rejection).
2. PLC config and monthly report migration file integrity and exact checksums.
3. Dockerfile and .dockerignore security posture.
4. Docker Compose environment mappings and volume mounts.
5. Application call sites in health.py, work_order.py, monthly_report.py, and logger.py.
"""

import unittest
import os
import sys
import ast
import tempfile
import hashlib
import fnmatch


# Ensure app imports succeed by providing a lightweight yaml mock if yaml is not installed on host
try:
    import yaml
except ImportError:
    import types
    mock_yaml = types.ModuleType("yaml")
    def _safe_load_mock(f):
        raise RuntimeError("yaml not installed on host - using defaults")
    mock_yaml.safe_load = _safe_load_mock
    sys.modules["yaml"] = mock_yaml

# Provide lightweight stubs for optional packages so app.core.auth can be imported and tested on host
import types
_stub_names = [
    "jose",
    "passlib",
    "passlib.context",
    "fastapi",
    "fastapi.security",
    "sqlalchemy",
    "sqlalchemy.orm",
    "sqlalchemy.ext",
    "sqlalchemy.ext.declarative",
]
_orig_stub_modules = {k: sys.modules.get(k) for k in _stub_names + ["app.core.auth"]}

for mod in _stub_names:
    if mod not in sys.modules:
        m = types.ModuleType(mod)
        sys.modules[mod] = m

if not hasattr(sys.modules["jose"], "JWTError"):
    sys.modules["jose"].JWTError = type("JWTError", (Exception,), {})
if not hasattr(sys.modules["jose"], "jwt"):
    sys.modules["jose"].jwt = types.ModuleType("jwt")
if not hasattr(sys.modules["passlib.context"], "CryptContext"):
    sys.modules["passlib.context"].CryptContext = type("CryptContext", (), {"__init__": lambda *a, **k: None})
if not hasattr(sys.modules["fastapi"], "Depends"):
    sys.modules["fastapi"].Depends = lambda x: x
if not hasattr(sys.modules["fastapi"], "HTTPException"):
    sys.modules["fastapi"].HTTPException = type("HTTPException", (Exception,), {})
if not hasattr(sys.modules["fastapi"], "status"):
    sys.modules["fastapi"].status = types.ModuleType("status")
if not hasattr(sys.modules["fastapi"], "Request"):
    sys.modules["fastapi"].Request = type("Request", (), {})
if not hasattr(sys.modules["fastapi"], "Header"):
    sys.modules["fastapi"].Header = lambda *a, **k: None
if not hasattr(sys.modules["fastapi.security"], "OAuth2PasswordBearer"):
    sys.modules["fastapi.security"].OAuth2PasswordBearer = type("OAuth2PasswordBearer", (), {"__init__": lambda *a, **k: None})
sqla = sys.modules["sqlalchemy"]
for attr in ["Column", "Float", "String", "Boolean", "DateTime", "Integer", "UniqueConstraint"]:
    if not hasattr(sqla, attr):
        setattr(sqla, attr, lambda *a, **k: None)
if not hasattr(sqla, "create_engine"):
    sqla.create_engine = lambda *a, **k: None
if not hasattr(sys.modules["sqlalchemy.ext.declarative"], "declarative_base"):
    sys.modules["sqlalchemy.ext.declarative"].declarative_base = lambda: type("Base", (), {})
if not hasattr(sys.modules["sqlalchemy.orm"], "sessionmaker"):
    sys.modules["sqlalchemy.orm"].sessionmaker = lambda *a, **k: lambda: None
if not hasattr(sys.modules["sqlalchemy.orm"], "Session"):
    sys.modules["sqlalchemy.orm"].Session = type("Session", (), {})

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# Import app.core.auth with a temporary test secret to avoid triggering file migration during import
_orig_env_secret = os.environ.get("SECRET_KEY")
os.environ["SECRET_KEY"] = "mock-secret-key-32-chars-long-for-import-only"
try:
    import app.core.auth as auth_mod
finally:
    if _orig_env_secret is not None:
        os.environ["SECRET_KEY"] = _orig_env_secret
    else:
        os.environ.pop("SECRET_KEY", None)

# Clean up sys.modules so subsequent test suites (like ws_auth_test) retain their clean host environment state
for k, v in _orig_stub_modules.items():
    if v is None:
        sys.modules.pop(k, None)
    else:
        sys.modules[k] = v

from app.core.config import (
    BASE_DIR,
    DATA_DIR,
    get_read_path,
    get_write_path,
    _validate_safe_path_components,
)


class TestStorageHelperBehavior(unittest.TestCase):
    """Executable behavior tests for storage path helpers"""

    def test_data_dir_resolution(self):
        """DATA_DIR must resolve to the repository 'data/' directory without depending on CWD."""
        expected_data_dir = os.path.abspath(os.path.join(REPO_ROOT, "data"))
        self.assertEqual(DATA_DIR, expected_data_dir)
        self.assertTrue(os.path.isabs(DATA_DIR))
        self.assertEqual(BASE_DIR, REPO_ROOT)

    def test_write_path_always_under_data(self):
        """get_write_path must always return an absolute path inside DATA_DIR."""
        res = get_write_path("test_file.json")
        self.assertTrue(res.startswith(DATA_DIR + os.sep))
        self.assertTrue(os.path.isabs(res))
        self.assertEqual(res, os.path.join(DATA_DIR, "test_file.json"))

    def test_write_path_creates_parent_directory(self):
        """get_write_path must automatically create parent subfolders safely."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_data_dir = DATA_DIR
            import app.core.config as config_mod
            config_mod.DATA_DIR = tmpdir
            try:
                nested_path = get_write_path("deep.pdf", subfolder="test_sub/nested")
                self.assertTrue(os.path.exists(os.path.dirname(nested_path)))
                self.assertEqual(nested_path, os.path.join(tmpdir, "test_sub", "nested", "deep.pdf"))
            finally:
                config_mod.DATA_DIR = orig_data_dir

    def test_read_path_prefers_persistent_target(self):
        """When both target and legacy paths exist, get_read_path must prefer the persistent target."""
        with tempfile.TemporaryDirectory() as tmp_base:
            tmp_data = os.path.join(tmp_base, "data")
            os.makedirs(tmp_data, exist_ok=True)

            legacy_file = os.path.join(tmp_base, "config.json")
            target_file = os.path.join(tmp_data, "config.json")

            with open(legacy_file, "w") as f:
                f.write('{"location": "legacy"}')
            with open(target_file, "w") as f:
                f.write('{"location": "target"}')

            import app.core.config as config_mod
            orig_base = config_mod.BASE_DIR
            orig_data = config_mod.DATA_DIR
            config_mod.BASE_DIR = tmp_base
            config_mod.DATA_DIR = tmp_data
            try:
                resolved = get_read_path("config.json", allow_legacy_fallback=True)
                self.assertEqual(resolved, target_file)
            finally:
                config_mod.BASE_DIR = orig_base
                config_mod.DATA_DIR = orig_data

    def test_read_path_legacy_fallback_when_target_missing(self):
        """When target is missing and legacy exists, get_read_path falls back to legacy if enabled."""
        with tempfile.TemporaryDirectory() as tmp_base:
            tmp_data = os.path.join(tmp_base, "data")
            os.makedirs(tmp_data, exist_ok=True)

            legacy_file = os.path.join(tmp_base, "legacy_only.json")
            with open(legacy_file, "w") as f:
                f.write('{"legacy": true}')

            import app.core.config as config_mod
            orig_base = config_mod.BASE_DIR
            orig_data = config_mod.DATA_DIR
            config_mod.BASE_DIR = tmp_base
            config_mod.DATA_DIR = tmp_data
            try:
                resolved = get_read_path("legacy_only.json", allow_legacy_fallback=True)
                self.assertEqual(resolved, legacy_file)

                # Fallback disabled must return target path
                resolved_no_fallback = get_read_path("legacy_only.json", allow_legacy_fallback=False)
                self.assertEqual(resolved_no_fallback, os.path.join(tmp_data, "legacy_only.json"))
            finally:
                config_mod.BASE_DIR = orig_base
                config_mod.DATA_DIR = orig_data

    def test_read_path_defaults_to_target_when_neither_exists(self):
        """When neither target nor legacy exists, get_read_path returns the persistent target path."""
        res = get_read_path("non_existent_file.json")
        self.assertEqual(res, os.path.join(DATA_DIR, "non_existent_file.json"))

    def test_path_traversal_rejection_absolute_paths(self):
        """Storage helpers must reject absolute paths."""
        with self.assertRaises(ValueError):
            get_read_path("/etc/passwd")

        with self.assertRaises(ValueError):
            get_write_path("/etc/shadow")

        with self.assertRaises(ValueError):
            get_read_path("test.json", subfolder="/etc")

        with self.assertRaises(ValueError):
            get_write_path("test.json", subfolder="/var")

    def test_path_traversal_rejection_dot_dot(self):
        """Storage helpers must reject '..' path components."""
        with self.assertRaises(ValueError):
            get_read_path("../escaped.txt")

        with self.assertRaises(ValueError):
            get_write_path("../escaped.txt")

        with self.assertRaises(ValueError):
            get_read_path("test.json", subfolder="../sub")

        with self.assertRaises(ValueError):
            get_write_path("test.json", subfolder="safe/../../sub")


class TestMigratedArtifactIntegrity(unittest.TestCase):
    """Verify source and destination integrity for migrated files"""

    PLC_EXPECTED_SHA = "a647aa128473ebbc6e275005e8b98d3d47c8140e23d9ab2d8bf8cf6e730acaee"
    REPORT_EXPECTED_SHA = "67a19ac56f98db73950e39acf4aa22ffa79fdc9497b51a15e1ba748f625bc550"

    def test_plc_config_source_and_destination(self):
        """Root plc_config.json and data/plc_config.json must both exist and match expected SHA-256."""
        src_path = os.path.join(REPO_ROOT, "plc_config.json")
        dst_path = os.path.join(REPO_ROOT, "data", "plc_config.json")

        self.assertTrue(os.path.exists(src_path), "Root plc_config.json must exist")
        self.assertTrue(os.path.exists(dst_path), "Persistent data/plc_config.json must exist")

        with open(src_path, "rb") as f:
            src_sha = hashlib.sha256(f.read()).hexdigest()
        with open(dst_path, "rb") as f:
            dst_sha = hashlib.sha256(f.read()).hexdigest()

        self.assertEqual(src_sha, self.PLC_EXPECTED_SHA, "Source plc_config.json checksum mismatch")
        self.assertEqual(dst_sha, self.PLC_EXPECTED_SHA, "Destination data/plc_config.json checksum mismatch")
        self.assertEqual(src_sha, dst_sha, "Source and destination checksums must be byte-for-byte identical")

    def test_report_source_and_destination(self):
        """Root reports/ and data/reports/ RPT-machine_001-2026-09.pdf must both exist and match SHA-256."""
        src_path = os.path.join(REPO_ROOT, "reports", "RPT-machine_001-2026-09.pdf")
        dst_path = os.path.join(REPO_ROOT, "data", "reports", "RPT-machine_001-2026-09.pdf")

        self.assertTrue(os.path.exists(src_path), "Root reports/RPT-machine_001-2026-09.pdf must exist")
        self.assertTrue(os.path.exists(dst_path), "data/reports/RPT-machine_001-2026-09.pdf must exist")

        with open(src_path, "rb") as f:
            src_sha = hashlib.sha256(f.read()).hexdigest()
        with open(dst_path, "rb") as f:
            dst_sha = hashlib.sha256(f.read()).hexdigest()

        self.assertEqual(src_sha, self.REPORT_EXPECTED_SHA, "Source report checksum mismatch")
        self.assertEqual(dst_sha, self.REPORT_EXPECTED_SHA, "Destination report checksum mismatch")
        self.assertEqual(src_sha, dst_sha, "Source and destination report checksums must match")

    def test_read_helpers_resolve_to_data(self):
        """get_read_path for plc_config.json and RPT report must resolve to the persistent data paths."""
        plc_resolved = get_read_path("plc_config.json")
        self.assertEqual(plc_resolved, os.path.join(DATA_DIR, "plc_config.json"))

        rpt_resolved = get_read_path("RPT-machine_001-2026-09.pdf", subfolder="reports")
        self.assertEqual(rpt_resolved, os.path.join(DATA_DIR, "reports", "RPT-machine_001-2026-09.pdf"))


class TestDockerConfiguration(unittest.TestCase):
    """Verify Dockerfile, .dockerignore, and docker-compose.yml"""

    def test_dockerfile_rules(self):
        """Dockerfile must not copy data/ or plc_config.json and must create /app/data."""
        dockerfile_path = os.path.join(REPO_ROOT, "Dockerfile")
        with open(dockerfile_path, "r", encoding="utf-8") as f:
            content = f.read()

        self.assertNotIn("COPY data/ ./data/", content, "Dockerfile must NOT bake host data/ into image layer")
        self.assertNotIn("COPY plc_config.json .", content, "Dockerfile must NOT copy plc_config.json into image layer")
        self.assertIn("RUN mkdir -p /app/data", content, "Dockerfile must create /app/data mount point")
        self.assertIn("FROM python:3.11-slim", content, "Dockerfile must preserve Python 3.11-slim base")
        self.assertIn("COPY app/ ./app/", content, "Dockerfile must copy app code")
        self.assertIn("COPY config.yaml .", content, "Dockerfile must copy config.yaml")

    def test_dockerignore_rules(self):
        """.dockerignore must exclude sensitive credentials, databases, caches, and logs."""
        dockerignore_path = os.path.join(REPO_ROOT, ".dockerignore")
        self.assertTrue(os.path.exists(dockerignore_path), ".dockerignore must exist")

        with open(dockerignore_path, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f.readlines() if line.strip() and not line.startswith("#")]

        required_patterns = [
            ".git/",
            ".env",
            ".env.*",
            "!.env.example",
            ".jwt_secret_dev",
            "data/openpmx.db*",
            "data/logs/",
            "logs/",
            "data/reports/",
            "reports/",
            "data/work_orders/",
            "work_orders/",
            "__pycache__/",
        ]
        for pat in required_patterns:
            self.assertIn(pat, lines, f".dockerignore must contain pattern: {pat}")

    def test_docker_compose_configuration(self):
        """docker-compose.yml must retain ./data volume, read-only config mount, and explicit env mappings."""
        compose_path = os.path.join(REPO_ROOT, "docker-compose.yml")
        with open(compose_path, "r", encoding="utf-8") as f:
            content = f.read()

        self.assertIn("./data:/app/data", content, "Must retain ./data:/app/data persistent volume")
        self.assertIn("./config.yaml:/app/config.yaml:ro", content, "Must mount config.yaml read-only")
        self.assertNotIn("env_file: .env", content, "Must NOT use env_file: .env when .env is absent")

        required_env_vars = [
            "ENVIRONMENT=${ENVIRONMENT:-development}",
            "SECRET_KEY=${SECRET_KEY:-}",
            "OPENPMX_EDGE_API_KEY=${OPENPMX_EDGE_API_KEY:-}",
            "CORS_ORIGINS=${CORS_ORIGINS:-}",
            "SMTP_SERVER=${SMTP_SERVER:-}",
            "SMTP_PORT=${SMTP_PORT:-}",
            "SMTP_USERNAME=${SMTP_USERNAME:-}",
            "SMTP_PASSWORD=${SMTP_PASSWORD:-}",
            "SMTP_USE_SSL=${SMTP_USE_SSL:-}",
            "MAIL_FROM=${MAIL_FROM:-}",
        ]
        for env_entry in required_env_vars:
            self.assertIn(env_entry, content, f"docker-compose.yml must map environment variable: {env_entry}")


class TestApplicationCallSitesAST(unittest.TestCase):
    """AST checks confirming health.py, work_order.py, monthly_report.py, and logger.py use storage helpers"""

    def test_health_py_storage_calls(self):
        """health.py must use get_read_path and get_write_path for config and alert files."""
        health_path = os.path.join(REPO_ROOT, "app", "routes", "health.py")
        with open(health_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read())

        found_funcs = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found_funcs[node.name] = node

        # 1. get_plc_config must call get_read_path("plc_config.json")
        self.assertIn("get_plc_config", found_funcs)
        get_plc_code = ast.unparse(found_funcs["get_plc_config"])
        self.assertTrue(
            "get_read_path('plc_config.json')" in get_plc_code or 'get_read_path("plc_config.json")' in get_plc_code,
            "get_plc_config must call get_read_path('plc_config.json')"
        )
        self.assertNotIn("open('plc_config.json'", get_plc_code)
        self.assertNotIn('open("plc_config.json"', get_plc_code)

        # 2. save_plc_config must call get_write_path("plc_config.json")
        self.assertIn("save_plc_config", found_funcs)
        save_plc_code = ast.unparse(found_funcs["save_plc_config"])
        self.assertTrue(
            "get_write_path('plc_config.json')" in save_plc_code or 'get_write_path("plc_config.json")' in save_plc_code,
            "save_plc_config must call get_write_path('plc_config.json')"
        )
        self.assertNotIn("open('plc_config.json'", save_plc_code)
        self.assertNotIn('open("plc_config.json"', save_plc_code)

        # 3. configure_alerts must use MachineAlertConfigDB and db.commit() for database persistence
        self.assertIn("configure_alerts", found_funcs)
        conf_alerts_code = ast.unparse(found_funcs["configure_alerts"])
        self.assertTrue(
            "MachineAlertConfigDB" in conf_alerts_code,
            "configure_alerts must use MachineAlertConfigDB for per-machine database persistence"
        )
        self.assertTrue(
            "db.commit()" in conf_alerts_code,
            "configure_alerts must commit changes to database"
        )

        # 4. get_alert_config must query MachineAlertConfigDB
        self.assertIn("get_alert_config", found_funcs)
        get_alert_code = ast.unparse(found_funcs["get_alert_config"])
        self.assertTrue(
            "MachineAlertConfigDB" in get_alert_code,
            "get_alert_config must query MachineAlertConfigDB"
        )

        # 5. ingest_reading must use database-backed atomic cooldown reservation and not write to last_alert.json
        self.assertIn("ingest_reading", found_funcs)
        ingest_code = ast.unparse(found_funcs["ingest_reading"])
        self.assertTrue(
            "check_and_reserve_cooldown" in ingest_code,
            "ingest_reading must call check_and_reserve_cooldown for atomic per-machine cooldown"
        )
        self.assertNotIn("last_alert.json", ingest_code)

    def test_work_order_storage_call(self):
        """work_order.py must call get_write_path with subfolder='work_orders'."""
        wo_path = os.path.join(REPO_ROOT, "app", "core", "work_order.py")
        with open(wo_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn('get_write_path(', content)
        self.assertIn('subfolder="work_orders"', content)

    def test_monthly_report_storage_call(self):
        """monthly_report.py must call get_write_path with subfolder='reports'."""
        mr_path = os.path.join(REPO_ROOT, "app", "core", "monthly_report.py")
        with open(mr_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn('get_write_path(', content)
        self.assertIn('subfolder="reports"', content)

    def test_logger_log_dir_storage(self):
        """logger.py must configure LOG_DIR under os.path.join(BASE_DIR, 'data', 'logs')."""
        logger_path = os.path.join(REPO_ROOT, "app", "core", "logger.py")
        with open(logger_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn('LOG_DIR = os.path.join(BASE_DIR, "data", "logs")', content)


class TestSymlinkHardening(unittest.TestCase):
    """Verify symlink containment and boundary enforcement in storage path helpers"""

    def setUp(self):
        if not hasattr(os, "symlink"):
            self.skipTest("Platform does not support symlinks")

    def test_symlink_inside_data_pointing_outside_rejected_for_reads(self):
        """A symlink inside the data directory pointing outside must be rejected for reads."""
        with tempfile.TemporaryDirectory() as tmp_root:
            tmp_data = os.path.join(tmp_root, "data")
            tmp_outside = os.path.join(tmp_root, "outside")
            os.makedirs(tmp_data, exist_ok=True)
            os.makedirs(tmp_outside, exist_ok=True)

            outside_secret = os.path.join(tmp_outside, "secret.txt")
            with open(outside_secret, "w") as f:
                f.write("top_secret")

            symlink_file = os.path.join(tmp_data, "link_to_secret.txt")
            try:
                os.symlink(outside_secret, symlink_file)
            except OSError:
                self.skipTest("Symlink creation failed on this platform")

            import app.core.config as config_mod
            orig_data = config_mod.DATA_DIR
            config_mod.DATA_DIR = tmp_data
            try:
                with self.assertRaises(ValueError):
                    get_read_path("link_to_secret.txt")
            finally:
                config_mod.DATA_DIR = orig_data

    def test_symlink_inside_data_pointing_outside_rejected_for_writes(self):
        """A symlink inside the data directory pointing outside must be rejected for writes."""
        with tempfile.TemporaryDirectory() as tmp_root:
            tmp_data = os.path.join(tmp_root, "data")
            tmp_outside = os.path.join(tmp_root, "outside")
            os.makedirs(tmp_data, exist_ok=True)
            os.makedirs(tmp_outside, exist_ok=True)

            outside_target = os.path.join(tmp_outside, "target.txt")
            symlink_file = os.path.join(tmp_data, "write_link.txt")
            try:
                os.symlink(outside_target, symlink_file)
            except OSError:
                self.skipTest("Symlink creation failed on this platform")

            import app.core.config as config_mod
            orig_data = config_mod.DATA_DIR
            config_mod.DATA_DIR = tmp_data
            try:
                with self.assertRaises(ValueError):
                    get_write_path("write_link.txt")
            finally:
                config_mod.DATA_DIR = orig_data

    def test_symlink_in_requested_subfolder_pointing_outside_rejected(self):
        """A symlink in a requested subfolder pointing outside must be rejected."""
        with tempfile.TemporaryDirectory() as tmp_root:
            tmp_data = os.path.join(tmp_root, "data")
            tmp_outside = os.path.join(tmp_root, "outside")
            os.makedirs(tmp_data, exist_ok=True)
            os.makedirs(tmp_outside, exist_ok=True)

            symlink_folder = os.path.join(tmp_data, "sub_link")
            try:
                os.symlink(tmp_outside, symlink_folder)
            except OSError:
                self.skipTest("Symlink creation failed on this platform")

            import app.core.config as config_mod
            orig_data = config_mod.DATA_DIR
            config_mod.DATA_DIR = tmp_data
            try:
                with self.assertRaises(ValueError):
                    get_read_path("file.txt", subfolder="sub_link")

                with self.assertRaises(ValueError):
                    get_write_path("file.txt", subfolder="sub_link")

                with self.assertRaises(ValueError):
                    get_write_path("file.txt", subfolder="sub_link/nested")
            finally:
                config_mod.DATA_DIR = orig_data

    def test_symlink_based_legacy_fallback_escape_rejected(self):
        """A symlink-based legacy fallback escape outside BASE_DIR must be rejected."""
        with tempfile.TemporaryDirectory() as tmp_root:
            tmp_base = os.path.join(tmp_root, "repo")
            tmp_data = os.path.join(tmp_base, "data")
            tmp_outside = os.path.join(tmp_root, "outside")
            os.makedirs(tmp_data, exist_ok=True)
            os.makedirs(tmp_outside, exist_ok=True)

            outside_file = os.path.join(tmp_outside, "legacy_escape.json")
            with open(outside_file, "w") as f:
                f.write('{"outside": true}')

            symlink_legacy = os.path.join(tmp_base, "legacy_escape.json")
            try:
                os.symlink(outside_file, symlink_legacy)
            except OSError:
                self.skipTest("Symlink creation failed on this platform")

            import app.core.config as config_mod
            orig_base = config_mod.BASE_DIR
            orig_data = config_mod.DATA_DIR
            config_mod.BASE_DIR = tmp_base
            config_mod.DATA_DIR = tmp_data
            try:
                with self.assertRaises(ValueError):
                    get_read_path("legacy_escape.json", allow_legacy_fallback=True)
            finally:
                config_mod.BASE_DIR = orig_base
                config_mod.DATA_DIR = orig_data

    def test_normal_nested_paths_within_data_directory_work(self):
        """Normal nested paths within the data directory must work correctly for reading and writing."""
        with tempfile.TemporaryDirectory() as tmp_root:
            tmp_data = os.path.join(tmp_root, "data")
            os.makedirs(tmp_data, exist_ok=True)

            import app.core.config as config_mod
            orig_data = config_mod.DATA_DIR
            config_mod.DATA_DIR = tmp_data
            try:
                write_res = get_write_path("output.pdf", subfolder="reports/nested/2026")
                self.assertTrue(os.path.exists(os.path.dirname(write_res)))
                with open(write_res, "w") as f:
                    f.write("content")

                read_res = get_read_path("output.pdf", subfolder="reports/nested/2026")
                self.assertEqual(read_res, write_res)
                self.assertTrue(os.path.exists(read_res))
            finally:
                config_mod.DATA_DIR = orig_data


class TestDevelopmentSecretPersistence(unittest.TestCase):
    """
    Verification tests for JWT development secret persistence, migration,
    path traversal prevention, permissions enforcement, and concurrency safety.
    All tests execute in isolated temporary directories.
    """

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_root = self.tmp_dir.name
        self.tmp_data = os.path.join(self.tmp_root, "data")
        os.makedirs(self.tmp_data, exist_ok=True)
        self.persistent_file = os.path.join(self.tmp_data, ".jwt_secret_dev")
        self.legacy_file = os.path.join(self.tmp_root, ".jwt_secret_dev")

        # Save environment
        self.orig_env = os.environ.get("ENVIRONMENT")
        self.orig_secret = os.environ.get("SECRET_KEY")
        os.environ["ENVIRONMENT"] = "development"
        os.environ.pop("SECRET_KEY", None)

    def tearDown(self):
        if self.orig_env is not None:
            os.environ["ENVIRONMENT"] = self.orig_env
        else:
            os.environ.pop("ENVIRONMENT", None)
        if self.orig_secret is not None:
            os.environ["SECRET_KEY"] = self.orig_secret
        else:
            os.environ.pop("SECRET_KEY", None)
        self.tmp_dir.cleanup()

    def test_01_existing_root_secret_migrates_to_persistent_path(self):
        """Case B: Existing root secret is migrated to persistent path with mode 0600."""
        secret_val = "a" * 64
        with open(self.legacy_file, "w", encoding="utf-8") as f:
            f.write(secret_val)
        if os.name == "posix":
            os.chmod(self.legacy_file, 0o600)

        self.assertFalse(os.path.exists(self.persistent_file))

        resolved = auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertEqual(resolved, secret_val)
        self.assertTrue(os.path.exists(self.persistent_file))
        with open(self.persistent_file, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), secret_val)
        if os.name == "posix":
            mode = os.stat(self.persistent_file).st_mode & 0o777
            self.assertEqual(mode, 0o600)

    def test_02_root_secret_remains_unchanged_after_migration(self):
        """Case B: Migration preserves the original root secret file unchanged."""
        secret_val = "b" * 64
        with open(self.legacy_file, "w", encoding="utf-8") as f:
            f.write(secret_val)
        if os.name == "posix":
            os.chmod(self.legacy_file, 0o600)

        auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)

        self.assertTrue(os.path.exists(self.legacy_file))
        with open(self.legacy_file, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), secret_val)
        if os.name == "posix":
            self.assertEqual(os.stat(self.legacy_file).st_mode & 0o777, 0o600)

    def test_03_persistent_secret_is_never_overwritten(self):
        """Case A: Existing persistent secret is returned and never overwritten."""
        persistent_val = "c" * 64
        with open(self.persistent_file, "w", encoding="utf-8") as f:
            f.write(persistent_val)
        if os.name == "posix":
            os.chmod(self.persistent_file, 0o600)

        resolved = auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertEqual(resolved, persistent_val)
        with open(self.persistent_file, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), persistent_val)

    def test_04_different_root_and_persistent_secrets_resolve_to_persistent_without_mutation(self):
        """Case D: Differing root and persistent secrets resolve to persistent without mutating either file."""
        persistent_val = "p" * 64
        legacy_val = "l" * 64
        with open(self.persistent_file, "w", encoding="utf-8") as f:
            f.write(persistent_val)
        with open(self.legacy_file, "w", encoding="utf-8") as f:
            f.write(legacy_val)
        if os.name == "posix":
            os.chmod(self.persistent_file, 0o600)
            os.chmod(self.legacy_file, 0o600)

        resolved = auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertEqual(resolved, persistent_val)

        # Neither file should be modified
        with open(self.persistent_file, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), persistent_val)
        with open(self.legacy_file, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), legacy_val)

    def test_05_neither_secret_exists_generates_new_persistent_secret(self):
        """Case C: Neither file exists: a new persistent secret is generated in data directory only."""
        self.assertFalse(os.path.exists(self.persistent_file))
        self.assertFalse(os.path.exists(self.legacy_file))

        resolved = auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertEqual(len(resolved), 64)
        self.assertTrue(os.path.exists(self.persistent_file))
        self.assertFalse(os.path.exists(self.legacy_file))
        with open(self.persistent_file, "r", encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), resolved)
        if os.name == "posix":
            self.assertEqual(os.stat(self.persistent_file).st_mode & 0o777, 0o600)

    def test_06_persistent_secret_symlink_is_rejected(self):
        """Symlinks in persistent secret path must be rejected with RuntimeError."""
        outside_file = os.path.join(self.tmp_root, "outside_secret.txt")
        with open(outside_file, "w") as f:
            f.write("x" * 64)
        try:
            os.symlink(outside_file, self.persistent_file)
        except OSError:
            self.skipTest("Symlinks not supported on this platform")

        with self.assertRaises(RuntimeError) as cm:
            auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertIn("symbolic link", str(cm.exception).lower())

    def test_07_legacy_secret_symlink_is_rejected(self):
        """Symlinks in legacy secret path must be rejected with RuntimeError."""
        outside_file = os.path.join(self.tmp_root, "outside_secret.txt")
        with open(outside_file, "w") as f:
            f.write("y" * 64)
        try:
            os.symlink(outside_file, self.legacy_file)
        except OSError:
            self.skipTest("Symlinks not supported on this platform")

        with self.assertRaises(RuntimeError) as cm:
            auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertIn("symbolic link", str(cm.exception).lower())

    def test_08_non_regular_secret_files_are_rejected(self):
        """Non-regular secret files (such as directories) must be rejected with RuntimeError."""
        os.makedirs(self.persistent_file, exist_ok=True)
        with self.assertRaises(RuntimeError) as cm:
            auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertIn("not a regular file", str(cm.exception).lower())

    def test_09_broad_posix_permissions_are_tightened_to_0600(self):
        """POSIX permissions broader than 0600 must be tightened to 0600 automatically."""
        if os.name != "posix":
            self.skipTest("POSIX permission checks apply only to POSIX platforms")

        secret_val = "d" * 64
        with open(self.persistent_file, "w") as f:
            f.write(secret_val)
        os.chmod(self.persistent_file, 0o666)

        resolved = auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertEqual(resolved, secret_val)
        self.assertEqual(os.stat(self.persistent_file).st_mode & 0o777, 0o600)

    def test_10_permission_hardening_failure_raises_runtime_error(self):
        """Permission-hardening failure on insecure file must raise RuntimeError."""
        if os.name != "posix":
            self.skipTest("POSIX permission checks apply only to POSIX platforms")

        secret_val = "e" * 64
        with open(self.persistent_file, "w") as f:
            f.write(secret_val)
        os.chmod(self.persistent_file, 0o644)

        from unittest.mock import patch
        with patch("os.chmod", side_effect=OSError("Operation not permitted")):
            with self.assertRaises(RuntimeError):
                auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)

    def test_11_persistent_directory_write_failure_raises_runtime_error(self):
        """Failure to create or write persistent secret must raise RuntimeError."""
        from unittest.mock import patch
        import errno
        with patch("os.open", side_effect=OSError(errno.EACCES, "Permission denied")):
            with self.assertRaises(RuntimeError):
                auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)

    def test_12_concurrent_creation_does_not_overwrite_winner_secret(self):
        """Exclusive creation must return False on EEXIST and not overwrite winner's secret."""
        winner_val = "w" * 64
        with open(self.persistent_file, "w") as f:
            f.write(winner_val)
        if os.name == "posix":
            os.chmod(self.persistent_file, 0o600)

        # Attempt exclusive write of another value
        loser_val = "z" * 64
        written = auth_mod._write_secret_file_exclusively(
            self.persistent_file, self.tmp_data, loser_val, "persistent"
        )
        self.assertFalse(written)
        # Winner's secret must remain intact
        with open(self.persistent_file, "r") as f:
            self.assertEqual(f.read().strip(), winner_val)

    def test_13_production_uses_only_environment_secret(self):
        """In production, SECRET_KEY from environment is used without touching files."""
        os.environ["ENVIRONMENT"] = "production"
        prod_secret = "k" * 64
        os.environ["SECRET_KEY"] = prod_secret

        # Files on disk have completely different secrets
        with open(self.persistent_file, "w") as f:
            f.write("wrong_p" * 8)
        with open(self.legacy_file, "w") as f:
            f.write("wrong_l" * 8)

        resolved = auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertEqual(resolved, prod_secret)

    def test_14_production_with_missing_or_insecure_environment_secret_fails(self):
        """In production, missing or insecure placeholder secrets raise RuntimeError without touching files."""
        os.environ["ENVIRONMENT"] = "production"

        for bad_secret in ("", "   ", "secret", "changeme", "openpmx-secret-key-change-in-production-2026"):
            os.environ["SECRET_KEY"] = bad_secret
            with self.assertRaises(RuntimeError) as cm:
                auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
            self.assertIn("Production startup failed", str(cm.exception))

        self.assertFalse(os.path.exists(self.persistent_file))
        self.assertFalse(os.path.exists(self.legacy_file))

    def test_15_valid_development_environment_secret_key_preserves_behavior(self):
        """When valid SECRET_KEY is provided in development, files are neither read nor created."""
        os.environ["ENVIRONMENT"] = "development"
        dev_env_secret = "m" * 64
        os.environ["SECRET_KEY"] = dev_env_secret

        resolved = auth_mod.get_secret_key(data_dir=self.tmp_data, base_dir=self.tmp_root)
        self.assertEqual(resolved, dev_env_secret)
        self.assertFalse(os.path.exists(self.persistent_file))
        self.assertFalse(os.path.exists(self.legacy_file))


if __name__ == "__main__":
    unittest.main()
