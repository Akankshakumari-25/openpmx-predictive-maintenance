"""
OpenPMX Configuration Loader
Loads settings from config.yaml
"""

import yaml
import os
from app.core.logger import logger

CONFIG_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "config.yaml"
)
CONFIG_PATH = os.path.abspath(CONFIG_PATH)
BASE_DIR = os.path.dirname(CONFIG_PATH)
DATA_DIR = os.path.join(BASE_DIR, "data")

def load_config():
    """Load configuration from config.yaml"""
    if not os.path.exists(CONFIG_PATH):
        logger.warning(f"Config file not found at {CONFIG_PATH} — using defaults")
        return get_defaults()
    
    try:
        with open(CONFIG_PATH, "r") as f:
            config = yaml.safe_load(f)
        logger.info(f"Configuration loaded from {CONFIG_PATH}")
        return config
    except Exception as e:
        logger.error(f"Failed to load config: {e} — using defaults")
        return get_defaults()

def get_defaults():
    """Default configuration values"""
    return {
        "machine": {
            "id": "machine_001",
            "name": "Production Line 1",
            "location": "Factory Floor A",
            "read_interval": 10
        },
        "backend": {
            "host": "0.0.0.0",
            "port": 8000,
            "debug": False
        },
        "database": {
            "path": "data/openpmx.db",
            "retention_days": 90
        },
        "model": {
            "path": "data/model.json",
            "baseline_samples": 500,
            "anomaly_threshold_multiplier": 2.0,
            "health_alert_threshold": 50
        },
        "alerts": {
            "email_cooldown_hours": 1,
            "downtime_threshold": 25
        },
        "edge": {
            "api_url": "http://localhost:8000",
            "read_interval": 10,
            "buffer_max": 1000
        },
        "dashboard": {
            "api_url": "http://localhost:8000",
            "refresh_interval": 10,
            "kiosk_mode": False
        }
    }

# Global config instance
config = load_config()

# Easy access helpers
MACHINE_ID = config["machine"]["id"]
MACHINE_NAME = config["machine"]["name"]
RETENTION_DAYS = config["database"]["retention_days"]
ALERT_THRESHOLD = config["model"]["health_alert_threshold"]
DOWNTIME_THRESHOLD = config["alerts"]["downtime_threshold"]
EMAIL_COOLDOWN_HOURS = config["alerts"]["email_cooldown_hours"]


def _validate_safe_path_components(filename: str, subfolder: str = "") -> tuple:
    """Validate that filename and subfolder do not contain absolute paths or path traversal."""
    if not filename or not isinstance(filename, str):
        raise ValueError("Filename must be a non-empty string")
    if os.path.isabs(filename):
        raise ValueError(f"Absolute paths are not permitted in storage helpers: '{filename}'")
    if subfolder and os.path.isabs(subfolder):
        raise ValueError(f"Absolute paths are not permitted in storage helpers: '{subfolder}'")

    clean_subfolder = os.path.normpath(subfolder) if subfolder else ""
    clean_filename = os.path.normpath(filename)

    if clean_subfolder in (".", ""):
        clean_subfolder = ""

    # Check for path traversal components
    for comp in clean_filename.split(os.sep):
        if comp == "..":
            raise ValueError(f"Path traversal ('..') is not permitted: '{filename}'")
    if clean_subfolder:
        for comp in clean_subfolder.split(os.sep):
            if comp == "..":
                raise ValueError(f"Path traversal ('..') is not permitted: '{subfolder}'")

    return clean_filename, clean_subfolder


def _assert_contained(path: str, base_directory: str, label: str = "storage") -> None:
    """
    Ensure that path resolves inside base_directory using os.path.realpath()
    and os.path.commonpath(). Prevents symlink escapes and directory traversal.
    """
    real_base = os.path.realpath(base_directory)
    real_path = os.path.realpath(path)

    try:
        common = os.path.commonpath([real_base, real_path])
    except ValueError as e:
        raise ValueError(f"Path traversal: {label} path escapes permitted directory: '{path}'") from e

    if common != real_base:
        raise ValueError(f"Path traversal: {label} path escapes permitted directory: '{path}'")


def get_read_path(filename: str, subfolder: str = "", allow_legacy_fallback: bool = True) -> str:
    """
    Resolve persistent data path first.
    If the persistent file does not exist and allow_legacy_fallback is True,
    returns the legacy root-level path if it exists.
    If neither exists, returns the intended persistent data path.
    Rejects absolute paths, path traversal, and symlink escapes using
    os.path.realpath() and os.path.commonpath().
    """
    clean_filename, clean_subfolder = _validate_safe_path_components(filename, subfolder)

    target_path = os.path.join(DATA_DIR, clean_subfolder, clean_filename) if clean_subfolder else os.path.join(DATA_DIR, clean_filename)
    target_abs = os.path.abspath(target_path)

    # Validate that target path does not escape DATA_DIR via traversal or symlinks
    _assert_contained(target_abs, DATA_DIR, "data")

    if os.path.exists(target_abs):
        return target_abs

    if allow_legacy_fallback:
        legacy_path = os.path.join(BASE_DIR, clean_subfolder, clean_filename) if clean_subfolder else os.path.join(BASE_DIR, clean_filename)
        legacy_abs = os.path.abspath(legacy_path)

        # Validate that legacy path does not escape BASE_DIR via traversal or symlinks
        _assert_contained(legacy_abs, BASE_DIR, "legacy")

        if os.path.exists(legacy_abs):
            return legacy_abs

    return target_abs


def get_write_path(filename: str, subfolder: str = "") -> str:
    """
    Resolve path strictly inside the persistent data directory and create
    parent directories safely.
    Rejects absolute paths, path traversal, and symlink escapes using
    os.path.realpath() and os.path.commonpath().
    Validates parent directory containment before creation.
    Physically incapable of returning or writing to legacy root paths.
    """
    clean_filename, clean_subfolder = _validate_safe_path_components(filename, subfolder)

    target_dir = os.path.join(DATA_DIR, clean_subfolder) if clean_subfolder else DATA_DIR
    target_path = os.path.join(target_dir, clean_filename)
    target_abs = os.path.abspath(target_path)
    parent_dir = os.path.dirname(target_abs)

    # Validate parent directory containment BEFORE creating it
    _assert_contained(parent_dir, DATA_DIR, "write parent")

    # Validate final target path containment
    _assert_contained(target_abs, DATA_DIR, "write target")

    # Safely create parent directories only after containment is validated
    os.makedirs(parent_dir, exist_ok=True)
    return target_abs
