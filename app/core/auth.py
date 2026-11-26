"""
OpenPMX Authentication System
JWT-based authentication with role-based access control
"""

from datetime import datetime, timedelta
from typing import Optional
import os
import secrets
import hmac
from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi import Depends, HTTPException, status, Request, Header
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
from app.core.database import get_db, UserDB
from app.core.logger import logger
from app.core.config import DATA_DIR, BASE_DIR

# Known insecure placeholder secrets that must never be used in production
KNOWN_INSECURE_SECRETS = {
    "openpmx-secret-key-change-in-production-2026",
    "secret",
    "changeme",
    "your-secret-key",
    "default",
    "password",
    "admin",
}

def _assert_secret_path_contained(path: str, base_directory: str, label: str = "secret") -> None:
    """
    Ensure that path resolves inside base_directory using os.path.realpath()
    and os.path.commonpath(). Prevents symlink escapes and directory traversal.
    """
    real_base = os.path.realpath(base_directory)
    real_path = os.path.realpath(path)

    try:
        common = os.path.commonpath([real_base, real_path])
    except ValueError as e:
        raise RuntimeError(f"Path traversal: {label} path escapes permitted directory: '{path}'") from e

    if common != real_base:
        raise RuntimeError(f"Path traversal: {label} path escapes permitted directory: '{path}'")


def _read_and_validate_secret_file(file_path: str, base_directory: str, label: str = "secret") -> Optional[str]:
    """
    Safely validate permissions, symlinks, containment, and read secret file.
    Returns stripped secret string if valid; returns None if file does not exist.
    Raises RuntimeError on symlinks, non-regular files, containment escapes,
    insecure permissions, or invalid contents.
    """
    if not os.path.lexists(file_path):
        return None

    if os.path.islink(file_path):
        raise RuntimeError(
            f"Security violation: {label} secret path '{file_path}' is a symbolic link. "
            "Refusing to use symbolic link for secrets."
        )

    _assert_secret_path_contained(file_path, base_directory, label)

    if not os.path.isfile(file_path):
        raise RuntimeError(
            f"Security violation: {label} secret path '{file_path}' is not a regular file."
        )

    # On POSIX systems, inspect and strictly enforce 0600 permissions
    if os.name == "posix":
        try:
            current_mode = os.stat(file_path).st_mode & 0o777
            if current_mode != 0o600:
                os.chmod(file_path, 0o600)
                verified_mode = os.stat(file_path).st_mode & 0o777
                if verified_mode != 0o600:
                    raise RuntimeError(
                        f"Permissions on {label} secret file '{file_path}' "
                        f"could not be verified as 0600 (current: {oct(verified_mode)}). "
                        "Refusing to start with potentially exposed secret."
                    )
                logger.info(f"Tightened permissions on {label} secret file to 0600")
        except OSError as e:
            raise RuntimeError(
                f"Insecure permissions on {label} secret file '{file_path}'. "
                f"Failed to restrict permissions to 0600: {e}. "
                "Refusing to start with potentially exposed secret."
            ) from e
    else:
        logger.info(f"Non-POSIX platform detected; skipping POSIX file permission checks for {label} secret")

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            secret_content = f.read().strip()
    except Exception as e:
        raise RuntimeError(f"Failed to read {label} secret file '{file_path}': {e}") from e

    if not secret_content or secret_content in KNOWN_INSECURE_SECRETS:
        raise RuntimeError(
            f"{label.capitalize()} secret file '{file_path}' contains an invalid or insecure placeholder secret. "
            "Remove or populate it with a valid secure secret key."
        )

    return secret_content


def _write_secret_file_exclusively(
    file_path: str,
    base_directory: str,
    secret_value: str,
    label: str = "persistent"
) -> bool:
    """
    Attempt to create and write secret_value to file_path using O_CREAT | O_EXCL with mode 0600.
    Returns True if successfully written by this call.
    Returns False if file already exists (e.g. concurrent race).
    Raises RuntimeError on permission failures, path containment violations, or write errors.
    """
    parent_dir = os.path.dirname(file_path)
    _assert_secret_path_contained(parent_dir, base_directory, f"{label} parent")
    _assert_secret_path_contained(file_path, base_directory, label)

    try:
        os.makedirs(parent_dir, exist_ok=True)
    except OSError as e:
        raise RuntimeError(f"Failed to create directory for {label} secret file '{parent_dir}': {e}") from e

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    mode = 0o600
    try:
        fd = os.open(file_path, flags, mode)
    except FileExistsError:
        return False
    except OSError as e:
        import errno
        if e.errno == errno.EEXIST:
            return False
        raise RuntimeError(f"Failed to create {label} secret file '{file_path}': {e}") from e

    try:
        with open(fd, "w", encoding="utf-8") as f:
            f.write(secret_value)
    except Exception as e:
        try:
            os.close(fd)
        except OSError:
            pass
        raise RuntimeError(f"Failed to write to {label} secret file '{file_path}': {e}") from e

    # On POSIX, verify mode 0600
    if os.name == "posix":
        try:
            created_mode = os.stat(file_path).st_mode & 0o777
            if created_mode != 0o600:
                os.chmod(file_path, 0o600)
                if (os.stat(file_path).st_mode & 0o777) != 0o600:
                    raise RuntimeError(f"Failed to enforce 0600 permissions on newly created '{file_path}'")
        except OSError as e:
            raise RuntimeError(f"Failed to secure permissions on newly created '{file_path}': {e}") from e

    # Verify contents
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            written = f.read().strip()
        if written != secret_value:
            raise RuntimeError(f"Integrity check failed: written {label} secret does not match expected value")
    except Exception as e:
        raise RuntimeError(f"Failed to verify contents of {label} secret file '{file_path}': {e}") from e

    return True


def get_secret_key(data_dir: Optional[str] = None, base_dir: Optional[str] = None) -> str:
    """
    Resolve the JWT secret key based on environment.
    - In production (ENVIRONMENT=production): requires a non-empty, non-placeholder SECRET_KEY.
    - In development: uses SECRET_KEY if provided; otherwise persists a random key in DATA_DIR/.jwt_secret_dev (mode 0600).
    """
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    secret = os.getenv("SECRET_KEY", "").strip()

    if env == "production":
        if not secret or secret in KNOWN_INSECURE_SECRETS:
            raise RuntimeError(
                "Production startup failed: SECRET_KEY environment variable is missing, "
                "blank, or set to a known insecure placeholder. "
                "Configure a secure SECRET_KEY in production."
            )
        return secret

    # Development or testing mode: use environment variable if provided and not a placeholder
    if secret and secret not in KNOWN_INSECURE_SECRETS:
        return secret

    target_data_dir = data_dir if data_dir is not None else DATA_DIR
    target_base_dir = base_dir if base_dir is not None else BASE_DIR

    persistent_secret_file = os.path.join(target_data_dir, ".jwt_secret_dev")
    legacy_secret_file = os.path.join(target_base_dir, ".jwt_secret_dev")

    # Read and validate persistent secret if it exists
    persistent_secret = _read_and_validate_secret_file(
        persistent_secret_file, target_data_dir, "persistent"
    )

    # Read and validate legacy root secret if it exists
    legacy_secret = _read_and_validate_secret_file(
        legacy_secret_file, target_base_dir, "legacy"
    )

    # Case A & Case D: Persistent secret exists
    if persistent_secret is not None:
        if legacy_secret is not None and legacy_secret != persistent_secret:
            logger.warning(
                "Both persistent secret (data/.jwt_secret_dev) and legacy root secret (.jwt_secret_dev) "
                "exist with differing values; using persistent secret without modifying either file."
            )
        return persistent_secret

    # Case B: Persistent secret absent, legacy root secret exists
    if legacy_secret is not None:
        written = _write_secret_file_exclusively(
            persistent_secret_file, target_data_dir, legacy_secret, "persistent"
        )
        if written:
            logger.info("Migrated existing development secret from root to persistent data directory")
            return legacy_secret
        else:
            # Another process created the target concurrently. Read and validate winner's secret.
            concurrent_secret = _read_and_validate_secret_file(
                persistent_secret_file, target_data_dir, "persistent"
            )
            if concurrent_secret is None:
                raise RuntimeError(
                    f"Failed to migrate development secret to persistent path '{persistent_secret_file}'"
                )
            return concurrent_secret

    # Case C: Neither file exists
    new_secret = secrets.token_hex(32)
    written = _write_secret_file_exclusively(
        persistent_secret_file, target_data_dir, new_secret, "persistent"
    )
    if written:
        logger.info("Generated persistent development secret in data/.jwt_secret_dev")
        return new_secret
    else:
        # Concurrent creation race: read and validate the winner's secret
        winner_secret = _read_and_validate_secret_file(
            persistent_secret_file, target_data_dir, "persistent"
        )
        if winner_secret is None:
            raise RuntimeError(
                f"Failed to initialize persistent development secret in '{persistent_secret_file}'"
            )
        return winner_secret

SECRET_KEY = get_secret_key()
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 480  # 8 hours

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        role = payload.get("role")
        exp = payload.get("exp")
        if username is None:
            return None
        return {"username": username, "role": role, "exp": exp}
    except JWTError:
        return None

async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):
    """Get current authenticated user"""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    payload = verify_token(token)
    if payload is None:
        raise credentials_exception
    
    user = db.query(UserDB).filter(
        UserDB.username == payload["username"],
        UserDB.is_active == True
    ).first()
    
    if user is None:
        raise credentials_exception
    
    return user

async def get_admin_user(current_user = Depends(get_current_user)):
    """Require admin role"""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    return current_user

async def get_technician_or_admin(current_user = Depends(get_current_user)):
    """Require technician or admin role"""
    if current_user.role not in ["admin", "technician"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Technician or admin access required"
        )
    return current_user

def verify_edge_api_key(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
) -> str:
    """
    Verify the edge agent API key provided in the X-API-Key header.
    Fails closed if the backend OPENPMX_EDGE_API_KEY environment variable is missing,
    empty, or whitespace-only, or if the request key does not match in constant time.
    """
    expected_key = os.getenv("OPENPMX_EDGE_API_KEY", "").strip()
    if not expected_key:
        logger.warning("Edge authentication rejected: OPENPMX_EDGE_API_KEY is not configured on backend")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or unconfigured edge API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not x_api_key or not x_api_key.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid edge API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not hmac.compare_digest(x_api_key.encode("utf-8"), expected_key.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid edge API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    return x_api_key

async def verify_edge_or_admin(
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Dual-authentication dependency for GET /plc-config:
    Permits either a valid edge API key (X-API-Key header) or a valid active Admin JWT (Authorization header).
    """
    x_api_key = request.headers.get("X-API-Key")
    auth_header = request.headers.get("Authorization")

    edge_valid = False
    expected_key = os.getenv("OPENPMX_EDGE_API_KEY", "").strip()
    if expected_key and x_api_key and x_api_key.strip():
        if hmac.compare_digest(x_api_key.encode("utf-8"), expected_key.encode("utf-8")):
            edge_valid = True

    if edge_valid:
        return {"auth_type": "edge"}

    # Edge auth was not valid or not provided. Check for JWT authorization.
    if auth_header:
        parts = auth_header.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1]
            payload = verify_token(token)
            if payload and payload.get("username"):
                user = db.query(UserDB).filter(
                    UserDB.username == payload["username"],
                    UserDB.is_active == True
                ).first()
                if user:
                    if user.role == "admin":
                        return {"auth_type": "admin", "user": user}
                    else:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="Admin access required"
                        )

            # If token was provided but payload/user is invalid or inactive
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )

    # If x_api_key was provided but invalid (and no valid auth_header)
    if x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid edge API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    # Neither credential provided
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required: valid X-API-Key or Admin Bearer token",
        headers={"WWW-Authenticate": "Bearer, ApiKey"},
    )
