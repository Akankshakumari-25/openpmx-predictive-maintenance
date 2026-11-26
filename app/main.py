import os
import ipaddress
from urllib.parse import urlparse
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.routes.health import router
from app.core.database import init_db, cleanup_old_data
from app.core.logger import logger
from app.core.predictor import predictor
from app.core.config import config, MACHINE_ID, RETENTION_DAYS
from app.routes.auth import router as auth_router
from app.core.version import VERSION

DEFAULT_DEV_ORIGINS = [
    "http://localhost:5173",
    "http://localhost:3000",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:3000",
]

def validate_origin(origin: str) -> str:
    """
    Validate that an origin strictly follows scheme://netloc format with a valid
    hostname (DNS name, IPv4, or bracketed IPv6), without paths, wildcards,
    whitespace, query parameters, or userinfo.
    Returns the cleaned origin or raises ValueError.
    """
    cleaned = origin.strip()
    if not cleaned:
        raise ValueError("CORS origin entry cannot be empty")

    if any(c.isspace() for c in cleaned):
        raise ValueError(f"CORS origin must not contain whitespace: '{cleaned}'")

    if "*" in cleaned:
        raise ValueError(f"Wildcard '*' is not permitted in CORS origin: '{cleaned}'")

    try:
        parsed = urlparse(cleaned)
    except Exception as e:
        raise ValueError(f"Malformed CORS origin '{cleaned}': {e}") from e

    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"Invalid scheme in CORS origin '{cleaned}': scheme must be 'http' or 'https'"
        )

    try:
        netloc = parsed.netloc
        port = parsed.port
    except ValueError as e:
        raise ValueError(f"Invalid host/port in CORS origin '{cleaned}': {e}") from e

    if not netloc:
        raise ValueError(f"Invalid CORS origin '{cleaned}': missing host")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Invalid CORS origin '{cleaned}': missing or empty hostname")

    if "@" in netloc or parsed.username or parsed.password:
        raise ValueError(f"Userinfo not permitted in CORS origin: '{cleaned}'")

    if parsed.path:
        raise ValueError(
            f"Invalid CORS origin '{cleaned}': origins must not contain a path (including trailing slash)"
        )

    if parsed.params or parsed.query or parsed.fragment:
        raise ValueError(
            f"Invalid CORS origin '{cleaned}': query parameters, fragments, or params not permitted"
        )

    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid port in CORS origin '{cleaned}': port must be 1-65535")

    # Validate hostname as IPv6, IPv4, or valid DNS hostname
    if netloc.startswith("["):
        if not (netloc.endswith("]") or "]:" in netloc):
            raise ValueError(f"Malformed IPv6 address in CORS origin '{cleaned}'")
        try:
            ipaddress.IPv6Address(hostname)
        except (ValueError, TypeError) as e:
            raise ValueError(f"Invalid IPv6 address in CORS origin '{cleaned}': {e}") from e
    else:
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            # Validate DNS hostname (RFC 1123)
            if len(hostname) > 253:
                raise ValueError(f"Hostname too long in CORS origin '{cleaned}'")
            labels = hostname.split(".")
            for label in labels:
                if not label or len(label) > 63:
                    raise ValueError(f"Invalid label in CORS origin hostname '{cleaned}'")
                if label.startswith("-") or label.endswith("-"):
                    raise ValueError(f"Hostname labels cannot start or end with hyphen in '{cleaned}'")
                if not all(c.isalnum() or c == "-" for c in label):
                    raise ValueError(f"Invalid characters in CORS origin hostname '{cleaned}'")

    return cleaned

def get_cors_origins() -> list[str]:
    """
    Resolve and validate allowed CORS origins based on environment.
    - In production (ENVIRONMENT=production): requires CORS_ORIGINS to be explicitly
      configured with at least one valid exact origin. Does not fall back to defaults.
    - In development: uses CORS_ORIGINS if set and non-empty (validating entries);
      otherwise falls back to explicit local development defaults.
    """
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    raw_cors = os.getenv("CORS_ORIGINS")

    if env == "production":
        if raw_cors is None or not raw_cors.strip():
            raise RuntimeError(
                "Production startup failed: CORS_ORIGINS environment variable is missing "
                "or blank. Production requires explicitly configured exact origins."
            )
        entries = [e.strip() for e in raw_cors.split(",") if e.strip()]
        if not entries:
            raise RuntimeError(
                "Production startup failed: CORS_ORIGINS must contain at least one valid exact origin."
            )
        validated = []
        for entry in entries:
            try:
                validated.append(validate_origin(entry))
            except ValueError as e:
                raise RuntimeError(f"Production startup failed: {e}") from e
        return validated

    # Development or testing mode
    if raw_cors is not None and raw_cors.strip():
        entries = [e.strip() for e in raw_cors.split(",") if e.strip()]
        if not entries:
            raise ValueError("CORS_ORIGINS was provided but contains no valid entries.")
        validated = []
        for entry in entries:
            validated.append(validate_origin(entry))
        return validated

    return list(DEFAULT_DEV_ORIGINS)

cors_origins = get_cors_origins()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    logger.info("=" * 50)
    logger.info("OpenPMX Starting...")
    logger.info(f"Machine: {config['machine']['name']} ({MACHINE_ID})")
    logger.info(f"Location: {config['machine']['location']}")
    logger.info(f"CORS allowed origins: {cors_origins}")
    logger.info("=" * 50)
    
    init_db()
    logger.info("OpenPMX backend started successfully!")
    logger.info(f"Model trained: {predictor.is_trained}")

    # Run database cleanup on startup
    try:
        result = cleanup_old_data(days_to_keep=RETENTION_DAYS)
        logger.info(f"Database cleanup: {result}")
    except Exception as e:
        logger.error(f"Database cleanup failed: {e}")

    yield
    # Shutdown
    logger.info("OpenPMX backend shutting down")

# Create FastAPI app
app = FastAPI(
    title="OpenPMX",
    description="Open-source predictive maintenance platform for manufacturing",
    version=VERSION,
    lifespan=lifespan
)

# Allow React dashboard to talk to the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "Accept",
        "Origin",
        "X-Requested-With",
        "X-API-Key",
    ],
)

# Include routes
app.include_router(router)
app.include_router(auth_router)