"""Application security configuration for SecureAgent Security Edition."""

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
BACKUP_DIR = BASE_DIR / "backups"
OFFSITE_BACKUP_DIR = BASE_DIR / "backups_offsite"

DB_PATH = Path(os.environ.get("SA_DB_PATH", str(DATA_DIR / "secureagent.db")))

# Ephemeral fallback keys for local demo; override via environment variables in production.
TOKEN_SECRET = os.environ.get("SA_TOKEN_SECRET", secrets.token_hex(32)).encode("utf-8")
BACKUP_KEY = os.environ.get("SA_BACKUP_KEY", secrets.token_hex(32)).encode("utf-8")

HOST = os.environ.get("SA_HOST", "127.0.0.1")
PORT = int(os.environ.get("SA_PORT", "8443"))

ACCESS_TOKEN_TTL_SEC = 900       # 15 minutes
REFRESH_TOKEN_TTL_SEC = 86400    # 24 hours
SESSION_IDLE_TIMEOUT_SEC = 600   # 10 minutes

MAX_FAILED_LOGINS = 5
LOCKOUT_DURATION_SEC = 300       # 5 minutes
RATE_LIMIT_WINDOW_SEC = 60
RATE_LIMIT_MAX_REQUESTS = 20

MIN_PASSWORD_LENGTH = 12
RPO_MINUTES = 60
RTO_MINUTES = 15

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cache-Control": "no-store",
}
