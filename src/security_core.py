"""Cryptographic primitives, password policy, TOTP MFA, tokens, and rate limiting."""

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import struct
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from config import MIN_PASSWORD_LENGTH, RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_SEC, TOKEN_SECRET

COMMON_BREACHED_PASSWORDS = {
    "password1234",
    "password123!",
    "123456789012",
    "qwertyuiop12",
    "admin123456!",
    "letmein12345",
    "welcome12345",
    "secureagent1",
}


def validate_password_policy(password: str) -> Tuple[bool, str]:
    """Enforce >=12 chars, complexity, and breached-password blocklist."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one digit."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    if password.lower() in COMMON_BREACHED_PASSWORDS:
        return False, "Password appears in a known breached password list."
    return True, "OK"


def hash_password(password: str) -> str:
    """Hash password with salted scrypt (memory-hard KDF)."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify password against stored scrypt hash in constant time."""
    try:
        scheme, salt_b64, digest_b64 = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


def create_signed_token(payload: Dict[str, Any], ttl_sec: int, secret: bytes = TOKEN_SECRET) -> str:
    """Create an HMAC-SHA256 signed token with jti, iat, and exp claims."""
    now = int(time.time())
    body = {
        **payload,
        "jti": secrets.token_hex(12),
        "iat": now,
        "exp": now + ttl_sec,
    }
    encoded = _b64u_encode(json.dumps(body, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(secret, encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64u_encode(sig)}"


def verify_signed_token(token: str, secret: bytes = TOKEN_SECRET) -> Optional[Dict[str, Any]]:
    """Verify token signature and expiration."""
    try:
        encoded, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(secret, encoded.encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64u_decode(sig_b64), expected_sig):
            return None
        payload = json.loads(_b64u_decode(encoded).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def generate_totp_secret() -> str:
    """Generate a Base32 secret compatible with Google Authenticator / RFC 6238."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def compute_totp(secret_b32: str, for_time: Optional[int] = None, step: int = 30) -> str:
    """Compute 6-digit TOTP code for the given time step."""
    key = base64.b32decode(secret_b32.upper())
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(secret_b32: str, code: str, window: int = 1) -> bool:
    """Verify a 6-digit TOTP code allowing +/- 1 time step for clock drift."""
    if not re.fullmatch(r"\d{6}", code or ""):
        return False
    now = int(time.time())
    for delta in range(-window, window + 1):
        expected = compute_totp(secret_b32, for_time=now + delta * 30)
        if hmac.compare_digest(expected, code):
            return True
    return False


def generate_backup_codes(count: int = 5) -> Tuple[List[str], List[str]]:
    """Generate single-use MFA backup codes and their SHA-256 hashes."""
    plain = [secrets.token_hex(4).upper() for _ in range(count)]
    hashed = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in plain]
    return plain, hashed


def encrypt_bytes(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt bytes using SHA-256 CTR keystream + HMAC-SHA256 authentication tag."""
    nonce = secrets.token_bytes(16)
    enc_key = hashlib.sha256(key + b"enc" + nonce).digest()
    mac_key = hashlib.sha256(key + b"mac" + nonce).digest()
    out = bytearray(len(plaintext))
    counter = 0
    for i in range(0, len(plaintext), 32):
        block = hashlib.sha256(enc_key + struct.pack(">Q", counter)).digest()
        chunk = plaintext[i : i + 32]
        for j, b in enumerate(chunk):
            out[i + j] = b ^ block[j]
        counter += 1
    ciphertext = bytes(out)
    tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    return nonce + tag + ciphertext


def decrypt_bytes(blob: bytes, key: bytes) -> bytes:
    """Verify HMAC-SHA256 tag and decrypt bytes."""
    if len(blob) < 48:
        raise ValueError("Corrupted encrypted payload.")
    nonce, tag, ciphertext = blob[:16], blob[16:48], blob[48:]
    enc_key = hashlib.sha256(key + b"enc" + nonce).digest()
    mac_key = hashlib.sha256(key + b"mac" + nonce).digest()
    expected_tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Integrity check failed (tampered or wrong key).")
    out = bytearray(len(ciphertext))
    counter = 0
    for i in range(0, len(ciphertext), 32):
        block = hashlib.sha256(enc_key + struct.pack(">Q", counter)).digest()
        chunk = ciphertext[i : i + 32]
        for j, b in enumerate(chunk):
            out[i + j] = b ^ block[j]
        counter += 1
    return bytes(out)


def sanitize_text(value: str, max_len: int = 300) -> str:
    """Trim and HTML-escape untrusted text to prevent XSS."""
    return html.escape((value or "").strip()[:max_len], quote=True)


def mask_email(email: str) -> str:
    """Mask email PII for logs and non-production views."""
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    prefix = local[:2] if len(local) >= 2 else local[:1]
    return f"{prefix}***@{domain}"


class RateLimiter:
    """In-memory sliding-window rate limiter per client key."""

    def __init__(self, max_requests: int = RATE_LIMIT_MAX_REQUESTS, window_sec: int = RATE_LIMIT_WINDOW_SEC) -> None:
        self.max_requests = max_requests
        self.window_sec = window_sec
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.time()
        q = self._hits[key]
        while q and now - q[0] > self.window_sec:
            q.popleft()
        if len(q) >= self.max_requests:
            return False
        q.append(now)
        return True
