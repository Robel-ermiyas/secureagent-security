"""SecureAgent Security Edition HTTP Server and API."""

import json
import os
import re
import secrets
import sys
import time
from http import cookies
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

SRC_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = SRC_DIR.parent / "frontend"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from audit_log import create_alert, list_alerts, list_audit_logs, log_event, verify_audit_chain
from backup_manager import create_encrypted_backup, list_backups, verify_and_restore_backup
from config import (
    ACCESS_TOKEN_TTL_SEC,
    HOST,
    LOCKOUT_DURATION_SEC,
    MAX_FAILED_LOGINS,
    PORT,
    REFRESH_TOKEN_TTL_SEC,
    SECURITY_HEADERS,
)
from db import ROLE_PERMISSIONS, get_connection, init_db
from security_core import (
    RateLimiter,
    compute_totp,
    create_signed_token,
    generate_backup_codes,
    generate_totp_secret,
    hash_password,
    mask_email,
    sanitize_text,
    validate_password_policy,
    verify_password,
    verify_signed_token,
    verify_totp,
)

RATE_LIMITER = RateLimiter()
CAPTCHA_CHALLENGES: Dict[str, int] = {}


class SecureAgentSecurityHandler(SimpleHTTPRequestHandler):
    """HTTP handler enforcing security headers, RBAC, CSRF, MFA, and audit logging."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(FRONTEND_DIR), **kwargs)

    def end_headers(self) -> None:
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default noisy stderr logging; security events go to audit_logs.
        pass

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "127.0.0.1"

    def _send_json(
        self, status: int, payload: Any, extra_cookies: Optional[list[str]] = None
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_cookies:
            for c in extra_cookies:
                self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 65536:
            return None
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def _get_cookie(self, name: str) -> Optional[str]:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        jar = cookies.SimpleCookie()
        jar.load(raw)
        morsel = jar.get(name)
        return morsel.value if morsel else None

    def _is_token_revoked(self, jti: str) -> bool:
        conn = get_connection()
        row = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)).fetchone()
        conn.close()
        return row is not None

    def _authenticate_request(self, require_csrf: bool = False) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        token = self._get_cookie("sa_access")
        if not token:
            auth_hdr = self.headers.get("Authorization", "")
            if auth_hdr.startswith("Bearer "):
                token = auth_hdr[7:].strip()
        if not token:
            return None, "Authentication required."

        claims = verify_signed_token(token)
        if not claims or claims.get("type") != "access":
            return None, "Invalid or expired session token."
        if self._is_token_revoked(claims["jti"]):
            return None, "Session token has been revoked."

        if require_csrf:
            csrf_hdr = self.headers.get("X-CSRF-Token", "")
            if not csrf_hdr or csrf_hdr != claims.get("csrf"):
                return None, "Missing or invalid CSRF token."
        return claims, None

    def _has_permission(self, claims: Dict[str, Any], permission: str) -> bool:
        return permission in ROLE_PERMISSIONS.get(claims.get("role", ""), [])

    def _issue_session_cookies(self, user_row: Any) -> Tuple[list[str], str]:
        csrf_token = secrets.token_urlsafe(24)
        access = create_signed_token(
            {"sub": user_row["id"], "name": user_row["name"], "role": user_row["role"], "type": "access", "csrf": csrf_token},
            ACCESS_TOKEN_TTL_SEC,
        )
        refresh = create_signed_token(
            {"sub": user_row["id"], "role": user_row["role"], "type": "refresh"},
            REFRESH_TOKEN_TTL_SEC,
        )
        cookie_list = [
            f"sa_access={access}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ACCESS_TOKEN_TTL_SEC}",
            f"sa_refresh={refresh}; HttpOnly; SameSite=Strict; Path=/api/refresh; Max-Age={REFRESH_TOKEN_TTL_SEC}",
        ]
        return cookie_list, csrf_token

    def do_GET(self) -> None:
        try:
            if self.path == "/api/captcha":
                a, b = secrets.randbelow(9) + 1, secrets.randbelow(9) + 1
                cid = secrets.token_hex(8)
                CAPTCHA_CHALLENGES[cid] = a + b
                self._send_json(200, {"captcha_id": cid, "question": f"What is {a} + {b}?"})
                return

            if self.path == "/api/me":
                claims, err = self._authenticate_request()
                if not claims:
                    self._send_json(401, {"error": err})
                    return
                conn = get_connection()
                user = conn.execute(
                    "SELECT id, name, email, role, verified, mfa_enabled FROM users WHERE id = ?",
                    (claims["sub"],),
                ).fetchone()
                conn.close()
                if not user:
                    self._send_json(404, {"error": "User not found."})
                    return
                self._send_json(200, {
                    "user": {
                        "id": user["id"],
                        "name": user["name"],
                        "email_masked": mask_email(user["email"]),
                        "role": user["role"],
                        "mfa_enabled": bool(user["mfa_enabled"]),
                        "permissions": ROLE_PERMISSIONS.get(user["role"], []),
                    },
                    "csrf_token": claims["csrf"],
                })
                return

            if self.path == "/api/services":
                claims, err = self._authenticate_request()
                if not claims:
                    self._send_json(401, {"error": err})
                    return
                conn = get_connection()
                rows = conn.execute("SELECT * FROM services ORDER BY id").fetchall()
                conn.close()
                items = [
                    {
                        "id": r["id"],
                        "name": r["name"],
                        "classification": r["classification"],
                        "allowed_roles": json.loads(r["allowed_roles_json"]),
                        "description": r["description"],
                    }
                    for r in rows
                ]
                self._send_json(200, {"services": items})
                return

            if self.path == "/api/requests":
                claims, err = self._authenticate_request()
                if not claims:
                    self._send_json(401, {"error": err})
                    return
                conn = get_connection()
                if claims["role"] == "security_admin":
                    rows = conn.execute("SELECT * FROM service_requests ORDER BY created_at DESC").fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM service_requests WHERE user_id = ? ORDER BY created_at DESC",
                        (claims["sub"],),
                    ).fetchall()
                conn.close()
                self._send_json(200, {"requests": [dict(r) for r in rows]})
                return

            if self.path == "/api/roles/requests":
                claims, err = self._authenticate_request()
                if not claims:
                    self._send_json(401, {"error": err})
                    return
                conn = get_connection()
                rows = conn.execute("SELECT * FROM role_change_requests ORDER BY created_at DESC").fetchall()
                conn.close()
                self._send_json(200, {"role_requests": [dict(r) for r in rows]})
                return

            if self.path == "/api/audit":
                claims, err = self._authenticate_request()
                if not claims or not self._has_permission(claims, "audit:view"):
                    self._send_json(403, {"error": "Forbidden: security_admin role required."})
                    return
                self._send_json(200, {"logs": list_audit_logs()})
                return

            if self.path == "/api/audit/verify":
                claims, err = self._authenticate_request()
                if not claims or not self._has_permission(claims, "audit:view"):
                    self._send_json(403, {"error": "Forbidden: security_admin role required."})
                    return
                valid, total, broken_seq = verify_audit_chain()
                self._send_json(200, {"valid": valid, "total_entries": total, "broken_seq": broken_seq})
                return

            if self.path == "/api/alerts":
                claims, err = self._authenticate_request()
                if not claims or not self._has_permission(claims, "audit:view"):
                    self._send_json(403, {"error": "Forbidden: security_admin role required."})
                    return
                self._send_json(200, {"alerts": list_alerts()})
                return

            if self.path == "/api/backups":
                claims, err = self._authenticate_request()
                if not claims or not self._has_permission(claims, "backup:manage"):
                    self._send_json(403, {"error": "Forbidden: security_admin role required."})
                    return
                self._send_json(200, {"backups": list_backups()})
                return

            if self.path == "/api/security/headers":
                self._send_json(200, {"headers": SECURITY_HEADERS})
                return

            if self.path == "/":
                self.path = "/login.html"
            super().do_GET()
        except Exception:
            self._send_json(500, {"error": "An internal error occurred."})

    def do_POST(self) -> None:
        ip = self._client_ip()
        try:
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"error": "Invalid or oversized request payload."})
                return

            if self.path == "/api/register":
                if not RATE_LIMITER.allow(f"register:{ip}"):
                    self._send_json(429, {"error": "Too many registration attempts. Try again later."})
                    return
                cid = body.get("captcha_id", "")
                ans = body.get("captcha_answer")
                if cid not in CAPTCHA_CHALLENGES or str(CAPTCHA_CHALLENGES.pop(cid)) != str(ans).strip():
                    self._send_json(400, {"error": "Invalid CAPTCHA verification."})
                    return

                user_id = sanitize_text(body.get("user_id", ""), 32)
                name = sanitize_text(body.get("name", ""), 80)
                email = (body.get("email") or "").strip().lower()
                password = body.get("password", "")

                if not re.fullmatch(r"[A-Za-z0-9/_-]{4,32}", user_id):
                    self._send_json(400, {"error": "Invalid University ID format."})
                    return
                if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                    self._send_json(400, {"error": "Invalid email address."})
                    return
                ok_pw, msg_pw = validate_password_policy(password)
                if not ok_pw:
                    self._send_json(400, {"error": msg_pw})
                    return

                v_token = secrets.token_hex(12)
                conn = get_connection()
                try:
                    with conn:
                        conn.execute(
                            """INSERT INTO users (
                                id, name, email, role, password_hash, verified, verification_token,
                                mfa_enabled, mfa_secret, backup_codes_json, failed_attempts, locked_until, created_at
                            ) VALUES (?, ?, ?, 'student', ?, 0, ?, 0, ?, '[]', 0, 0, ?)""",
                            (user_id, name, email, hash_password(password), v_token, generate_totp_secret(), int(time.time())),
                        )
                except Exception:
                    conn.close()
                    self._send_json(409, {"error": "User ID or email already registered."})
                    return
                conn.close()
                log_event(user_id, ip, "USER_REGISTERED", "users", "SUCCESS", f"email={mask_email(email)}")
                self._send_json(201, {"message": "Registered. Verify account using token.", "verification_token": v_token})
                return

            if self.path == "/api/verify-email":
                token = (body.get("verification_token") or "").strip()
                conn = get_connection()
                row = conn.execute("SELECT id FROM users WHERE verification_token = ?", (token,)).fetchone()
                if not row:
                    conn.close()
                    self._send_json(400, {"error": "Invalid verification token."})
                    return
                with conn:
                    conn.execute("UPDATE users SET verified = 1, verification_token = NULL WHERE id = ?", (row["id"],))
                conn.close()
                log_event(row["id"], ip, "EMAIL_VERIFIED", "users", "SUCCESS")
                self._send_json(200, {"message": "Account verified. You may now sign in."})
                return

            if self.path == "/api/login":
                if not RATE_LIMITER.allow(f"login:{ip}"):
                    self._send_json(429, {"error": "Too many login requests. Please wait."})
                    return

                user_id = (body.get("user_id") or "").strip()
                password = body.get("password") or ""
                mfa_code = (body.get("mfa_code") or "").strip()

                conn = get_connection()
                user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                now = int(time.time())

                if not user:
                    conn.close()
                    log_event(user_id or "unknown", ip, "LOGIN_FAILED", "auth", "FAILURE", "Unknown user")
                    self._send_json(401, {"error": "Invalid credentials."})
                    return

                if user["locked_until"] > now:
                    conn.close()
                    log_event(user_id, ip, "LOGIN_BLOCKED_LOCKOUT", "auth", "DENIED")
                    self._send_json(423, {"error": "Account temporarily locked due to failed attempts."})
                    return

                if not user["verified"]:
                    conn.close()
                    self._send_json(403, {"error": "Account not verified."})
                    return

                if not verify_password(password, user["password_hash"]):
                    attempts = user["failed_attempts"] + 1
                    locked_until = now + LOCKOUT_DURATION_SEC if attempts >= MAX_FAILED_LOGINS else 0
                    with conn:
                        conn.execute(
                            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                            (attempts, locked_until, user_id),
                        )
                    conn.close()
                    log_event(user_id, ip, "LOGIN_FAILED", "auth", "FAILURE", f"attempt={attempts}")
                    if locked_until:
                        create_alert("HIGH", "BRUTE_FORCE_LOCKOUT", user_id, f"Account locked after {attempts} failed logins from {ip}.")
                        self._send_json(423, {"error": "Account locked after 5 failed attempts."})
                        return
                    self._send_json(401, {"error": "Invalid credentials."})
                    return

                if user["mfa_enabled"]:
                    if not mfa_code:
                        conn.close()
                        self._send_json(200, {"mfa_required": True, "message": "Enter 6-digit TOTP or backup code."})
                        return
                    valid_mfa = verify_totp(user["mfa_secret"], mfa_code)
                    if not valid_mfa:
                        import hashlib
                        code_hash = hashlib.sha256(mfa_code.upper().encode("utf-8")).hexdigest()
                        backups = json.loads(user["backup_codes_json"])
                        if code_hash in backups:
                            backups.remove(code_hash)
                            with conn:
                                conn.execute("UPDATE users SET backup_codes_json = ? WHERE id = ?", (json.dumps(backups), user_id))
                            valid_mfa = True
                    if not valid_mfa:
                        conn.close()
                        log_event(user_id, ip, "MFA_FAILED", "auth", "FAILURE")
                        self._send_json(401, {"error": "Invalid MFA code."})
                        return

                with conn:
                    conn.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?", (user_id,))
                conn.close()

                cookie_list, csrf = self._issue_session_cookies(user)
                log_event(user_id, ip, "LOGIN_SUCCESS", "auth", "SUCCESS", f"role={user['role']}")
                self._send_json(
                    200,
                    {"user": {"id": user["id"], "name": user["name"], "role": user["role"]}, "csrf_token": csrf},
                    extra_cookies=cookie_list,
                )
                return

            if self.path == "/api/logout":
                claims, err = self._authenticate_request(require_csrf=True)
                if not claims:
                    self._send_json(401, {"error": err})
                    return
                conn = get_connection()
                with conn:
                    conn.execute("INSERT OR IGNORE INTO revoked_tokens (jti, revoked_at) VALUES (?, ?)", (claims["jti"], int(time.time())))
                conn.close()
                log_event(claims["sub"], ip, "LOGOUT", "auth", "SUCCESS")
                self._send_json(
                    200,
                    {"message": "Signed out and token revoked."},
                    extra_cookies=["sa_access=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"],
                )
                return

            if self.path == "/api/mfa/enroll":
                claims, err = self._authenticate_request(require_csrf=True)
                if not claims:
                    self._send_json(401, {"error": err})
                    return
                secret = generate_totp_secret()
                plain_codes, hashed_codes = generate_backup_codes()
                conn = get_connection()
                with conn:
                    conn.execute(
                        "UPDATE users SET mfa_secret = ?, backup_codes_json = ? WHERE id = ?",
                        (secret, json.dumps(hashed_codes), claims["sub"]),
                    )
                conn.close()
                self._send_json(200, {
                    "secret": secret,
                    "current_totp_demo": compute_totp(secret),
                    "backup_codes": plain_codes,
                })
                return

            if self.path == "/api/mfa/enable":
                claims, err = self._authenticate_request(require_csrf=True)
                if not claims:
                    self._send_json(401, {"error": err})
                    return
                code = (body.get("code") or "").strip()
                conn = get_connection()
                user = conn.execute("SELECT mfa_secret FROM users WHERE id = ?", (claims["sub"],)).fetchone()
                if not user or not verify_totp(user["mfa_secret"], code):
                    conn.close()
                    self._send_json(400, {"error": "Invalid TOTP verification code."})
                    return
                with conn:
                    conn.execute("UPDATE users SET mfa_enabled = 1 WHERE id = ?", (claims["sub"],))
                conn.close()
                log_event(claims["sub"], ip, "MFA_ENABLED", "users", "SUCCESS")
                self._send_json(200, {"message": "MFA enabled successfully."})
                return

            if self.path == "/api/requests":
                claims, err = self._authenticate_request(require_csrf=True)
                if not claims:
                    self._send_json(403 if "CSRF" in (err or "") else 401, {"error": err})
                    return
                service_id = (body.get("service_id") or "").strip()
                notes = sanitize_text(body.get("notes", ""), 300)
                conn = get_connection()
                srv = conn.execute("SELECT * FROM services WHERE id = ?", (service_id,)).fetchone()
                if not srv:
                    conn.close()
                    self._send_json(404, {"error": "Service not found."})
                    return
                allowed = json.loads(srv["allowed_roles_json"])
                if claims["role"] not in allowed:
                    conn.close()
                    log_event(claims["sub"], ip, "UNAUTHORIZED_SERVICE_ACCESS", service_id, "DENIED", f"role={claims['role']}")
                    create_alert("MEDIUM", "RBAC_VIOLATION", claims["sub"], f"Role {claims['role']} attempted restricted service {service_id}.")
                    self._send_json(403, {"error": f"Forbidden: role '{claims['role']}' cannot access {srv['name']}."})
                    return

                req_id = f"REQ-{secrets.token_hex(3).upper()}"
                with conn:
                    conn.execute(
                        "INSERT INTO service_requests (request_id, user_id, role, service_id, notes, status, created_at) VALUES (?, ?, ?, ?, ?, 'Submitted', ?)",
                        (req_id, claims["sub"], claims["role"], service_id, notes or "Standard request", int(time.time())),
                    )
                conn.close()
                log_event(claims["sub"], ip, "SERVICE_REQUEST_SUBMITTED", service_id, "SUCCESS", f"req_id={req_id}")
                self._send_json(201, {"request_id": req_id, "status": "Submitted"})
                return

            if self.path == "/api/roles/request":
                claims, err = self._authenticate_request(require_csrf=True)
                if not claims:
                    self._send_json(401, {"error": err})
                    return
                requested_role = (body.get("requested_role") or "").strip()
                reason = sanitize_text(body.get("reason", ""), 200)
                if requested_role not in ROLE_PERMISSIONS:
                    self._send_json(400, {"error": "Invalid role."})
                    return
                rc_id = f"RC-{secrets.token_hex(3).upper()}"
                conn = get_connection()
                with conn:
                    conn.execute(
                        "INSERT INTO role_change_requests (id, target_user_id, requested_by, requested_role, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (rc_id, claims["sub"], claims["sub"], requested_role, reason or "Role elevation request", int(time.time())),
                    )
                conn.close()
                log_event(claims["sub"], ip, "ROLE_CHANGE_REQUESTED", rc_id, "SUCCESS", f"requested_role={requested_role}")
                self._send_json(201, {"id": rc_id, "status": "Pending"})
                return

            if self.path == "/api/roles/review":
                claims, err = self._authenticate_request(require_csrf=True)
                if not claims or not self._has_permission(claims, "role:approve"):
                    self._send_json(403, {"error": "Forbidden: security_admin role required."})
                    return
                rc_id = (body.get("id") or "").strip()
                decision = (body.get("decision") or "").strip()
                if decision not in ("Approved", "Rejected"):
                    self._send_json(400, {"error": "Decision must be Approved or Rejected."})
                    return
                conn = get_connection()
                rc = conn.execute("SELECT * FROM role_change_requests WHERE id = ?", (rc_id,)).fetchone()
                if not rc:
                    conn.close()
                    self._send_json(404, {"error": "Role change request not found."})
                    return
                # Separation of duties enforcement
                if rc["requested_by"] == claims["sub"]:
                    conn.close()
                    log_event(claims["sub"], ip, "SOD_VIOLATION_BLOCKED", rc_id, "DENIED", "Self-approval blocked")
                    create_alert("HIGH", "SOD_VIOLATION", claims["sub"], f"User {claims['sub']} attempted to self-approve {rc_id}.")
                    self._send_json(403, {"error": "Separation of Duties violation: requester cannot approve own role change."})
                    return
                with conn:
                    conn.execute(
                        "UPDATE role_change_requests SET status = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?",
                        (decision, claims["sub"], int(time.time()), rc_id),
                    )
                    if decision == "Approved":
                        conn.execute("UPDATE users SET role = ? WHERE id = ?", (rc["requested_role"], rc["target_user_id"]))
                conn.close()
                log_event(claims["sub"], ip, "ROLE_CHANGE_REVIEWED", rc_id, decision, f"target={rc['target_user_id']}")
                self._send_json(200, {"id": rc_id, "status": decision})
                return

            if self.path == "/api/backups/create":
                claims, err = self._authenticate_request(require_csrf=True)
                if not claims or not self._has_permission(claims, "backup:manage"):
                    self._send_json(403, {"error": "Forbidden: security_admin role required."})
                    return
                manifest = create_encrypted_backup(claims["sub"], ip)
                self._send_json(201, {"manifest": manifest})
                return

            if self.path == "/api/backups/restore":
                claims, err = self._authenticate_request(require_csrf=True)
                if not claims or not self._has_permission(claims, "backup:manage"):
                    self._send_json(403, {"error": "Forbidden: security_admin role required."})
                    return
                filename = (body.get("filename") or "").strip()
                ok, msg = verify_and_restore_backup(filename, claims["sub"], ip)
                self._send_json(200 if ok else 400, {"message": msg})
                return

            self._send_json(404, {"error": "Endpoint not found."})
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Malformed JSON payload."})
        except Exception:
            self._send_json(500, {"error": "An internal error occurred."})


def main() -> None:
    init_db()
    log_event("SYSTEM", "127.0.0.1", "SERVER_STARTUP", "system", "SUCCESS", f"port={PORT}")
    server = ThreadingHTTPServer((HOST, PORT), SecureAgentSecurityHandler)
    print(f"SecureAgent Security Edition listening on http://{HOST}:{PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
