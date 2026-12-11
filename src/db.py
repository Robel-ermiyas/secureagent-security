"""Parameterized SQLite persistence and RBAC schema for SecureAgent."""

import json
import sqlite3
import time
from pathlib import Path
from typing import Optional

from config import DB_PATH
from security_core import generate_backup_codes, generate_totp_secret, hash_password

ROLE_PERMISSIONS = {
    "student": ["service:list", "request:submit", "profile:manage"],
    "faculty": ["service:list", "request:submit_faculty", "profile:manage"],
    "advisor": ["service:list", "request:review", "profile:manage"],
    "security_admin": [
        "service:list",
        "request:submit",
        "request:review",
        "role:approve",
        "audit:view",
        "backup:manage",
        "profile:manage",
    ],
}


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Open a SQLite connection with row factory and foreign keys enabled."""
    path = db_path or DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: Optional[Path] = None) -> None:
    """Create tables and seed default users/services if empty."""
    conn = get_connection(db_path)
    with conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
                verification_token TEXT,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                mfa_secret TEXT,
                backup_codes_json TEXT NOT NULL DEFAULT '[]',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS services (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                classification TEXT NOT NULL,
                allowed_roles_json TEXT NOT NULL,
                description TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS service_requests (
                request_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                role TEXT NOT NULL,
                service_id TEXT NOT NULL,
                notes TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id),
                FOREIGN KEY(service_id) REFERENCES services(id)
            );

            CREATE TABLE IF NOT EXISTS role_change_requests (
                id TEXT PRIMARY KEY,
                target_user_id TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                requested_role TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending',
                reviewed_by TEXT,
                created_at INTEGER NOT NULL,
                reviewed_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS revoked_tokens (
                jti TEXT PRIMARY KEY,
                revoked_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                event_type TEXT NOT NULL,
                resource TEXT NOT NULL,
                outcome TEXT NOT NULL,
                details TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                message TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0
            );
            """
        )

        # Seed services
        existing_srv = conn.execute("SELECT COUNT(*) FROM services").fetchone()[0]
        if existing_srv == 0:
            services = [
                ("SRV-001", "Official Transcript Request", "Confidential", json.dumps(["student", "security_admin"]), "Request an official stamped academic transcript."),
                ("SRV-002", "Course Add / Drop Petition", "Internal", json.dumps(["student", "security_admin"]), "Submit semester add/drop petition for advisor review."),
                ("SRV-003", "Academic Clearance Verification", "Confidential", json.dumps(["student", "security_admin"]), "Initiate library and departmental clearance."),
                ("SRV-004", "Faculty Grade Revision", "Restricted", json.dumps(["faculty", "security_admin"]), "Submit formal grade revision for departmental approval."),
            ]
            conn.executemany(
                "INSERT INTO services (id, name, classification, allowed_roles_json, description) VALUES (?, ?, ?, ?, ?)",
                services,
            )

        # Seed demo users (all using strong 12+ char passwords hashed with scrypt)
        existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if existing_users == 0:
            now = int(time.time())
            _, backup_hashes = generate_backup_codes()
            users = [
                ("ETS1152/15", "Robel Ermiyas", "robel@aastu.edu.et", "student", hash_password("StudentPass#2026"), 1, None, 0, generate_totp_secret(), json.dumps(backup_hashes), 0, 0, now),
                ("FAC001", "Dr. Amanuel T.", "amanuel@aastu.edu.et", "faculty", hash_password("FacultyPass#2026"), 1, None, 0, generate_totp_secret(), json.dumps([]), 0, 0, now),
                ("SEC001", "Security Admin", "secadmin@aastu.edu.et", "security_admin", hash_password("SecAdminPass#2026"), 1, None, 0, generate_totp_secret(), json.dumps(backup_hashes), 0, 0, now),
            ]
            conn.executemany(
                """INSERT INTO users (
                    id, name, email, role, password_hash, verified, verification_token,
                    mfa_enabled, mfa_secret, backup_codes_json, failed_attempts, locked_until, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                users,
            )
    conn.close()
