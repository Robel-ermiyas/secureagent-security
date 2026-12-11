"""Tamper-evident hash-chained audit logging and security alerting."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from db import get_connection


def _compute_entry_hash(
    timestamp: str,
    actor_id: str,
    ip_address: str,
    event_type: str,
    resource: str,
    outcome: str,
    details: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "timestamp": timestamp,
            "actor_id": actor_id,
            "ip_address": ip_address,
            "event_type": event_type,
            "resource": resource,
            "outcome": outcome,
            "details": details,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def log_event(
    actor_id: str,
    ip_address: str,
    event_type: str,
    resource: str,
    outcome: str,
    details: str = "",
    db_path: Optional[Path] = None,
) -> str:
    """Append a tamper-evident audit record chained to the previous entry's SHA-256 hash."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_connection(db_path)
    with conn:
        row = conn.execute(
            "SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = row["entry_hash"] if row else "0" * 64
        entry_hash = _compute_entry_hash(
            ts, actor_id, ip_address, event_type, resource, outcome, details, prev_hash
        )
        conn.execute(
            """INSERT INTO audit_logs (
                timestamp, actor_id, ip_address, event_type, resource, outcome, details, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (ts, actor_id, ip_address, event_type, resource, outcome, details, prev_hash, entry_hash),
        )
    conn.close()
    return entry_hash


def create_alert(
    severity: str,
    alert_type: str,
    actor_id: str,
    message: str,
    db_path: Optional[Path] = None,
) -> None:
    """Record a security alert for anomalous or high-risk events."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_connection(db_path)
    with conn:
        conn.execute(
            """INSERT INTO security_alerts (timestamp, severity, alert_type, actor_id, message)
               VALUES (?, ?, ?, ?, ?)""",
            (ts, severity, alert_type, actor_id, message),
        )
    conn.close()


def verify_audit_chain(db_path: Optional[Path] = None) -> Tuple[bool, int, Optional[int]]:
    """Verify the entire audit log SHA-256 hash chain. Returns (valid, total_rows, broken_seq)."""
    conn = get_connection(db_path)
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq ASC").fetchall()
    conn.close()

    expected_prev = "0" * 64
    for r in rows:
        if r["prev_hash"] != expected_prev:
            return False, len(rows), r["seq"]
        recomputed = _compute_entry_hash(
            r["timestamp"],
            r["actor_id"],
            r["ip_address"],
            r["event_type"],
            r["resource"],
            r["outcome"],
            r["details"],
            r["prev_hash"],
        )
        if r["entry_hash"] != recomputed:
            return False, len(rows), r["seq"]
        expected_prev = r["entry_hash"]
    return True, len(rows), None


def list_audit_logs(limit: int = 50, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return recent audit log entries."""
    conn = get_connection(db_path)
    rows = conn.execute(
        "SELECT * FROM audit_logs ORDER BY seq DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def list_alerts(limit: int = 30, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return recent security alerts."""
    conn = get_connection(db_path)
    rows = conn.execute(
        "SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
