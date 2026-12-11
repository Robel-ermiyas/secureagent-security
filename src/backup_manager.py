"""Encrypted 3-2-1 database backup and restoration verification manager."""

import gzip
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from audit_log import log_event
from config import BACKUP_DIR, BACKUP_KEY, DB_PATH, OFFSITE_BACKUP_DIR
from security_core import decrypt_bytes, encrypt_bytes


def create_encrypted_backup(
    actor_id: str,
    ip_address: str = "127.0.0.1",
    db_path: Optional[Path] = None,
    backup_dir: Optional[Path] = None,
    offsite_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Create a compressed, authenticated-encrypted backup + offsite copy + SHA-256 manifest."""
    src_db = db_path or DB_PATH
    primary_dir = backup_dir or BACKUP_DIR
    offsite = offsite_dir or OFFSITE_BACKUP_DIR
    primary_dir.mkdir(parents=True, exist_ok=True)
    offsite.mkdir(parents=True, exist_ok=True)

    raw_bytes = src_db.read_bytes()
    compressed = gzip.compress(raw_bytes)
    encrypted = encrypt_bytes(compressed, BACKUP_KEY)
    plaintext_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"secureagent_backup_{stamp}.enc"
    primary_file = primary_dir / filename
    offsite_file = offsite / filename

    primary_file.write_bytes(encrypted)
    shutil.copy2(primary_file, offsite_file)

    manifest = {
        "filename": filename,
        "created_at": stamp,
        "plaintext_sha256": plaintext_sha256,
        "encrypted_size_bytes": len(encrypted),
        "copies": ["primary_db", str(primary_file), str(offsite_file)],
    }
    (primary_dir / f"{filename}.manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )

    log_event(
        actor_id=actor_id,
        ip_address=ip_address,
        event_type="BACKUP_CREATED",
        resource=filename,
        outcome="SUCCESS",
        details=f"sha256={plaintext_sha256}",
        db_path=src_db,
    )
    return manifest


def verify_and_restore_backup(
    filename: str,
    actor_id: str,
    ip_address: str = "127.0.0.1",
    target_db: Optional[Path] = None,
    backup_dir: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Decrypt, verify SHA-256 manifest, and test-restore a backup."""
    b_dir = backup_dir or BACKUP_DIR
    dest = target_db or DB_PATH
    enc_path = b_dir / filename
    manifest_path = b_dir / f"{filename}.manifest.json"

    if not enc_path.exists() or not manifest_path.exists():
        return False, "Backup or manifest not found."

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        decrypted = decrypt_bytes(enc_path.read_bytes(), BACKUP_KEY)
        restored_raw = gzip.decompress(decrypted)
        actual_sha = hashlib.sha256(restored_raw).hexdigest()
        if actual_sha != manifest.get("plaintext_sha256"):
            return False, "SHA-256 checksum mismatch."
        dest.write_bytes(restored_raw)
        log_event(
            actor_id=actor_id,
            ip_address=ip_address,
            event_type="BACKUP_RESTORED",
            resource=filename,
            outcome="SUCCESS",
            details=f"verified_sha256={actual_sha}",
            db_path=dest,
        )
        return True, f"Backup {filename} verified and restored (SHA-256: {actual_sha[:16]}...)."
    except Exception as exc:
        return False, f"Restore verification failed: {exc}"


def list_backups(backup_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """List available encrypted backups and manifests."""
    b_dir = backup_dir or BACKUP_DIR
    if not b_dir.exists():
        return []
    items = []
    for m_file in sorted(b_dir.glob("*.manifest.json"), reverse=True):
        items.append(json.loads(m_file.read_text(encoding="utf-8")))
    return items
