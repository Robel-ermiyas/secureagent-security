# Incident Response & Business Continuity Runbook

## 1. Recovery Objectives
- **RPO (Recovery Point Objective):** 60 minutes (hourly automated encrypted backups).
- **RTO (Recovery Time Objective):** 15 minutes (verified restore via `backup_manager.py`).
- **Backup Strategy:** 3-2-1 rule (live SQLite DB + local encrypted `.enc` + offsite `backups_offsite/`).

## 2. Incident Response Workflow
1. **Detection:** Automated alerts (`BRUTE_FORCE_LOCKOUT`, `SOD_VIOLATION`, `RBAC_VIOLATION`) appear in `/api/alerts`.
2. **Containment:** Revoke compromised session tokens (`/api/logout` / `revoked_tokens`), lock affected accounts.
3. **Eradication & Recovery:** Verify audit log integrity (`/api/audit/verify`); if tampering or corruption is detected, restore from latest verified `.enc` backup.
4. **Post-Incident Review:** Document root cause and update `docs/RISK_REGISTER.md`.
