# SecureAgent — Zero-Trust Security Edition

**Course:** Computer System Security (Project One)  
**Department:** Software Engineering, Addis Ababa Science and Technology University (AASTU)  
**Author:** Robel Ermiyas (`ETS1152/15`)

---

## Quick Start & Live Demo

```bash
# 1. Start the secure server
python3 src/server.py
# Open http://127.0.0.1:8443/login.html

# 2. Run the automated security verification suite
python3 -m unittest discover -s tests -v
```

### Demo Accounts
| Role | User ID | Password | Capabilities |
| --- | --- | --- | --- |
| `student` | `ETS1152/15` | `StudentPass#2026` | View services, submit student requests, enroll MFA, request role change |
| `faculty` | `FAC001` | `FacultyPass#2026` | Submit faculty grade revision requests |
| `security_admin` | `SEC001` | `SecAdminPass#2026` | Approve role changes (SoD-enforced), verify audit chain, view alerts, create/restore encrypted backups |

---

## Requirement-to-Implementation Matrix

| Spec Section | Requirement | Implementation | Verification |
| --- | --- | --- | --- |
| **1.1 RBAC** | Least-privilege roles, dynamic role change, Separation of Duties, audit trail | `src/db.py` (`ROLE_PERMISSIONS`), `src/server.py` (`/api/roles/request`, `/api/roles/review`) | `test_separation_of_duties_blocks_self_approval`, `test_rbac_blocks_unauthorized_service` |
| **1.2 Registration** | Minimal fields, email verification token, CAPTCHA | `src/server.py` (`/api/captcha`, `/api/register`, `/api/verify-email`), `frontend/register.html` | `test_registration_requires_captcha_and_verification` |
| **1.3 Password Auth** | 12+ char policy, breached list check, salted `scrypt`, 5-attempt lockout, rate limiting | `src/security_core.py` (`validate_password_policy`, `hash_password`, `RateLimiter`), `src/server.py` (`/api/login`) | `test_password_policy_and_scrypt_hashing`, `test_brute_force_lockout_and_alert` |
| **1.4 Tokens & Sessions** | Signed tokens, `HttpOnly` + `SameSite=Strict` cookies, token revocation, CSRF check | `src/security_core.py` (`create_signed_token`), `src/server.py` (`_authenticate_request`, `/api/logout`) | `test_csrf_protection_and_token_revocation` |
| **1.5 MFA** | TOTP (RFC 6238) + single-use SHA-256 hashed backup codes | `src/security_core.py` (`compute_totp`, `verify_totp`, `generate_backup_codes`), `src/server.py` (`/api/mfa/*`) | `test_totp_mfa_and_backup_code_flow` |
| **2. Audit Trails & Alerts** | User/system logs, SHA-256 hash chain, tampering detection, automated alerts | `src/audit_log.py` (`log_event`, `verify_audit_chain`, `create_alert`) | `test_tamper_evident_audit_log_detects_modification` |
| **3. Data Backups** | Compressed + authenticated-encrypted backups, 3-2-1 offsite copy, SHA-256 restore test | `src/backup_manager.py` (`create_encrypted_backup`, `verify_and_restore_backup`) | `test_encrypted_backup_and_restore_verification` |
| **4. App & Data Security** | Parameterized SQLite, XSS escaping, generic errors, HSTS/CSP/X-Frame headers, classification, PII masking | `src/config.py` (`SECURITY_HEADERS`), `src/security_core.py` (`sanitize_text`, `mask_email`), `src/db.py` | `test_security_headers_and_xss_sanitization` |
| **5–8. Dev, IR/BC, Governance** | Automated security tests, IR & BC/DR runbook (RPO/RTO), Risk Register | `tests/test_security_controls.py`, `docs/INCIDENT_RESPONSE_AND_BC.md`, `docs/RISK_REGISTER.md` | Full `unittest` suite |
