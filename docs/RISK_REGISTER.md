# Security Risk Register

| Risk ID | Threat / Vulnerability | Likelihood | Impact | Mitigation Control |
| --- | --- | --- | --- | --- |
| R-01 | Brute-force credential stuffing | High | High | 12+ char policy, `scrypt` KDF, 5-attempt lockout, per-IP rate limiting, MFA |
| R-02 | Privilege escalation / self-approval | Medium | Critical | RBAC least-privilege + backend Separation of Duties check (`requested_by != reviewed_by`) |
| R-03 | Cross-Site Scripting (XSS) / CSRF | Medium | High | Strict CSP (`script-src 'self'`), `html.escape`, `textContent`, `SameSite=Strict` + `X-CSRF-Token` |
| R-04 | Audit log tampering | Low | Critical | Append-only SHA-256 hash-chained log + `/api/audit/verify` integrity check |
| R-05 | Ransomware / data loss | Medium | Critical | Compressed AEAD-encrypted backups + offsite copy + SHA-256 restore verification |
