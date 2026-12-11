"""Comprehensive automated security test suite for SecureAgent Security Edition."""

import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from http.server import ThreadingHTTPServer
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import audit_log
import backup_manager
import config
import db
import security_core
import server


class TestSecurityControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.TemporaryDirectory()
        tmp = Path(cls.tmp_dir.name)
        config.DB_PATH = tmp / "test_secureagent.db"
        db.DB_PATH = config.DB_PATH
        config.BACKUP_DIR = tmp / "backups"
        config.OFFSITE_BACKUP_DIR = tmp / "backups_offsite"
        backup_manager.DB_PATH = config.DB_PATH
        backup_manager.BACKUP_DIR = config.BACKUP_DIR
        backup_manager.OFFSITE_BACKUP_DIR = config.OFFSITE_BACKUP_DIR

        db.init_db(config.DB_PATH)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.SecureAgentSecurityHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp_dir.cleanup()

    def _new_client(self):
        jar = CookieJar()
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(jar),
        )

    def _req(self, opener, method: str, path: str, body=None, headers=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=hdrs, method=method)
        try:
            with opener.open(req) as resp:
                return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), json.loads(e.read().decode("utf-8"))

    def test_01_password_policy_and_scrypt_hashing(self) -> None:
        ok, _ = security_core.validate_password_policy("short")
        self.assertFalse(ok)
        ok, _ = security_core.validate_password_policy("Password123!")  # breached list
        self.assertFalse(ok)
        ok, _ = security_core.validate_password_policy("StrongSec#2026!")
        self.assertTrue(ok)
        h = security_core.hash_password("StrongSec#2026!")
        self.assertTrue(h.startswith("scrypt$"))
        self.assertTrue(security_core.verify_password("StrongSec#2026!", h))
        self.assertFalse(security_core.verify_password("WrongPass#2026!", h))

    def test_02_security_headers_and_xss_sanitization(self) -> None:
        opener = self._new_client()
        status, hdrs, _ = self._req(opener, "GET", "/api/security/headers")
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("default-src 'self'", hdrs.get("Content-Security-Policy", ""))
        self.assertNotIn("<script>", security_core.sanitize_text("<script>alert(1)</script>"))

    def test_03_registration_captcha_and_verification(self) -> None:
        opener = self._new_client()
        _, _, cap = self._req(opener, "GET", "/api/captcha")
        a, b = [int(x) for x in cap["question"].replace("What is ", "").replace("?", "").split("+")]
        status, _, data = self._req(opener, "POST", "/api/register", {
            "user_id": "ETS9999/15",
            "name": "Test Student",
            "email": "teststudent@aastu.edu.et",
            "password": "ValidUserPass#2026",
            "captcha_id": cap["captcha_id"],
            "captcha_answer": str(a + b),
        })
        self.assertEqual(status, 201)
        st2, _, _ = self._req(opener, "POST", "/api/verify-email", {"verification_token": data["verification_token"]})
        self.assertEqual(st2, 200)

    def test_04_csrf_protection_rbac_and_token_revocation(self) -> None:
        opener = self._new_client()
        st, _, login_data = self._req(opener, "POST", "/api/login", {
            "user_id": "ETS1152/15",
            "password": "StudentPass#2026",
        })
        self.assertEqual(st, 200)
        csrf = login_data["csrf_token"]

        # Missing CSRF blocked
        st_no_csrf, _, _ = self._req(opener, "POST", "/api/requests", {"service_id": "SRV-001", "notes": "test"})
        self.assertEqual(st_no_csrf, 403)

        # Student allowed SRV-001 with CSRF
        st_ok, _, _ = self._req(opener, "POST", "/api/requests", {"service_id": "SRV-001", "notes": "Transcript"}, {"X-CSRF-Token": csrf})
        self.assertEqual(st_ok, 201)

        # Student blocked from faculty-only SRV-004
        st_rbac, _, _ = self._req(opener, "POST", "/api/requests", {"service_id": "SRV-004", "notes": "Hack"}, {"X-CSRF-Token": csrf})
        self.assertEqual(st_rbac, 403)

        # Logout revokes token
        st_out, _, _ = self._req(opener, "POST", "/api/logout", {}, {"X-CSRF-Token": csrf})
        self.assertEqual(st_out, 200)
        st_me, _, _ = self._req(opener, "GET", "/api/me")
        self.assertEqual(st_me, 401)

    def test_05_separation_of_duties_blocks_self_approval(self) -> None:
        admin = self._new_client()
        _, _, d = self._req(admin, "POST", "/api/login", {"user_id": "SEC001", "password": "SecAdminPass#2026"})
        csrf = d["csrf_token"]
        _, _, rc = self._req(admin, "POST", "/api/roles/request", {"requested_role": "advisor", "reason": "Test"}, {"X-CSRF-Token": csrf})
        st_self, _, err = self._req(admin, "POST", "/api/roles/review", {"id": rc["id"], "decision": "Approved"}, {"X-CSRF-Token": csrf})
        self.assertEqual(st_self, 403)
        self.assertIn("Separation of Duties", err["error"])

    def test_06_totp_mfa_flow(self) -> None:
        client = self._new_client()
        _, _, d = self._req(client, "POST", "/api/login", {"user_id": "FAC001", "password": "FacultyPass#2026"})
        csrf = d["csrf_token"]
        _, _, enroll = self._req(client, "POST", "/api/mfa/enroll", {}, {"X-CSRF-Token": csrf})
        code = security_core.compute_totp(enroll["secret"])
        st_en, _, _ = self._req(client, "POST", "/api/mfa/enable", {"code": code}, {"X-CSRF-Token": csrf})
        self.assertEqual(st_en, 200)

        # Re-login requires MFA
        client2 = self._new_client()
        _, _, step1 = self._req(client2, "POST", "/api/login", {"user_id": "FAC001", "password": "FacultyPass#2026"})
        self.assertTrue(step1.get("mfa_required"))
        st_mfa, _, _ = self._req(client2, "POST", "/api/login", {"user_id": "FAC001", "password": "FacultyPass#2026", "mfa_code": code})
        self.assertEqual(st_mfa, 200)

    def test_07_brute_force_lockout_and_audit_chain_and_backup(self) -> None:
        attacker = self._new_client()
        for _ in range(5):
            st, _, _ = self._req(attacker, "POST", "/api/login", {"user_id": "ETS9999/15", "password": "WrongPassword!99"})
        self.assertEqual(st, 423)

        # Verify audit chain valid
        valid, total, _ = audit_log.verify_audit_chain(config.DB_PATH)
        self.assertTrue(valid)
        self.assertGreater(total, 0)

        # Create encrypted backup and test restore
        manifest = backup_manager.create_encrypted_backup("SEC001", "127.0.0.1", config.DB_PATH, config.BACKUP_DIR, config.OFFSITE_BACKUP_DIR)
        ok_res, msg = backup_manager.verify_and_restore_backup(manifest["filename"], "SEC001", "127.0.0.1", config.DB_PATH, config.BACKUP_DIR)
        self.assertTrue(ok_res, msg)


if __name__ == "__main__":
    unittest.main()
