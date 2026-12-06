"""End-to-end WSGI tests for AgribizNetwork HTML clone with YAML Sign Up & Login."""

from __future__ import annotations

import http.cookies
import io
import json
from pathlib import Path
import tempfile
import unittest
import urllib.parse

from app import (
    BASE_DIR,
    create_app,
    dump_yaml_fallback,
    dump_yaml_text,
    load_yaml_fallback,
    load_yaml_text,
)


class AgribizAuthTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        tmp = Path(self.tmp_dir.name)
        self.users_file = tmp / "users.yml"
        self.secret_file = tmp / "secret.txt"
        self.cfg_file = tmp / "config.yml"

        cfg = {
            "app": {"host": "127.0.0.1", "port": 5000},
            "storage": {
                "users_file": str(self.users_file),
                "template_file": str(BASE_DIR / "templates" / "index_raw.html"),
                "secret_file": str(self.secret_file),
            },
            "auth": {
                "session_cookie": "agribiz_session",
                "session_ttl_seconds": 3600,
                "min_password_length": 6,
                "pbkdf2_iterations": 10000,
            },
        }
        self.cfg_file.write_text(dump_yaml_text(cfg), encoding="utf-8")
        self.app = create_app(self.cfg_file)
        self.cookie_jar: dict[str, str] = {}

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _call(
        self,
        path: str,
        *,
        method: str = "GET",
        json_body: dict | None = None,
        form_body: dict | None = None,
        follow_redirects: bool = True,
    ) -> tuple[int, dict[str, str], str]:
        body_bytes = b""
        content_type = ""
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            content_type = "application/json"
        elif form_body is not None:
            body_bytes = urllib.parse.urlencode(form_body).encode("utf-8")
            content_type = "application/x-www-form-urlencoded"

        parsed = urllib.parse.urlsplit(path)
        environ: dict[str, object] = {
            "REQUEST_METHOD": method,
            "PATH_INFO": parsed.path,
            "QUERY_STRING": parsed.query,
            "SERVER_NAME": "127.0.0.1",
            "SERVER_PORT": "5000",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(body_bytes),
            "wsgi.errors": io.StringIO(),
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "CONTENT_LENGTH": str(len(body_bytes)),
        }
        if content_type:
            environ["CONTENT_TYPE"] = content_type
        if self.cookie_jar:
            environ["HTTP_COOKIE"] = "; ".join(
                f"{k}={v}" for k, v in self.cookie_jar.items()
            )

        captured: dict[str, object] = {}

        def start_response(status: str, headers: list[tuple[str, str]], exc_info=None):
            captured["status"] = int(status.split(" ", 1)[0])
            captured["headers"] = headers

        chunks = b"".join(self.app(environ, start_response))
        status_code = int(captured["status"])
        headers_list: list[tuple[str, str]] = captured["headers"]  # type: ignore[assignment]
        headers_dict: dict[str, str] = {}
        for k, v in headers_list:
            lk = k.lower()
            headers_dict[lk] = v
            if lk == "set-cookie":
                c = http.cookies.SimpleCookie()
                c.load(v)
                for name, morsel in c.items():
                    if morsel["max-age"] == "0" or morsel.value == "":
                        self.cookie_jar.pop(name, None)
                    else:
                        self.cookie_jar[name] = morsel.value

        text = chunks.decode("utf-8")
        if follow_redirects and status_code in (301, 302, 303) and "location" in headers_dict:
            loc = urllib.parse.urlsplit(headers_dict["location"])
            next_path = loc.path + (f"?{loc.query}" if loc.query else "")
            return self._call(next_path, method="GET", follow_redirects=True)
        return status_code, headers_dict, text

    def test_yaml_fallback_roundtrip(self) -> None:
        sample = {
            "app": {"name": "Portal: Test", "port": 5000},
            "users": [
                {
                    "id": "abc",
                    "full_name": 'Budi "Agri" #1',
                    "username": "budi",
                    "email": "budi@example.com",
                    "password_hash": "pbkdf2_sha256$10$aa$bb",
                }
            ],
        }
        dumped = dump_yaml_fallback(sample)
        parsed = load_yaml_fallback(dumped)
        self.assertEqual(parsed, sample)

    def test_homepage_contains_cloned_content_and_auth_controls(self) -> None:
        status, _, body = self._call("/")
        self.assertEqual(status, 200)
        self.assertIn("AGRIBIZNETWORK", body)
        self.assertIn("agOpenAuth('signup')", body)
        self.assertIn("agOpenAuth('login')", body)
        self.assertIn("Prospek dan Peluang Saham PT Japfa Comfeed Indonesia", body)

    def test_portal_has_six_menus_and_signup(self) -> None:
        status, _, body = self._call("/portal")
        self.assertEqual(status, 200)
        for label in (
            "1. Home",
            "2. Agribisnis",
            "3. Budidaya",
            "4. Ekonomi Bisnis",
            "5. Berita Sekilas",
            "6. Inspirasi",
        ):
            self.assertIn(label, body)
        self.assertIn("Daftar Akun (Sign Up)", body)
        self.assertIn("openAuthModal('signup')", body)
        self.assertIn('id="loggedInCard"', body)
        self.assertIn('id="heroLoginBtn"', body)
        self.assertIn('id="articleSearch"', body)
        self.assertIn('id="articleModal"', body)
        self.assertIn('id="pwMeterBar"', body)

    def test_signup_saves_to_yaml_and_supports_login_and_logout(self) -> None:
        status, _, raw = self._call(
            "/api/signup",
            method="POST",
            json_body={
                "full_name": "Budi Santoso",
                "username": "budi_agri",
                "email": "Budi@Example.com",
                "password": "secret123",
                "confirm_password": "secret123",
            },
        )
        self.assertEqual(status, 201)
        payload = json.loads(raw)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["user"]["username"], "budi_agri")

        # Verify persistent YAML file exists, contains user, and hashes password.
        saved = load_yaml_text(self.users_file.read_text(encoding="utf-8"))
        self.assertEqual(len(saved["users"]), 1)
        stored_user = saved["users"][0]
        self.assertEqual(stored_user["email"], "budi@example.com")
        self.assertTrue(stored_user["password_hash"].startswith("pbkdf2_sha256$"))
        self.assertNotIn("secret123", stored_user["password_hash"])

        # Authenticated session works on /api/me and /dashboard.
        me_status, _, me_raw = self._call("/api/me")
        self.assertEqual(me_status, 200)
        self.assertEqual(json.loads(me_raw)["user"]["username"], "budi_agri")

        dash_status, _, dash_html = self._call("/dashboard")
        self.assertEqual(dash_status, 200)
        self.assertIn("Budi Santoso", dash_html)

        # Duplicate username/email is rejected.
        dup_status, _, dup_raw = self._call(
            "/api/signup",
            method="POST",
            json_body={
                "full_name": "Other User",
                "username": "BUDI_AGRI",
                "email": "other@example.com",
                "password": "secret123",
                "confirm_password": "secret123",
            },
        )
        self.assertEqual(dup_status, 400)
        self.assertFalse(json.loads(dup_raw)["ok"])

        # Logout clears session.
        self._call("/logout", method="POST")
        me_after_status, _, _ = self._call("/api/me")
        self.assertEqual(me_after_status, 401)

        # Wrong password fails.
        bad_status, _, _ = self._call(
            "/api/login",
            method="POST",
            json_body={"identifier": "budi_agri", "password": "wrongpassword"},
        )
        self.assertEqual(bad_status, 401)

        # Login with email succeeds.
        ok_status, _, ok_raw = self._call(
            "/api/login",
            method="POST",
            json_body={"identifier": "budi@example.com", "password": "secret123"},
        )
        self.assertEqual(ok_status, 200)
        self.assertEqual(json.loads(ok_raw)["user"]["username"], "budi_agri")

    def test_persistence_across_app_restart_and_xss_escaping(self) -> None:
        status, _, dash_html = self._call(
            "/signup",
            method="POST",
            form_body={
                "full_name": "<script>alert(1)</script>",
                "username": "sari01",
                "email": "sari@example.com",
                "password": "password99",
                "confirm_password": "password99",
            },
        )
        self.assertEqual(status, 200)
        self.assertNotIn("<script>alert(1)</script>", dash_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", dash_html)

        # Recreate app from the same config/YAML files and verify session still works.
        self.app = create_app(self.cfg_file)
        dash_status, _, restarted_html = self._call("/dashboard")
        self.assertEqual(dash_status, 200)
        self.assertIn("@sari01", restarted_html)


if __name__ == "__main__":
    unittest.main()
