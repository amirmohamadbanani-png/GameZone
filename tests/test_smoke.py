import os
import tempfile
import unittest
from pathlib import Path

TEST_HOME = tempfile.mkdtemp(prefix="gamezone-ci-")
os.environ.update({
    "APP_ENV": "development",
    "DATA_DIR": str(Path(TEST_HOME) / "data"),
    "DATABASE_PATH": str(Path(TEST_HOME) / "data" / "test.sqlite3"),
    "SECRET_KEY": "ci-secret-key-" * 4,
    "OWNER_SETUP_CODE": "ci-owner-setup-code-" * 2,
    "ROLE_CODE_ADMIN": "ci-admin-role-code-" * 2,
    "ROLE_CODE_SUPPORT": "ci-support-role-code-" * 2,
    "COOKIE_SECURE": "0",
    "REQUIRE_EMAIL_VERIFICATION": "0",
})

import app


class GameZoneSmokeTests(unittest.TestCase):
    def setUp(self):
        self.client = app.app.test_client()

    def test_homepage_renders(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"GAME", response.data)

    def test_health_and_public_api(self):
        for path in ("/api/health", "/api/session", "/api/games", "/api/channels"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_language_selector_has_30_supported_languages(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        for code in ("fa", "en", "ar", "pt-BR", "th"):
            self.assertIn(f'<option value="{code}">', page)
        self.assertEqual(len(app.LANGUAGES), 30)
        self.assertIn('pt-BR:[', page)

    def test_admin_routes_require_authentication(self):
        for path in ("/api/admin/users", "/api/admin/uploads",
                     "/api/admin/reports", "/api/admin/audit"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 401)

    def test_write_requests_require_csrf(self):
        response = self.client.post("/api/register", json={
            "username": "csrf-user",
            "email": "csrf-user@example.test",
            "password": "123456",
        })
        self.assertEqual(response.status_code, 403)

    def test_csrf_token_is_available(self):
        response = self.client.get("/api/csrf")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json().get("token"))

    def test_login_accepts_username_or_email(self):
        token = self.client.get("/api/csrf").get_json()["token"]
        registration = self.client.post("/api/register", json={
            "username": "login-test-user",
            "email": "login-test@example.test",
            "password": "123456",
        }, headers={"X-CSRFToken": token})
        self.assertEqual(registration.status_code, 201, registration.get_json())
        self.client.post("/api/logout", headers={"X-CSRFToken": self.client.get("/api/csrf").get_json()["token"]})

        token = self.client.get("/api/csrf").get_json()["token"]
        login = self.client.post("/api/login", json={
            "identifier": "login-test@example.test",
            "password": "123456",
        }, headers={"X-CSRFToken": token})
        self.assertEqual(login.status_code, 200, login.get_json())
        self.assertEqual(login.get_json()["user"]["username"], "login-test-user")

    def test_upload_and_free_download_round_trip(self):
        token = self.client.get("/api/csrf").get_json()["token"]
        headers = {"X-CSRFToken": token}
        setup = self.client.post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "owner@example.test",
            "password": "ci-owner-password-12345",
        }, headers=headers)
        self.assertEqual(setup.status_code, 201, setup.get_json())

        token = self.client.get("/api/csrf").get_json()["token"]
        upload = self.client.post("/api/games", data={
            "title": "CI Test Game",
            "category": "single",
            "description": "Automated upload/download test",
            "price_irr": "999999",
            "file": ( __import__("io").BytesIO(b"gamezone-ci-file-content"), "ci-test.zip"),
        }, headers={"X-CSRFToken": token}, content_type="multipart/form-data")
        self.assertEqual(upload.status_code, 201, upload.get_json())
        game_id = upload.get_json()["id"]

        listing = self.client.get("/api/games").get_json()["games"]
        self.assertTrue(any(g["id"] == game_id and g["price_irr"] == 0 for g in listing))

        download = self.client.get(f"/api/download/{game_id}")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.data, b"gamezone-ci-file-content")


if __name__ == "__main__":
    unittest.main(verbosity=2)
