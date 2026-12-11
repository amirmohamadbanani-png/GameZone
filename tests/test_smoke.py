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

    def test_csrf_token_is_available(self):
        response = self.client.get("/api/csrf")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json().get("token"))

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
