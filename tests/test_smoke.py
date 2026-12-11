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


if __name__ == "__main__":
    unittest.main(verbosity=2)
