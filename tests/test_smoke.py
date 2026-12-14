import os
import tempfile
import unittest
import shutil
import re
import subprocess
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
    "PUBLIC_BASE_URL": "https://gamezone-ozva.onrender.com",
    "GOOGLE_SITE_VERIFICATION": "ci-google-verification-token",
})

import app


class GameZoneSmokeTests(unittest.TestCase):
    def setUp(self):
        # Isolate each test: no owner, users, games or reports leak between cases.
        if app.DB.exists():
            app.DB.unlink()
        shutil.rmtree(app.UPLOAD_DIR, ignore_errors=True)
        app.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        app.init_db()
        self.client = app.app.test_client()

    def test_homepage_renders(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"GAME", response.data)

    def test_registration_rejects_short_password(self):
        response = self._post("/api/register", json={
            "username": "short-password-user",
            "email": "short-password@example.test",
            "password": "123456",
        })
        self.assertEqual(response.status_code, 400, response.get_json())

    def test_google_indexing_endpoints_and_metadata(self):
        robots = self.client.get("/robots.txt")
        self.assertEqual(robots.status_code, 200)
        self.assertIn(b"Sitemap: https://gamezone-ozva.onrender.com/sitemap.xml", robots.data)
        sitemap = self.client.get("/sitemap.xml")
        self.assertEqual(sitemap.status_code, 200)
        self.assertIn(b"<loc>https://gamezone-ozva.onrender.com/</loc>", sitemap.data)
        page = self.client.get("/").get_data(as_text=True)
        self.assertIn('rel="canonical"', page)
        self.assertIn('name="description"', page)
        self.assertIn('name="google-site-verification"', page)

    def test_health_and_public_api(self):
        for path in ("/api/health", "/api/session", "/api/games", "/api/channels"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_health_reports_owner_setup_state(self):
        self.assertFalse(self.client.get("/api/health").get_json()["owner_exists"])
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "health-owner@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        self.assertTrue(self.client.get("/api/health").get_json()["owner_exists"])

    def test_language_selector_has_30_supported_languages(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        for code in ("fa", "en", "ar", "pt-BR", "th"):
            self.assertIn(f'<option value="{code}">', page)
        self.assertEqual(len(app.LANGUAGES), 30)
        self.assertIn('"pt-BR":[', page)
        self.assertIn('id="gameDetail"', page)
        self.assertIn('id="chatForm"', page)
        self.assertIn('id="siteSettings"', page)
        self.assertIn('name="identifier" type="text"', page)

    def test_inline_javascript_has_valid_syntax(self):
        page = self.client.get("/").get_data(as_text=True)
        scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
        self.assertTrue(scripts, "homepage must include its application script")
        checked = subprocess.run(
            ["node", "--check"], input=scripts[-1], text=True,
            capture_output=True, check=False,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)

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
            "password": "GameZone-user-2026!",
        })
        self.assertEqual(response.status_code, 403)

    def _csrf(self):
        return self.client.get("/api/csrf").get_json()["token"]

    def _post(self, path, **kwargs):
        kwargs.setdefault("headers", {})["X-CSRFToken"] = self._csrf()
        return self.client.post(path, **kwargs)

    def test_owner_user_management_and_audit(self):
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "owner-management@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        user = self._post("/api/register", json={
            "username": "managed-user", "email": "managed@example.test",
            "password": "GameZone-user-2026!",
        })
        self.assertEqual(user.status_code, 201, user.get_json())
        user_id = user.get_json()["user"]["id"]
        # Registration signs the new account in, so restore the Owner session
        # before exercising protected management endpoints.
        login = self._post("/api/login", json={
            "identifier": "owner-management@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(login.status_code, 200, login.get_json())
        self.assertEqual(login.get_json()["user"]["role"], "owner")
        self.assertEqual(self.client.get("/api/admin/users").status_code, 200)
        changed = self.client.patch(f"/api/admin/users/{user_id}",
            json={"status": "disabled"},
            headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(changed.status_code, 200, changed.get_json())
        self.assertEqual(self.client.get("/api/session").get_json()["user"]["role"], "owner")
        self.assertEqual(self.client.get("/api/admin/audit").status_code, 200)

    def test_chat_filter_and_comment_report_moderation(self):
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "owner-moderation@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        upload = self._post("/api/games", data={
            "title": "Moderation Test", "category": "single",
            "file": (__import__("io").BytesIO(b"moderation-test"), "moderation.zip"),
        }, content_type="multipart/form-data")
        self.assertEqual(upload.status_code, 201, upload.get_json())
        game_id = upload.get_json()["id"]
        self._post("/api/logout")
        user = self._post("/api/register", json={
            "username": "reporting-user", "email": "reporter@example.test",
            "password": "GameZone-user-2026!",
        })
        self.assertEqual(user.status_code, 201, user.get_json())
        comment = self._post(f"/api/games/{game_id}/comments",
            json={"body": "Please review this comment", "rating": 5})
        self.assertEqual(comment.status_code, 201, comment.get_json())
        comment_id = comment.get_json()["id"]
        report = self._post(f"/api/comments/{comment_id}/report",
            json={"reason": "Needs moderator review"})
        self.assertEqual(report.status_code, 201, report.get_json())
        message = self._post("/api/channels/iran/messages",
            json={"body": "Hello GameZone community"})
        self.assertEqual(message.status_code, 201, message.get_json())
        self._post("/api/logout")
        login = self._post("/api/login", json={
            "identifier": "owner-moderation@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(login.status_code, 200, login.get_json())
        reports = self.client.get("/api/admin/reports")
        self.assertEqual(reports.status_code, 200, reports.get_json())
        self.assertEqual(len(reports.get_json()["reports"]), 1)
        report_id = reports.get_json()["reports"][0]["id"]
        reviewed = self.client.patch(f"/api/admin/reports/{report_id}",
            json={"status": "reviewed"},
            headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(reviewed.status_code, 200, reviewed.get_json())

    def test_owner_cannot_be_demoted_or_disabled(self):
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "owner-protected@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        owner_id = owner.get_json()["user"]["id"]
        response = self.client.patch(f"/api/admin/users/{owner_id}",
            json={"role": "user", "status": "disabled"},
            headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(response.status_code, 403, response.get_json())
        self.assertEqual(self.client.get("/api/session").get_json()["user"]["role"], "owner")

    def test_owner_chat_word_filter_is_enforced(self):
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "owner-filter@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        changed = self.client.put("/api/settings",
            json={"badWords": "blockedphrase"},
            headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(changed.status_code, 200, changed.get_json())
        response = self._post("/api/channels/iran/messages",
            json={"body": "this contains blockedphrase"})
        self.assertEqual(response.status_code, 422, response.get_json())

    def test_csrf_token_is_available(self):
        response = self.client.get("/api/csrf")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json().get("token"))

    def test_login_accepts_username_or_email(self):
        token = self.client.get("/api/csrf").get_json()["token"]
        registration = self.client.post("/api/register", json={
            "username": "login-test-user",
            "email": "login-test@example.test",
            "password": "GameZone-user-2026!",
        }, headers={"X-CSRFToken": token})
        self.assertEqual(registration.status_code, 201, registration.get_json())
        self.client.post("/api/logout", headers={"X-CSRFToken": self.client.get("/api/csrf").get_json()["token"]})

        token = self.client.get("/api/csrf").get_json()["token"]
        login = self.client.post("/api/login", json={
            "identifier": "login-test@example.test",
            "password": "GameZone-user-2026!",
        }, headers={"X-CSRFToken": token})
        self.assertEqual(login.status_code, 200, login.get_json())
        self.assertEqual(login.get_json()["user"]["username"], "login-test-user")

    def test_exe_upload_requires_owner_review(self):
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "owner-exe@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        uploaded = self._post("/api/games", data={
            "title": "Installer Review Test", "category": "installer",
            "file": (__import__("io").BytesIO(b"fake-exe-test-data"), "setup.exe"),
        }, content_type="multipart/form-data")
        self.assertEqual(uploaded.status_code, 201, uploaded.get_json())
        self.assertEqual(uploaded.get_json()["status"], "pending")
        game_id = uploaded.get_json()["id"]
        approved = self._post(f"/api/admin/uploads/{game_id}/approve")
        self.assertEqual(approved.status_code, 200, approved.get_json())
        games = self.client.get("/api/games").get_json()["games"]
        self.assertTrue(any(g["id"] == game_id for g in games))
    def test_paid_purchases_are_explicitly_disabled(self):
        status = self.client.get("/api/integrations/status").get_json()
        self.assertFalse(status["payment"]["enabled"])
        self.assertFalse(status["payment"]["configured"])
        self.assertEqual(status["payment"]["reason"], "payments_disabled_in_this_release")
        contract = self.client.get("/api/openapi.json").get_json()
        purchase = contract["paths"]["/api/purchases"]["post"]
        self.assertEqual(purchase["responses"], {"410": {"description": "Payments disabled"}})
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "payment-disabled-owner@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        response = self._post("/api/purchases", json={})
        self.assertEqual(response.status_code, 410, response.get_json())
        self.assertEqual(response.get_json()["error"], "payments_disabled")

    def test_empty_upload_is_rejected_without_leaving_a_file(self):
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "empty-upload-owner@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        response = self._post("/api/games", data={
            "title": "Empty Upload", "category": "single",
            "file": (__import__("io").BytesIO(b""), "empty.zip"),
        }, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 400, response.get_json())
        self.assertEqual(response.get_json()["error"], "empty_file")
        self.assertEqual(list(app.UPLOAD_DIR.iterdir()), [])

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


    def test_owner_panel_settings_editor_api_keys_and_upload_approval(self):
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "owner-full-panel@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())

        # Site settings are owner-only and persist in the database.
        saved = self.client.put("/api/settings", json={
            "siteName": "GameZone Owner Test",
            "bannerText": "Published by Owner",
            "primary": "#123456",
            "secondary": "#234567",
            "accent": "#345678",
            "badWords": "blockedterm",
        }, headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(saved.status_code, 200, saved.get_json())
        self.assertEqual(self.client.get("/api/settings").get_json()["settings"]["siteName"],
                         "GameZone Owner Test")

        # Owner site editor publishes validated content for the public page.
        editor = self.client.put("/api/site-editor", json={
            "overrides": {"el-1": {"text": "Owner published text",
                                   "style": {"color": "#abcdef", "fontSize": 18}}},
            "blocks": [{"id": "owner-block-1", "type": "text",
                        "section": "home", "content": "Welcome to GameZone"}],
        }, headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(editor.status_code, 200, editor.get_json())
        public_editor = self.client.get("/api/site-editor").get_json()["editor"]
        self.assertEqual(public_editor["overrides"]["el-1"]["text"], "Owner published text")
        self.assertEqual(public_editor["blocks"][0]["content"], "Welcome to GameZone")

        # API keys are owner-only, shown once, and revocable.
        key = self._post("/api/admin/api-keys", json={"name": "Owner panel CI"})
        self.assertEqual(key.status_code, 201, key.get_json())
        raw_key = key.get_json()["api_key"]
        self.assertTrue(raw_key.startswith("gz_live_"))
        listed = self.client.get("/api/admin/api-keys").get_json()["api_keys"]
        self.assertEqual(len(listed), 1)
        self.assertNotIn(raw_key, str(listed))
        revoked = self.client.delete(f"/api/admin/api-keys/{key.get_json()['id']}",
                                     headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(revoked.status_code, 200, revoked.get_json())
        self.assertIsNotNone(self.client.get("/api/admin/api-keys").get_json()["api_keys"][0]["revoked_at"])

        # Support uploads must wait for Owner review before becoming public.
        self._post("/api/logout")
        registration = self._post("/api/register", json={
            "username": "panel-support",
            "email": "panel-support@example.test",
            "password": "GameZone-user-2026!",
        })
        self.assertEqual(registration.status_code, 201, registration.get_json())
        support_id = registration.get_json()["user"]["id"]
        self._post("/api/logout")
        login_owner = self._post("/api/login", json={
            "identifier": "owner-full-panel@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(login_owner.status_code, 200, login_owner.get_json())
        changed = self.client.patch(f"/api/admin/users/{support_id}",
            json={"role": "support"},
            headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(changed.status_code, 200, changed.get_json())
        self._post("/api/logout")
        login_support = self._post("/api/login", json={
            "identifier": "panel-support",
            "password": "GameZone-user-2026!",
        })
        self.assertEqual(login_support.status_code, 200, login_support.get_json())
        upload = self._post("/api/games", data={
            "title": "Owner Review Test", "category": "mods",
            "file": (__import__("io").BytesIO(b"owner-review-file"), "owner-review.zip"),
        }, content_type="multipart/form-data")
        self.assertEqual(upload.status_code, 201, upload.get_json())
        self.assertEqual(upload.get_json()["status"], "pending")
        game_id = upload.get_json()["id"]
        self.assertFalse(any(g["id"] == game_id for g in self.client.get("/api/games").get_json()["games"]))

        self._post("/api/logout")
        login_owner = self._post("/api/login", json={
            "identifier": "owner-full-panel@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(login_owner.status_code, 200, login_owner.get_json())
        pending = self.client.get("/api/admin/uploads").get_json()["uploads"]
        self.assertTrue(any(g["id"] == game_id for g in pending))
        approved = self._post(f"/api/admin/uploads/{game_id}/approve")
        self.assertEqual(approved.status_code, 200, approved.get_json())
        self.assertTrue(any(g["id"] == game_id for g in self.client.get("/api/games").get_json()["games"]))
        download = self.client.get(f"/api/download/{game_id}")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.data, b"owner-review-file")


    def test_owner_manages_private_channels_images_and_members(self):
        owner = self._post("/api/setup-owner", json={
            "code": os.environ["OWNER_SETUP_CODE"],
            "email": "channel-owner@example.test",
            "password": "ci-owner-password-12345",
        })
        self.assertEqual(owner.status_code, 201, owner.get_json())
        created = self._post("/api/admin/channels", data={
            "name": "Private Test Room", "language": "fa", "country": "IR",
            "is_public": "0",
            "image": (__import__("io").BytesIO(b"channel-image"), "room.png"),
        }, content_type="multipart/form-data")
        self.assertEqual(created.status_code, 201, created.get_json())
        channel_id = created.get_json()["id"]
        slug = created.get_json()["slug"]
        channel = next(x for x in self.client.get("/api/admin/channels").get_json()["channels"] if x["name"] == "Private Test Room")
        self.assertEqual(channel["name"], "Private Test Room")
        self.assertEqual(channel["member_count"], 1)
        image_name = channel["image_file"]
        self.assertEqual(self.client.get("/api/channel-media/" + image_name).data, b"channel-image")

        registration = self._post("/api/register", json={
            "username": "channel-member", "email": "channel-member@example.test",
            "password": "GameZone-user-2026!",
        })
        self.assertEqual(registration.status_code, 201, registration.get_json())
        self.assertEqual(self.client.get("/api/channels/" + slug + "/messages").status_code, 403)
        self._post("/api/logout")
        self._post("/api/login", json={
            "identifier": "channel-owner@example.test",
            "password": "ci-owner-password-12345",
        })
        added = self._post(f"/api/admin/channels/{channel_id}/members",
                           json={"username": "channel-member"})
        self.assertEqual(added.status_code, 201, added.get_json())
        self._post("/api/logout")
        self._post("/api/login", json={
            "identifier": "channel-member", "password": "GameZone-user-2026!",
        })
        self.assertTrue(any(x["slug"] == slug for x in self.client.get("/api/channels").get_json()["channels"]))
        message = self._post(f"/api/channels/{slug}/messages", json={"body": "Hello private room"})
        self.assertEqual(message.status_code, 201, message.get_json())
        self._post("/api/logout")
        self._post("/api/login", json={
            "identifier": "channel-owner@example.test",
            "password": "ci-owner-password-12345",
        })
        removed = self.client.delete(f"/api/admin/channels/{channel_id}/members/{registration.get_json()['user']['id']}",
                                     headers={"X-CSRFToken": self._csrf()})
        self.assertEqual(removed.status_code, 200, removed.get_json())
        self._post("/api/logout")
        self._post("/api/login", json={
            "identifier": "channel-member", "password": "GameZone-user-2026!",
        })
        self.assertEqual(self.client.get("/api/channels/" + slug + "/messages").status_code, 403)



if __name__ == "__main__":
    unittest.main(verbosity=2)
