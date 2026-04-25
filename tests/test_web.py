from __future__ import annotations

import hashlib
from io import BytesIO
import tempfile
import unittest
from pathlib import Path

from password_shield.web import SESSION_STORE, create_app


class PasswordShieldWebTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.vault_path = Path(self.temp_dir.name) / "vault.json"
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["VAULT_PATH"] = self.vault_path
        self.app.config["ENTRIES_PER_PAGE"] = 2
        self.app.config["AUTO_LOCK_SECONDS"] = 300
        self.app.config["PASSWORD_BREACH_FETCHER"] = lambda prefix, timeout: ""
        self.client = self.app.test_client()
        SESSION_STORE.clear()

    def tearDown(self) -> None:
        SESSION_STORE.clear()
        self.temp_dir.cleanup()

    def test_setup_unlock_and_add_entry_flow(self) -> None:
        response = self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Vault created. You are now signed in.", response.data)

        response = self.client.post(
            "/entries/new",
            data={
                "service": "GitHub",
                "username": "user@example.com",
                "password": "SecretPass123!",
                "category": "Work",
                "tags_input": "code, important",
                "favorite": "on",
                "length": "20",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Entry saved.", response.data)
        self.assertIn(b"GitHub", response.data)
        self.assertIn(b"Pinned", response.data)

        response = self.client.get("/entries/GitHub?reveal=1")
        self.assertIn(b"SecretPass123!", response.data)
        self.assertIn(b"Work", response.data)
        self.assertIn(b"important", response.data)
        self.assertIn(b"Password health", response.data)

    def test_unlock_rejects_wrong_master_password(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.client.get("/logout", follow_redirects=True)

        response = self.client.post(
            "/unlock",
            data={"master_password": "wrong-password"},
            follow_redirects=True,
        )
        self.assertIn(b"Master password is incorrect.", response.data)

    def test_generated_password_flow_shows_message(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )

        response = self.client.post(
            "/entries/new",
            data={
                "service": "Gmail",
                "username": "mail@example.com",
                "password": "",
                "length": "24",
                "generate_password": "on",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Generated password:", response.data)

    def test_dashboard_search_filters_entries(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "GitHub",
                "username": "code@example.com",
                "password": "SecretPass123!",
                "category": "Work",
                "tags_input": "dev, source",
                "length": "20",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "Gmail",
                "username": "mail@example.com",
                "password": "AnotherSecret123!",
                "category": "Personal",
                "tags_input": "mail, inbox",
                "length": "20",
            },
            follow_redirects=True,
        )

        response = self.client.get("/dashboard?q=mail")
        self.assertIn(b"Gmail", response.data)
        self.assertNotIn(b"GitHub", response.data)
        response = self.client.get("/dashboard?q=source")
        self.assertIn(b"GitHub", response.data)
        self.assertNotIn(b"Gmail", response.data)

    def test_export_and_import_backup_flow(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "GitHub",
                "username": "code@example.com",
                "password": "SecretPass123!",
                "category": "Work",
                "tags_input": "backup",
                "length": "20",
            },
            follow_redirects=True,
        )

        export_response = self.client.get("/export")
        self.assertEqual(export_response.status_code, 200)
        self.assertEqual(export_response.mimetype, "application/json")

        self.client.post(
            "/entries/GitHub/delete",
            follow_redirects=True,
        )

        import_response = self.client.post(
            "/import",
            data={
                "backup_file": (BytesIO(export_response.data), "backup.json"),
                "import_password": "MasterPass123!",
                "import_mode": "merge",
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Imported 1 entries.", import_response.data)
        self.assertIn(b"GitHub", import_response.data)

    def test_csv_import_flow(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )

        csv_bytes = (
            b"service,username,password,category,tags,favorite\n"
            b"Slack,team@example.com,Secret123!,Work,\"chat, team\",true\n"
        )

        response = self.client.post(
            "/import-csv",
            data={
                "csv_file": (BytesIO(csv_bytes), "entries.csv"),
                "csv_mode": "merge",
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertIn(b"CSV imported 1 entries.", response.data)
        self.assertIn(b"Slack", response.data)
        self.assertIn(b"Pinned", response.data)

    def test_breach_warning_flow_marks_password(self) -> None:
        breached_password = "SecretPass123!"
        sha1_hash = hashlib.sha1(breached_password.encode("utf-8")).hexdigest().upper()
        breached_prefix = sha1_hash[:5]
        breached_suffix = sha1_hash[5:]
        self.app.config["PASSWORD_BREACH_FETCHER"] = (
            lambda prefix, timeout: f"{breached_suffix}:42\n" if prefix == breached_prefix else ""
        )

        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )

        response = self.client.post(
            "/entries/new",
            data={
                "service": "Adobe",
                "username": "breach@example.com",
                "password": breached_password,
                "length": "20",
            },
            follow_redirects=True,
        )
        self.assertIn(b"appears in breach data 42 time(s)", response.data)
        self.assertIn(b"Breach match", response.data)

    def test_entry_detail_contains_copy_buttons(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "GitHub",
                "username": "code@example.com",
                "password": "SecretPass123!",
                "category": "Work",
                "tags_input": "copy, test",
                "length": "20",
            },
            follow_redirects=True,
        )

        response = self.client.get("/entries/GitHub?reveal=1")
        self.assertIn(b'data-copy-text="SecretPass123!"', response.data)
        self.assertIn(b'data-copy-text="code@example.com"', response.data)

    def test_totp_and_attachment_flow(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "GitHub",
                "username": "code@example.com",
                "password": "SecretPass123!",
                "totp_secret": "JBSWY3DPEHPK3PXP",
                "length": "20",
            },
            follow_redirects=True,
        )

        upload_response = self.client.post(
            "/entries/GitHub/attachments",
            data={"attachment_file": (BytesIO(b"vault doc"), "notes.txt")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Attachment uploaded.", upload_response.data)
        self.assertIn(b"One-time code", upload_response.data)
        self.assertIn(b"notes.txt", upload_response.data)

        export_response = self.client.get("/autofill/export")
        self.assertEqual(export_response.status_code, 200)
        self.assertIn(b'"totp_secret": "JBSWY3DPEHPK3PXP"', export_response.data)

        api_response = self.client.get("/api/entries/GitHub/autofill")
        self.assertEqual(api_response.status_code, 200)
        self.assertIn("totp_code", api_response.get_json())

    def test_local_api_lists_entries(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "GitHub",
                "username": "code@example.com",
                "password": "SecretPass123!",
                "length": "20",
            },
            follow_redirects=True,
        )

        response = self.client.get("/api/entries")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["items"][0]["service"], "GitHub")

    def test_dashboard_sort_and_pagination_controls(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )

        for service, username, category in [
            ("Slack", "team@example.com", "Work"),
            ("Bank", "money@example.com", "Finance"),
            ("Amazon", "shop@example.com", "Personal"),
        ]:
            self.client.post(
                "/entries/new",
                data={
                    "service": service,
                    "username": username,
                    "password": "SecretPass123!",
                    "category": category,
                    "tags_input": "",
                    "length": "20",
                },
                follow_redirects=True,
            )

        first_page = self.client.get("/dashboard?sort=service-asc&page=1")
        self.assertIn(b"Amazon", first_page.data)
        self.assertIn(b"Bank", first_page.data)
        self.assertNotIn(b"Slack", first_page.data)
        self.assertIn(b"Page 1 of 2", first_page.data)

        second_page = self.client.get("/dashboard?sort=service-asc&page=2")
        self.assertIn(b"Slack", second_page.data)
        self.assertNotIn(b"Amazon", second_page.data)

    def test_pinned_entry_stays_at_top_of_dashboard(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )

        self.client.post(
            "/entries/new",
            data={
                "service": "Zebra",
                "username": "z@example.com",
                "password": "SecretPass123!",
                "favorite": "on",
                "length": "20",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "Amazon",
                "username": "a@example.com",
                "password": "SecretPass123!",
                "length": "20",
            },
            follow_redirects=True,
        )

        response = self.client.get("/dashboard?sort=service-asc")
        self.assertLess(response.data.find(b"Zebra"), response.data.find(b"Amazon"))

    def test_toggle_favorite_flow(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "GitHub",
                "username": "code@example.com",
                "password": "SecretPass123!",
                "length": "20",
            },
            follow_redirects=True,
        )

        response = self.client.post(
            "/entries/GitHub/favorite",
            data={"next": "/dashboard"},
            follow_redirects=True,
        )
        self.assertIn(b"pinned to the top", response.data)
        self.assertIn(b"Pinned", response.data)

    def test_bulk_delete_flow(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        for service in ["GitHub", "Gmail", "Slack"]:
            self.client.post(
                "/entries/new",
                data={
                    "service": service,
                    "username": "user@example.com",
                    "password": "SecretPass123!",
                    "length": "20",
                },
                follow_redirects=True,
            )

        response = self.client.post(
            "/entries/bulk-delete",
            data={"services": ["GitHub", "Slack"], "next": "/dashboard"},
            follow_redirects=True,
        )
        self.assertIn(b"Deleted 2 selected entries.", response.data)
        self.assertIn(b"Gmail", response.data)
        self.assertNotIn(b"GitHub", response.data)
        self.assertNotIn(b"Slack", response.data)

    def test_change_master_password_flow(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )

        response = self.client.post(
            "/security/change-password",
            data={
                "current_password": "MasterPass123!",
                "new_password": "NewMasterPass456!",
                "confirm_password": "NewMasterPass456!",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Master password updated.", response.data)

        self.client.get("/logout", follow_redirects=True)

        bad_unlock = self.client.post(
            "/unlock",
            data={"master_password": "MasterPass123!"},
            follow_redirects=True,
        )
        self.assertIn(b"Master password is incorrect.", bad_unlock.data)

        good_unlock = self.client.post(
            "/unlock",
            data={"master_password": "NewMasterPass456!"},
            follow_redirects=True,
        )
        self.assertIn(b"Vault unlocked.", good_unlock.data)

    def test_note_history_and_audit_render_on_entry_detail(self) -> None:
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/new",
            data={
                "service": "Notion",
                "username": "writer@example.com",
                "password": "SecretPass123!",
                "note": "First note",
                "length": "20",
            },
            follow_redirects=True,
        )
        self.client.post(
            "/entries/Notion/edit",
            data={
                "service": "Notion",
                "username": "writer@example.com",
                "password": "",
                "note": "Second note",
                "category": "",
                "tags_input": "",
                "length": "20",
            },
            follow_redirects=True,
        )

        response = self.client.get("/entries/Notion")
        self.assertIn(b"Previous note versions", response.data)
        self.assertIn(b"First note", response.data)
        self.assertIn(b"Recent entry activity", response.data)

    def test_auto_lock_after_inactivity(self) -> None:
        self.app.config["AUTO_LOCK_SECONDS"] = 1
        self.client.post(
            "/setup",
            data={
                "master_password": "MasterPass123!",
                "confirm_password": "MasterPass123!",
            },
            follow_redirects=True,
        )

        with self.client.session_transaction() as session_data:
            session_data["last_activity"] = 1

        response = self.client.get("/dashboard", follow_redirects=True)
        self.assertIn(b"Vault locked after inactivity.", response.data)
        self.assertIn(b"Unlock your vault", response.data)


if __name__ == "__main__":
    unittest.main()
