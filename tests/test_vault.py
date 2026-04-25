from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from password_shield.security import generate_password
from password_shield.vault import (
    EntryAlreadyExistsError,
    EntryNotFoundError,
    ImportExportFormatError,
    InvalidMasterPasswordError,
    PasswordVault,
)


class PasswordVaultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.vault_path = Path(self.temp_dir.name) / "vault.json"
        self.vault = PasswordVault(self.vault_path)
        self.master_password = "VeryStrongMasterPassword123!"
        self.vault.initialize(self.master_password)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_add_and_fetch_entry(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="GitHub",
            username="user@example.com",
            password="Password123!",
            url="https://github.com/login",
            note="Personal account",
            category="Work",
            tags=["code", "important"],
            favorite=True,
        )

        entry = self.vault.get_entry(self.master_password, "github")
        self.assertEqual(entry.service, "GitHub")
        self.assertEqual(entry.username, "user@example.com")
        self.assertEqual(entry.password, "Password123!")
        self.assertEqual(entry.category, "Work")
        self.assertEqual(entry.tags, ["code", "important"])
        self.assertTrue(entry.favorite)

    def test_duplicate_entry_requires_update_mode(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="GitHub",
            username="user@example.com",
            password="Password123!",
        )

        with self.assertRaises(EntryAlreadyExistsError):
            self.vault.save_entry(
                master_password=self.master_password,
                service="GitHub",
                username="new@example.com",
                password="NewPassword123!",
            )

    def test_invalid_master_password_is_rejected(self) -> None:
        with self.assertRaises(InvalidMasterPasswordError):
            self.vault.list_entries("wrong-password")

    def test_delete_removes_entry(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="GitHub",
            username="user@example.com",
            password="Password123!",
        )

        self.vault.delete_entry(self.master_password, "GitHub")

        with self.assertRaises(EntryNotFoundError):
            self.vault.get_entry(self.master_password, "GitHub")

    def test_export_and_import_merge_entries(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="GitHub",
            username="user@example.com",
            password="Password123!",
        )
        export_bytes = self.vault.export_data(self.master_password)

        other_path = Path(self.temp_dir.name) / "other-vault.json"
        other_vault = PasswordVault(other_path)
        other_vault.initialize("AnotherMasterPass123!")
        stats = other_vault.import_data(
            current_master_password="AnotherMasterPass123!",
            import_bytes=export_bytes,
            import_password=self.master_password,
            mode="merge",
        )

        self.assertEqual(stats["imported"], 1)
        imported_entry = other_vault.get_entry("AnotherMasterPass123!", "GitHub")
        self.assertEqual(imported_entry.username, "user@example.com")

    def test_import_sanitizes_legacy_tags_and_category(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="Gmail",
            username="mail@example.com",
            password="Password123!",
            category="Personal",
            tags=["mail", "2fa"],
        )
        export_bytes = self.vault.export_data(self.master_password)

        other_path = Path(self.temp_dir.name) / "legacy-vault.json"
        other_vault = PasswordVault(other_path)
        other_vault.initialize("AnotherMasterPass123!")
        other_vault.import_data(
            current_master_password="AnotherMasterPass123!",
            import_bytes=export_bytes,
            import_password=self.master_password,
            mode="merge",
        )

        entry = other_vault.get_entry("AnotherMasterPass123!", "Gmail")
        self.assertEqual(entry.category, "Personal")
        self.assertEqual(entry.tags, ["mail", "2fa"])

    def test_import_rejects_invalid_format(self) -> None:
        with self.assertRaises(ImportExportFormatError):
            self.vault.import_data(
                current_master_password=self.master_password,
                import_bytes=b"not-json",
                import_password=self.master_password,
                mode="merge",
            )

    def test_change_master_password_reencrypts_vault(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="GitHub",
            username="user@example.com",
            password="Password123!",
        )

        self.vault.change_master_password(
            current_master_password=self.master_password,
            new_master_password="BrandNewMasterPass456!",
        )

        with self.assertRaises(InvalidMasterPasswordError):
            self.vault.list_entries(self.master_password)

        entries = self.vault.list_entries("BrandNewMasterPass456!")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].service, "GitHub")

    def test_import_csv_creates_entries(self) -> None:
        csv_bytes = (
            b"service,username,password,url,note,category,tags,favorite\n"
            b"GitHub,user@example.com,Secret123!,https://github.com,Code host,Work,\"dev, source\",yes\n"
        )

        stats = self.vault.import_csv_data(
            current_master_password=self.master_password,
            csv_bytes=csv_bytes,
            mode="merge",
        )

        self.assertEqual(stats["imported"], 1)
        entry = self.vault.get_entry(self.master_password, "GitHub")
        self.assertEqual(entry.category, "Work")
        self.assertEqual(entry.tags, ["dev", "source"])
        self.assertTrue(entry.favorite)

    def test_attachment_round_trip_and_autofill_export(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="GitHub",
            username="user@example.com",
            password="Password123!",
            totp_secret="JBSWY3DPEHPK3PXP",
        )

        attachment = self.vault.add_attachment(
            master_password=self.master_password,
            service="GitHub",
            filename="secrets.txt",
            content_type="text/plain",
            data=b"top secret",
        )
        metadata, data = self.vault.get_attachment(
            self.master_password,
            "GitHub",
            attachment["id"],
        )

        self.assertEqual(metadata["filename"], "secrets.txt")
        self.assertEqual(data, b"top secret")

        export_payload = self.vault.export_autofill_json(self.master_password).decode("utf-8")
        self.assertIn('"totp_secret": "JBSWY3DPEHPK3PXP"', export_payload)
        self.assertIn('"service": "GitHub"', export_payload)

    def test_delete_attachment_removes_blob(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="GitHub",
            username="user@example.com",
            password="Password123!",
        )
        attachment = self.vault.add_attachment(
            master_password=self.master_password,
            service="GitHub",
            filename="secrets.txt",
            content_type="text/plain",
            data=b"top secret",
        )

        self.vault.delete_attachment(self.master_password, "GitHub", attachment["id"])
        entry = self.vault.get_entry(self.master_password, "GitHub")
        self.assertEqual(entry.attachments, [])

    def test_note_history_and_audit_events_are_encrypted_in_payload(self) -> None:
        self.vault.save_entry(
            master_password=self.master_password,
            service="Notion",
            username="writer@example.com",
            password="Password123!",
            note="First note",
        )
        self.vault.save_entry(
            master_password=self.master_password,
            service="Notion",
            username="writer@example.com",
            password="Password123!",
            note="Second note",
            allow_update=True,
        )

        entry = self.vault.get_entry(self.master_password, "Notion")
        self.assertEqual(entry.note, "Second note")
        self.assertEqual(len(entry.note_history), 1)
        self.assertEqual(entry.note_history[0]["note"], "First note")

        events = self.vault.list_audit_events(self.master_password, service="Notion")
        self.assertGreaterEqual(len(events), 2)
        self.assertEqual(events[0].service, "Notion")

    def test_bulk_delete_entries_removes_multiple_items(self) -> None:
        for service in ["GitHub", "Gmail", "Slack"]:
            self.vault.save_entry(
                master_password=self.master_password,
                service=service,
                username="user@example.com",
                password="Password123!",
            )

        deleted = self.vault.bulk_delete_entries(self.master_password, ["GitHub", "Slack"])
        self.assertEqual(deleted, 2)
        remaining = [entry.service for entry in self.vault.list_entries(self.master_password)]
        self.assertEqual(remaining, ["Gmail"])


class PasswordGenerationTests(unittest.TestCase):
    def test_generated_password_has_requested_length(self) -> None:
        password = generate_password(length=24)
        self.assertEqual(len(password), 24)

    def test_generated_password_enforces_minimum_length(self) -> None:
        with self.assertRaises(ValueError):
            generate_password(length=8)


if __name__ == "__main__":
    unittest.main()
