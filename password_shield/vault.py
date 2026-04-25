"""Encrypted vault management for Password Shield."""

from __future__ import annotations

import base64
import csv
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from typing import Any

from cryptography.fernet import InvalidToken

from password_shield.security import build_cipher, generate_salt, normalize_totp_secret

DEFAULT_VAULT_PATH = Path.home() / ".password_shield" / "vault.json"
AUDIT_LOG_LIMIT = 250
NOTE_HISTORY_LIMIT = 25
ATTACHMENT_LIMIT = 12


class VaultError(Exception):
    """Base class for vault-related failures."""


class VaultAlreadyExistsError(VaultError):
    """Raised when trying to initialize an existing vault."""


class VaultNotInitializedError(VaultError):
    """Raised when a vault is missing from disk."""


class InvalidMasterPasswordError(VaultError):
    """Raised when the master password cannot decrypt the vault."""


class EntryNotFoundError(VaultError):
    """Raised when an entry does not exist."""


class EntryAlreadyExistsError(VaultError):
    """Raised when trying to add a duplicate entry without update mode."""


class AttachmentNotFoundError(VaultError):
    """Raised when an attachment does not exist."""


class ImportExportFormatError(VaultError):
    """Raised when an import or export file is invalid."""


@dataclass
class VaultEntry:
    service: str
    username: str
    password: str
    url: str = ""
    note: str = ""
    category: str = ""
    tags: list[str] | None = None
    favorite: bool = False
    password_health: dict[str, Any] | None = None
    note_history: list[dict[str, str]] | None = None
    attachments: list[dict[str, Any]] | None = None
    totp_secret: str = ""
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        self.tags = list(self.tags or [])
        self.password_health = dict(self.password_health or {})
        self.note_history = list(self.note_history or [])
        self.attachments = list(self.attachments or [])


@dataclass
class AuditEvent:
    timestamp: str
    action: str
    service: str = ""
    detail: str = ""


class PasswordVault:
    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_VAULT_PATH

    def exists(self) -> bool:
        return self.path.exists()

    def initialize(self, master_password: str) -> None:
        if self.exists():
            raise VaultAlreadyExistsError(f"Vault already exists at {self.path}.")

        payload = {"entries": {}, "audit_log": []}
        salt, encrypted_payload = self._encrypt_payload(master_password, payload)
        self._write_record(salt, encrypted_payload)

    def list_entries(self, master_password: str) -> list[VaultEntry]:
        payload = self._decrypt_payload(master_password)
        entries = [VaultEntry(**entry) for entry in payload["entries"].values()]
        return sorted(entries, key=lambda entry: entry.service.lower())

    def get_entry(self, master_password: str, service: str) -> VaultEntry:
        payload = self._decrypt_payload(master_password)
        key = self._normalize_service(service)
        entry = payload["entries"].get(key)
        if entry is None:
            raise EntryNotFoundError(f"No entry found for service '{service}'.")
        return VaultEntry(**entry)

    def save_entry(
        self,
        master_password: str,
        service: str,
        username: str,
        password: str,
        url: str = "",
        note: str = "",
        category: str = "",
        tags: list[str] | None = None,
        favorite: bool = False,
        password_health: dict[str, Any] | None = None,
        totp_secret: str = "",
        attachments: list[dict[str, Any]] | None = None,
        allow_update: bool = False,
    ) -> VaultEntry:
        payload = self._decrypt_payload(master_password)
        key = self._normalize_service(service)
        existing_entry = payload["entries"].get(key)
        now = self._utc_timestamp()

        if existing_entry and not allow_update:
            raise EntryAlreadyExistsError(
                f"An entry for service '{service}' already exists. Use update mode to replace it."
            )

        created_at = existing_entry["created_at"] if existing_entry else now
        note_history = (
            self._sanitize_note_history(existing_entry.get("note_history", [])) if existing_entry else []
        )
        if existing_entry and existing_entry.get("note", "") != note and existing_entry.get("note", ""):
            note_history.insert(0, {"note": existing_entry["note"], "changed_at": now})
            note_history = note_history[:NOTE_HISTORY_LIMIT]

        health_payload = password_health
        if health_payload is None and existing_entry and existing_entry.get("password") == password:
            health_payload = existing_entry.get("password_health", {})

        normalized_totp = ""
        if totp_secret.strip():
            normalized_totp = normalize_totp_secret(totp_secret)
        elif existing_entry:
            normalized_totp = existing_entry.get("totp_secret", "")

        attachment_payload = (
            self._sanitize_attachments(existing_entry.get("attachments", [])) if existing_entry else []
        )
        if attachments is not None:
            attachment_payload = self._sanitize_attachments(attachments)

        entry = VaultEntry(
            service=service,
            username=username,
            password=password,
            url=url,
            note=note,
            category=category.strip(),
            tags=self._normalize_tags(tags or []),
            favorite=bool(favorite),
            password_health=self._sanitize_password_health(health_payload or {}),
            note_history=note_history,
            attachments=attachment_payload,
            totp_secret=normalized_totp,
            created_at=created_at,
            updated_at=now,
        )

        payload["entries"][key] = self._entry_to_record(entry)
        self._append_audit_event(
            payload,
            action="updated" if existing_entry else "created",
            service=entry.service,
            detail=f"{entry.service} entry {'updated' if existing_entry else 'created'}.",
        )
        self._encrypt_and_write(master_password, payload)
        return entry

    def add_attachment(
        self,
        master_password: str,
        service: str,
        filename: str,
        content_type: str,
        data: bytes,
    ) -> dict[str, Any]:
        payload = self._decrypt_payload(master_password)
        key = self._normalize_service(service)
        entry = payload["entries"].get(key)
        if entry is None:
            raise EntryNotFoundError(f"No entry found for service '{service}'.")

        attachments = self._sanitize_attachments(entry.get("attachments", []))
        if len(attachments) >= ATTACHMENT_LIMIT:
            raise VaultError(f"Each entry supports up to {ATTACHMENT_LIMIT} attachments.")

        attachment = {
            "id": secrets.token_hex(8),
            "filename": filename.strip() or "attachment.bin",
            "content_type": content_type.strip() or "application/octet-stream",
            "size": len(data),
            "uploaded_at": self._utc_timestamp(),
            "data_b64": base64.b64encode(data).decode("ascii"),
        }
        attachments.insert(0, attachment)
        entry["attachments"] = attachments
        entry["updated_at"] = self._utc_timestamp()
        payload["entries"][key] = entry
        self._append_audit_event(
            payload,
            action="attachment-added",
            service=entry["service"],
            detail=f"Attachment '{attachment['filename']}' added to {entry['service']}.",
        )
        self._encrypt_and_write(master_password, payload)
        return attachment

    def delete_attachment(self, master_password: str, service: str, attachment_id: str) -> None:
        payload = self._decrypt_payload(master_password)
        key = self._normalize_service(service)
        entry = payload["entries"].get(key)
        if entry is None:
            raise EntryNotFoundError(f"No entry found for service '{service}'.")

        attachments = self._sanitize_attachments(entry.get("attachments", []))
        remaining = [item for item in attachments if item["id"] != attachment_id]
        if len(remaining) == len(attachments):
            raise AttachmentNotFoundError("Attachment not found.")

        removed = next(item for item in attachments if item["id"] == attachment_id)
        entry["attachments"] = remaining
        entry["updated_at"] = self._utc_timestamp()
        payload["entries"][key] = entry
        self._append_audit_event(
            payload,
            action="attachment-deleted",
            service=entry["service"],
            detail=f"Attachment '{removed['filename']}' deleted from {entry['service']}.",
        )
        self._encrypt_and_write(master_password, payload)

    def get_attachment(
        self, master_password: str, service: str, attachment_id: str
    ) -> tuple[dict[str, Any], bytes]:
        entry = self.get_entry(master_password, service)
        for attachment in entry.attachments:
            if attachment["id"] != attachment_id:
                continue
            return attachment, base64.b64decode(attachment["data_b64"])
        raise AttachmentNotFoundError("Attachment not found.")

    def delete_entry(self, master_password: str, service: str) -> None:
        payload = self._decrypt_payload(master_password)
        key = self._normalize_service(service)
        entry = payload["entries"].get(key)
        if entry is None:
            raise EntryNotFoundError(f"No entry found for service '{service}'.")

        del payload["entries"][key]
        self._append_audit_event(
            payload,
            action="deleted",
            service=entry["service"],
            detail=f"{entry['service']} entry deleted.",
        )
        self._encrypt_and_write(master_password, payload)

    def bulk_delete_entries(self, master_password: str, services: list[str]) -> int:
        payload = self._decrypt_payload(master_password)
        deleted = 0

        for service in services:
            key = self._normalize_service(service)
            entry = payload["entries"].pop(key, None)
            if entry is None:
                continue
            deleted += 1
            self._append_audit_event(
                payload,
                action="deleted",
                service=entry["service"],
                detail=f"{entry['service']} entry deleted.",
            )

        if deleted:
            self._append_audit_event(
                payload,
                action="bulk-delete",
                detail=f"Bulk deleted {deleted} entr{'y' if deleted == 1 else 'ies'}.",
            )
            self._encrypt_and_write(master_password, payload)

        return deleted

    def export_data(self, master_password: str) -> bytes:
        payload = self._decrypt_payload(master_password)
        salt, token = self._encrypt_payload(master_password, payload)
        export_record = {
            "format": "password-shield-export",
            "version": 1,
            "salt": base64.b64encode(salt).decode("utf-8"),
            "token": token.decode("utf-8"),
        }
        return json.dumps(export_record, indent=2).encode("utf-8")

    def export_autofill_json(self, master_password: str) -> bytes:
        entries = self.list_entries(master_password)
        exported = []
        for entry in entries:
            exported.append(
                {
                    "service": entry.service,
                    "url": entry.url,
                    "username": entry.username,
                    "password": entry.password,
                    "totp_secret": entry.totp_secret,
                    "notes": entry.note,
                    "category": entry.category,
                    "tags": entry.tags,
                }
            )
        return json.dumps({"items": exported}, indent=2).encode("utf-8")

    def list_api_entries(self, master_password: str) -> list[dict[str, Any]]:
        entries = self.list_entries(master_password)
        return [
            {
                "service": entry.service,
                "url": entry.url,
                "username": entry.username,
                "favorite": entry.favorite,
                "category": entry.category,
                "tags": entry.tags,
                "has_totp": bool(entry.totp_secret),
                "attachment_count": len(entry.attachments),
                "updated_at": entry.updated_at,
            }
            for entry in entries
        ]

    def get_autofill_payload(self, master_password: str, service: str) -> dict[str, Any]:
        entry = self.get_entry(master_password, service)
        return {
            "service": entry.service,
            "url": entry.url,
            "username": entry.username,
            "password": entry.password,
            "totp_secret": entry.totp_secret,
            "note": entry.note,
            "category": entry.category,
            "tags": entry.tags,
        }

    def import_data(
        self,
        current_master_password: str,
        import_bytes: bytes,
        import_password: str,
        mode: str = "merge",
    ) -> dict[str, int]:
        if mode not in {"merge", "replace"}:
            raise VaultError("Import mode must be 'merge' or 'replace'.")

        current_payload = self._decrypt_payload(current_master_password)
        imported_payload = self._decrypt_export(import_bytes, import_password)
        imported_entries = imported_payload.get("entries")
        if not isinstance(imported_entries, dict):
            raise ImportExportFormatError("Import file does not contain a valid entries payload.")
        imported_entries = self._sanitize_entries(imported_entries)

        stats = self._merge_entries(current_payload, imported_entries, mode)
        self._append_audit_event(
            current_payload,
            action="import-backup",
            detail=(
                f"Backup import completed in {mode} mode. "
                f"Imported {stats['imported']} entries, added {stats['added']}, updated {stats['updated']}."
            ),
        )
        self._encrypt_and_write(current_master_password, current_payload)
        return stats

    def import_csv_data(
        self,
        current_master_password: str,
        csv_bytes: bytes,
        mode: str = "merge",
    ) -> dict[str, int]:
        if mode not in {"merge", "replace"}:
            raise VaultError("Import mode must be 'merge' or 'replace'.")

        try:
            text = csv_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ImportExportFormatError("CSV import file must be valid UTF-8 text.") from error

        reader = csv.DictReader(StringIO(text))
        if not reader.fieldnames:
            raise ImportExportFormatError("CSV file must include a header row.")

        imported_entries = self._entries_from_csv(reader)
        current_payload = self._decrypt_payload(current_master_password)
        stats = self._merge_entries(current_payload, imported_entries, mode)
        self._append_audit_event(
            current_payload,
            action="import-csv",
            detail=(
                f"CSV import completed in {mode} mode. "
                f"Imported {stats['imported']} entries, added {stats['added']}, updated {stats['updated']}."
            ),
        )
        self._encrypt_and_write(current_master_password, current_payload)
        return stats

    def change_master_password(self, current_master_password: str, new_master_password: str) -> None:
        if not new_master_password.strip():
            raise VaultError("New master password cannot be empty.")

        payload = self._decrypt_payload(current_master_password)
        self._append_audit_event(
            payload,
            action="change-master-password",
            detail="Master password changed and vault re-encrypted.",
        )
        salt, token = self._encrypt_payload(new_master_password, payload)
        self._write_record(salt, token)

    def list_audit_events(
        self, master_password: str, service: str | None = None, limit: int = 40
    ) -> list[AuditEvent]:
        payload = self._decrypt_payload(master_password)
        events = [AuditEvent(**event) for event in payload["audit_log"]]
        if service:
            service_key = self._normalize_service(service)
            events = [
                event
                for event in events
                if not event.service or self._normalize_service(event.service) == service_key
            ]
        return events[:limit]

    def _decrypt_payload(self, master_password: str) -> dict[str, Any]:
        if not self.exists():
            raise VaultNotInitializedError(
                f"No vault found at {self.path}. Run the init command first."
            )

        record = self._parse_record(self.path.read_text(encoding="utf-8"))
        payload = self._decrypt_record(record, master_password)
        return self._sanitize_payload(payload)

    def _encrypt_and_write(self, master_password: str, payload: dict[str, Any]) -> None:
        record = self._parse_record(self.path.read_text(encoding="utf-8"))
        salt = base64.b64decode(record["salt"])
        _, token = self._encrypt_payload(master_password, self._sanitize_payload(payload), salt=salt)
        self._write_record(salt, token)

    def _decrypt_export(self, import_bytes: bytes, master_password: str) -> dict[str, Any]:
        try:
            text = import_bytes.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ImportExportFormatError("Import file must be valid UTF-8 JSON.") from error

        record = self._parse_record(text, expected_format="password-shield-export")
        payload = self._decrypt_record(record, master_password)
        return self._sanitize_payload(payload)

    def _decrypt_record(self, record: dict[str, Any], master_password: str) -> dict[str, Any]:
        try:
            salt = base64.b64decode(record["salt"])
            token = record["token"].encode("utf-8")
        except (KeyError, TypeError, ValueError) as error:
            raise ImportExportFormatError("Vault data is missing required encryption fields.") from error

        try:
            decrypted = build_cipher(master_password, salt).decrypt(token)
        except InvalidToken as error:
            raise InvalidMasterPasswordError("Master password is incorrect.") from error

        try:
            return json.loads(decrypted.decode("utf-8"))
        except json.JSONDecodeError as error:
            raise ImportExportFormatError("Decrypted vault payload is not valid JSON.") from error

    def _encrypt_payload(
        self, master_password: str, payload: dict[str, Any], salt: bytes | None = None
    ) -> tuple[bytes, bytes]:
        vault_salt = salt or generate_salt()
        token = build_cipher(master_password, vault_salt).encrypt(
            json.dumps(self._sanitize_payload(payload)).encode("utf-8")
        )
        return vault_salt, token

    def _write_record(self, salt: bytes, token: bytes) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "salt": base64.b64encode(salt).decode("utf-8"),
            "token": token.decode("utf-8"),
        }
        self.path.write_text(json.dumps(record, indent=2), encoding="utf-8")

    @staticmethod
    def _parse_record(text: str, expected_format: str | None = None) -> dict[str, Any]:
        try:
            record = json.loads(text)
        except json.JSONDecodeError as error:
            raise ImportExportFormatError("Vault file is not valid JSON.") from error

        if not isinstance(record, dict):
            raise ImportExportFormatError("Vault file must contain a JSON object.")

        record_format = record.get("format")
        if expected_format and record_format != expected_format:
            raise ImportExportFormatError("Import file is not a Password Shield export.")

        return record

    @classmethod
    def _sanitize_payload(cls, payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ImportExportFormatError("Vault payload must be a JSON object.")

        return {
            "entries": cls._sanitize_entries(payload.get("entries", {})),
            "audit_log": cls._sanitize_audit_log(payload.get("audit_log", [])),
        }

    @classmethod
    def _sanitize_entries(cls, entries: Any) -> dict[str, dict[str, Any]]:
        if not isinstance(entries, dict):
            raise ImportExportFormatError("Entries payload must be a JSON object.")

        sanitized_entries: dict[str, dict[str, Any]] = {}
        for entry in entries.values():
            if not isinstance(entry, dict):
                raise ImportExportFormatError("Each imported entry must be a JSON object.")
            sanitized_entry = cls._sanitize_entry_record(entry)
            sanitized_entries[cls._normalize_service(sanitized_entry["service"])] = sanitized_entry
        return sanitized_entries

    @classmethod
    def _sanitize_entry_record(cls, entry: dict[str, Any]) -> dict[str, Any]:
        service = str(entry.get("service", "")).strip()
        username = str(entry.get("username", "")).strip()
        password = str(entry.get("password", ""))

        if not service or not username or not password:
            raise ImportExportFormatError(
                "Each entry must include non-empty service, username, and password fields."
            )

        tags_value = entry.get("tags", [])
        if isinstance(tags_value, str):
            tags = cls._normalize_tags(tags_value.split(","))
        elif isinstance(tags_value, list):
            tags = cls._normalize_tags(tags_value)
        else:
            raise ImportExportFormatError("Entry tags must be a list or comma-separated string.")

        totp_secret = str(entry.get("totp_secret", "")).strip()
        if totp_secret:
            totp_secret = normalize_totp_secret(totp_secret)

        return {
            "service": service,
            "username": username,
            "password": password,
            "url": str(entry.get("url", "")).strip(),
            "note": str(entry.get("note", "")).strip(),
            "category": str(entry.get("category", "")).strip(),
            "tags": tags,
            "favorite": cls._parse_bool(entry.get("favorite", False)),
            "password_health": cls._sanitize_password_health(entry.get("password_health", {})),
            "note_history": cls._sanitize_note_history(entry.get("note_history", [])),
            "attachments": cls._sanitize_attachments(entry.get("attachments", [])),
            "totp_secret": totp_secret,
            "created_at": str(entry.get("created_at", "")).strip(),
            "updated_at": str(entry.get("updated_at", "")).strip(),
        }

    @classmethod
    def _sanitize_password_health(cls, value: Any) -> dict[str, Any]:
        if not isinstance(value, dict):
            return {}

        return {
            "score": max(0, min(4, cls._parse_int(value.get("score", 0), 0))),
            "label": str(value.get("label", "")).strip(),
            "length": max(0, cls._parse_int(value.get("length", 0), 0)),
            "breached": cls._parse_bool(value.get("breached", False)),
            "breach_count": max(0, cls._parse_int(value.get("breach_count", 0), 0)),
            "checked_at": str(value.get("checked_at", "")).strip(),
            "error": str(value.get("error", "")).strip(),
        }

    @classmethod
    def _sanitize_note_history(cls, value: Any) -> list[dict[str, str]]:
        if not isinstance(value, list):
            return []

        history: list[dict[str, str]] = []
        for item in value:
            if not isinstance(item, dict):
                continue
            note = str(item.get("note", "")).strip()
            changed_at = str(item.get("changed_at", "")).strip()
            if not note:
                continue
            history.append({"note": note, "changed_at": changed_at})
        return history[:NOTE_HISTORY_LIMIT]

    @classmethod
    def _sanitize_attachments(cls, value: Any) -> list[dict[str, Any]]:
        if not isinstance(value, list):
            return []

        attachments: list[dict[str, Any]] = []
        for item in value:
            if not isinstance(item, dict):
                continue
            data_b64 = str(item.get("data_b64", "")).strip()
            if not data_b64:
                continue
            attachments.append(
                {
                    "id": str(item.get("id", "")).strip() or secrets.token_hex(8),
                    "filename": str(item.get("filename", "")).strip() or "attachment.bin",
                    "content_type": str(item.get("content_type", "")).strip()
                    or "application/octet-stream",
                    "size": max(0, cls._parse_int(item.get("size", 0), 0)),
                    "uploaded_at": str(item.get("uploaded_at", "")).strip(),
                    "data_b64": data_b64,
                }
            )
        return attachments[:ATTACHMENT_LIMIT]

    @classmethod
    def _sanitize_audit_log(cls, value: Any) -> list[dict[str, str]]:
        if not isinstance(value, list):
            return []

        events: list[dict[str, str]] = []
        for item in value:
            if not isinstance(item, dict):
                continue
            events.append(
                {
                    "timestamp": str(item.get("timestamp", "")).strip(),
                    "action": str(item.get("action", "")).strip(),
                    "service": str(item.get("service", "")).strip(),
                    "detail": str(item.get("detail", "")).strip(),
                }
            )
        return events[:AUDIT_LOG_LIMIT]

    @classmethod
    def _entry_to_record(cls, entry: VaultEntry) -> dict[str, Any]:
        return {
            "service": entry.service,
            "username": entry.username,
            "password": entry.password,
            "url": entry.url,
            "note": entry.note,
            "category": entry.category,
            "tags": cls._normalize_tags(entry.tags or []),
            "favorite": bool(entry.favorite),
            "password_health": cls._sanitize_password_health(entry.password_health or {}),
            "note_history": cls._sanitize_note_history(entry.note_history or []),
            "attachments": cls._sanitize_attachments(entry.attachments or []),
            "totp_secret": entry.totp_secret,
            "created_at": entry.created_at,
            "updated_at": entry.updated_at,
        }

    @classmethod
    def _entries_from_csv(cls, reader: csv.DictReader[str]) -> dict[str, dict[str, Any]]:
        field_map = {str(field).strip().casefold(): field for field in reader.fieldnames or []}
        service_field = cls._match_csv_field(field_map, ["service", "name", "title", "account"])
        username_field = cls._match_csv_field(
            field_map, ["username", "user", "login", "email", "login_username"]
        )
        password_field = cls._match_csv_field(field_map, ["password", "pass", "login_password"])

        if not service_field or not username_field or not password_field:
            raise ImportExportFormatError(
                "CSV import requires columns for service, username, and password."
            )

        url_field = cls._match_csv_field(field_map, ["url", "website", "login_url"])
        note_field = cls._match_csv_field(field_map, ["note", "notes", "memo"])
        category_field = cls._match_csv_field(field_map, ["category", "folder", "group"])
        tags_field = cls._match_csv_field(field_map, ["tags", "tag", "labels"])
        favorite_field = cls._match_csv_field(field_map, ["favorite", "pinned", "starred"])
        totp_field = cls._match_csv_field(field_map, ["totp_secret", "otp_secret", "2fa_secret"])

        imported_entries: dict[str, dict[str, Any]] = {}
        for row in reader:
            if not any(str(value).strip() for value in row.values()):
                continue

            record = cls._sanitize_entry_record(
                {
                    "service": row.get(service_field, ""),
                    "username": row.get(username_field, ""),
                    "password": row.get(password_field, ""),
                    "url": row.get(url_field, "") if url_field else "",
                    "note": row.get(note_field, "") if note_field else "",
                    "category": row.get(category_field, "") if category_field else "",
                    "tags": row.get(tags_field, "") if tags_field else "",
                    "favorite": row.get(favorite_field, "") if favorite_field else False,
                    "totp_secret": row.get(totp_field, "") if totp_field else "",
                }
            )
            imported_entries[cls._normalize_service(record["service"])] = record

        if not imported_entries:
            raise ImportExportFormatError("CSV import did not contain any usable entries.")

        return imported_entries

    @staticmethod
    def _match_csv_field(field_map: dict[str, str], candidates: list[str]) -> str | None:
        for candidate in candidates:
            if candidate in field_map:
                return field_map[candidate]
        return None

    @staticmethod
    def _merge_entries(
        current_payload: dict[str, Any], imported_entries: dict[str, dict[str, Any]], mode: str
    ) -> dict[str, int]:
        existing_entries = current_payload["entries"]
        added = 0
        updated = 0

        if mode == "replace":
            current_payload["entries"] = imported_entries
            added = len(imported_entries)
        else:
            for key, entry in imported_entries.items():
                if key in existing_entries:
                    updated += 1
                else:
                    added += 1
                existing_entries[key] = entry

        return {"imported": len(imported_entries), "added": added, "updated": updated}

    @staticmethod
    def _append_audit_event(
        payload: dict[str, Any], action: str, detail: str, service: str = ""
    ) -> None:
        payload.setdefault("audit_log", [])
        payload["audit_log"].insert(
            0,
            {
                "timestamp": PasswordVault._utc_timestamp(),
                "action": action,
                "service": service,
                "detail": detail,
            },
        )
        payload["audit_log"] = payload["audit_log"][:AUDIT_LOG_LIMIT]

    @staticmethod
    def _normalize_tags(tags: list[Any]) -> list[str]:
        normalized_tags: list[str] = []
        seen: set[str] = set()

        for raw_tag in tags:
            tag = str(raw_tag).strip()
            if not tag:
                continue
            key = tag.casefold()
            if key in seen:
                continue
            seen.add(key)
            normalized_tags.append(tag)

        return normalized_tags

    @staticmethod
    def _parse_bool(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        text = str(value).strip().casefold()
        return text in {"1", "true", "yes", "y", "on", "favorite", "starred", "pinned"}

    @staticmethod
    def _parse_int(value: Any, default: int) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _normalize_service(service: str) -> str:
        return service.strip().casefold()

    @staticmethod
    def _utc_timestamp() -> str:
        return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
