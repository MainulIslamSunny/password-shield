"""Flask web application for Password Shield."""

from __future__ import annotations

from datetime import UTC, datetime
from io import BytesIO
from math import ceil
import os
import secrets
from pathlib import Path
from time import time
from typing import Any

from flask import (
    Flask,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from password_shield.security import (
    DEFAULT_PASSWORD_LENGTH,
    build_password_health_report,
    generate_password,
    generate_totp_code,
    generate_totp_secret,
)
from password_shield.vault import (
    AttachmentNotFoundError,
    EntryAlreadyExistsError,
    EntryNotFoundError,
    ImportExportFormatError,
    InvalidMasterPasswordError,
    PasswordVault,
    VaultAlreadyExistsError,
    VaultError,
    VaultNotInitializedError,
)

SESSION_STORE: dict[str, str] = {}


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("PASSWORD_SHIELD_SECRET_KEY", secrets.token_hex(32))
    app.config["VAULT_PATH"] = Path(
        os.environ.get("PASSWORD_SHIELD_VAULT_PATH", str(PasswordVault().path))
    )
    app.config["AUTO_LOCK_SECONDS"] = int(os.environ.get("PASSWORD_SHIELD_AUTO_LOCK_SECONDS", "300"))
    app.config["ENTRIES_PER_PAGE"] = int(os.environ.get("PASSWORD_SHIELD_ENTRIES_PER_PAGE", "6"))
    app.config["PASSWORD_BREACH_FETCHER"] = None
    app.config["MAX_ATTACHMENT_BYTES"] = int(os.environ.get("PASSWORD_SHIELD_MAX_ATTACHMENT_BYTES", "2097152"))

    @app.before_request
    def load_request_state() -> None:
        g.vault = PasswordVault(app.config["VAULT_PATH"])
        g.auto_locked = False
        session_id = session.get("vault_session_id")
        g.master_password = None

        if not session_id:
            return

        master_password = SESSION_STORE.get(session_id)
        if not master_password:
            _end_session()
            return

        last_activity = float(session.get("last_activity", 0))
        auto_lock_seconds = app.config["AUTO_LOCK_SECONDS"]
        if auto_lock_seconds > 0 and last_activity and time() - last_activity > auto_lock_seconds:
            _end_session()
            g.auto_locked = True
            flash("Vault locked after inactivity.", "error")
            return

        g.master_password = master_password
        session["last_activity"] = time()

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "vault_exists": g.vault.exists(),
            "is_authenticated": bool(g.master_password),
            "mask_password": _mask_password,
            "dashboard_url": _dashboard_url,
            "sort_options": _sort_options(),
            "health_class": _health_class,
        }

    @app.get("/")
    def home() -> str:
        if not g.vault.exists():
            return render_template("setup.html")
        if not g.master_password:
            return render_template("unlock.html")
        return redirect(url_for("dashboard"))

    @app.post("/setup")
    def setup_vault() -> Any:
        master_password = request.form.get("master_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not master_password:
            flash("Master password is required.", "error")
            return redirect(url_for("home"))
        if master_password != confirm_password:
            flash("Master passwords did not match.", "error")
            return redirect(url_for("home"))

        try:
            g.vault.initialize(master_password)
        except VaultAlreadyExistsError as error:
            flash(str(error), "error")
            return redirect(url_for("home"))

        _start_session(master_password)
        flash("Vault created. You are now signed in.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/unlock")
    def unlock() -> Any:
        master_password = request.form.get("master_password", "")
        if not master_password:
            flash("Enter your master password to unlock the vault.", "error")
            return redirect(url_for("home"))

        try:
            g.vault.list_entries(master_password)
        except (InvalidMasterPasswordError, VaultNotInitializedError) as error:
            flash(str(error), "error")
            return redirect(url_for("home"))

        _start_session(master_password)
        flash("Vault unlocked.", "success")
        return redirect(url_for("dashboard"))

    @app.get("/logout")
    def logout() -> Any:
        _end_session()
        flash("Signed out.", "success")
        return redirect(url_for("home"))

    @app.get("/dashboard")
    def dashboard() -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        entries = g.vault.list_entries(g.master_password)
        query = request.args.get("q", "").strip()
        if query:
            query_text = query.casefold()
            entries = [
                entry
                for entry in entries
                if query_text in entry.service.casefold()
                or query_text in entry.username.casefold()
                or query_text in entry.url.casefold()
                or query_text in entry.note.casefold()
                or query_text in entry.category.casefold()
                or any(query_text in tag.casefold() for tag in entry.tags or [])
            ]

        sort = request.args.get("sort", "updated-desc")
        entries = _sort_entries(entries, sort)

        page = _parse_positive_int(request.args.get("page", "1"), default=1)
        per_page = max(1, app.config["ENTRIES_PER_PAGE"])
        total_entries = len(entries)
        total_pages = max(1, ceil(total_entries / per_page))
        page = min(page, total_pages)
        start = (page - 1) * per_page
        end = start + per_page
        page_entries = entries[start:end]

        pagination = {
            "page": page,
            "per_page": per_page,
            "total_entries": total_entries,
            "total_pages": total_pages,
            "has_prev": page > 1,
            "has_next": page < total_pages,
            "prev_page": page - 1,
            "next_page": page + 1,
            "start_index": start + 1 if total_entries else 0,
            "end_index": min(end, total_entries),
        }

        return render_template(
            "dashboard.html",
            entries=page_entries,
            query=query,
            sort=sort,
            pagination=pagination,
        )

    @app.route("/entries/new", methods=["GET", "POST"])
    def create_entry() -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        form_data = _entry_form_data()

        if request.method == "POST":
            try:
                password = _resolve_entry_password(form_data)
                generated_password = password if form_data["generate_password"] else ""
                health = _build_password_health(password)
                g.vault.save_entry(
                    master_password=g.master_password,
                    service=form_data["service"],
                    username=form_data["username"],
                    password=password,
                    url=form_data["url"],
                    note=form_data["note"],
                    category=form_data["category"],
                    tags=_parse_tags_input(form_data["tags_input"]),
                    favorite=form_data["favorite"],
                    password_health=health,
                    totp_secret=form_data["totp_secret"],
                    allow_update=False,
                )
            except (EntryAlreadyExistsError, ValueError, VaultError) as error:
                flash(str(error), "error")
                return render_template(
                    "entry_form.html",
                    form_title="Add Entry",
                    submit_label="Save Entry",
                    entry=form_data,
                    generated_password=form_data.get("password", ""),
                    is_edit=False,
                )

            flash("Entry saved.", "success")
            _flash_password_health(health)
            if generated_password:
                flash(f"Generated password: {generated_password}", "success")
            return redirect(url_for("dashboard"))

        return render_template(
            "entry_form.html",
            form_title="Add Entry",
            submit_label="Save Entry",
            entry=form_data,
            generated_password="",
            is_edit=False,
        )

    @app.route("/entries/<service>/edit", methods=["GET", "POST"])
    def edit_entry(service: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        try:
            existing = g.vault.get_entry(g.master_password, service)
        except EntryNotFoundError as error:
            flash(str(error), "error")
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            form_data = _entry_form_data(service=service)
            form_data["service"] = existing.service

            try:
                password = _resolve_entry_password(form_data, existing_password=existing.password)
                generated_password = password if form_data["generate_password"] else ""
                health = (
                    existing.password_health
                    if existing.password == password and not form_data["password"]
                    else _build_password_health(password)
                )
                g.vault.save_entry(
                    master_password=g.master_password,
                    service=existing.service,
                    username=form_data["username"],
                    password=password,
                    url=form_data["url"],
                    note=form_data["note"],
                    category=form_data["category"],
                    tags=_parse_tags_input(form_data["tags_input"]),
                    favorite=form_data["favorite"],
                    password_health=health,
                    totp_secret=form_data["totp_secret"],
                    attachments=existing.attachments,
                    allow_update=True,
                )
            except (ValueError, VaultError) as error:
                flash(str(error), "error")
                return render_template(
                    "entry_form.html",
                    form_title=f"Edit {existing.service}",
                    submit_label="Update Entry",
                    entry=form_data,
                    generated_password=form_data.get("password", ""),
                    is_edit=True,
                )

            flash("Entry updated.", "success")
            _flash_password_health(health)
            if generated_password:
                flash(f"Generated password: {generated_password}", "success")
            return redirect(url_for("view_entry", service=existing.service))

        return render_template(
            "entry_form.html",
            form_title=f"Edit {existing.service}",
            submit_label="Update Entry",
            entry=_entry_to_form(existing),
            generated_password="",
            is_edit=True,
        )

    @app.post("/entries/<service>/delete")
    def delete_entry(service: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        try:
            g.vault.delete_entry(g.master_password, service)
        except EntryNotFoundError as error:
            flash(str(error), "error")
        else:
            flash(f"Deleted {service}.", "success")
        return redirect(_safe_next_url())

    @app.post("/entries/bulk-delete")
    def bulk_delete_entries() -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        services = [service for service in request.form.getlist("services") if service.strip()]
        if not services:
            flash("Select at least one entry to delete.", "error")
            return redirect(_safe_next_url())

        deleted = g.vault.bulk_delete_entries(g.master_password, services)
        if deleted:
            flash(f"Deleted {deleted} selected entr{'y' if deleted == 1 else 'ies'}.", "success")
        else:
            flash("No selected entries were found.", "error")
        return redirect(_safe_next_url())

    @app.post("/entries/<service>/favorite")
    def toggle_favorite(service: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        try:
            entry = g.vault.get_entry(g.master_password, service)
            g.vault.save_entry(
                master_password=g.master_password,
                service=entry.service,
                username=entry.username,
                password=entry.password,
                url=entry.url,
                note=entry.note,
                category=entry.category,
                tags=entry.tags,
                favorite=not entry.favorite,
                password_health=entry.password_health,
                totp_secret=entry.totp_secret,
                attachments=entry.attachments,
                allow_update=True,
            )
        except EntryNotFoundError as error:
            flash(str(error), "error")
        else:
            flash(
                f"{entry.service} {'pinned to the top' if not entry.favorite else 'unpinned'}.",
                "success",
            )

        return redirect(_safe_next_url())

    @app.post("/entries/<service>/totp/new-secret")
    def regenerate_totp_secret(service: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        try:
            entry = g.vault.get_entry(g.master_password, service)
            g.vault.save_entry(
                master_password=g.master_password,
                service=entry.service,
                username=entry.username,
                password=entry.password,
                url=entry.url,
                note=entry.note,
                category=entry.category,
                tags=entry.tags,
                favorite=entry.favorite,
                password_health=entry.password_health,
                totp_secret=generate_totp_secret(),
                attachments=entry.attachments,
                allow_update=True,
            )
        except EntryNotFoundError as error:
            flash(str(error), "error")
        else:
            flash(f"Generated a new TOTP secret for {entry.service}.", "success")
        return redirect(url_for("view_entry", service=service))

    @app.post("/entries/<service>/attachments")
    def upload_attachment(service: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        upload = request.files.get("attachment_file")
        if upload is None or not upload.filename:
            flash("Choose a file to upload.", "error")
            return redirect(url_for("view_entry", service=service))

        data = upload.read()
        if len(data) > app.config["MAX_ATTACHMENT_BYTES"]:
            flash("Attachment is too large for this vault.", "error")
            return redirect(url_for("view_entry", service=service))

        try:
            g.vault.add_attachment(
                master_password=g.master_password,
                service=service,
                filename=upload.filename,
                content_type=upload.mimetype or "application/octet-stream",
                data=data,
            )
        except (EntryNotFoundError, VaultError) as error:
            flash(str(error), "error")
        else:
            flash("Attachment uploaded.", "success")
        return redirect(url_for("view_entry", service=service))

    @app.get("/entries/<service>/attachments/<attachment_id>")
    def download_attachment(service: str, attachment_id: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        try:
            attachment, data = g.vault.get_attachment(g.master_password, service, attachment_id)
        except (EntryNotFoundError, AttachmentNotFoundError) as error:
            flash(str(error), "error")
            return redirect(url_for("view_entry", service=service))

        return send_file(
            BytesIO(data),
            as_attachment=True,
            download_name=attachment["filename"],
            mimetype=attachment["content_type"],
        )

    @app.post("/entries/<service>/attachments/<attachment_id>/delete")
    def delete_attachment(service: str, attachment_id: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        try:
            g.vault.delete_attachment(g.master_password, service, attachment_id)
        except (EntryNotFoundError, AttachmentNotFoundError) as error:
            flash(str(error), "error")
        else:
            flash("Attachment deleted.", "success")
        return redirect(url_for("view_entry", service=service))

    @app.get("/entries/<service>")
    def view_entry(service: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        try:
            entry = g.vault.get_entry(g.master_password, service)
        except EntryNotFoundError as error:
            flash(str(error), "error")
            return redirect(url_for("dashboard"))

        reveal = request.args.get("reveal") == "1"
        audit_events = g.vault.list_audit_events(g.master_password, service=entry.service, limit=8)
        totp_data = _build_totp_payload(entry)
        return render_template(
            "entry_detail.html",
            entry=entry,
            reveal=reveal,
            audit_events=audit_events,
            totp_data=totp_data,
        )

    @app.get("/transfer")
    def transfer_center() -> Any:
        if redirect_response := _require_auth():
            return redirect_response
        return render_template("transfer.html")

    @app.get("/security")
    def security_center() -> Any:
        if redirect_response := _require_auth():
            return redirect_response
        auto_lock_seconds = app.config["AUTO_LOCK_SECONDS"]
        audit_events = g.vault.list_audit_events(g.master_password, limit=14)
        return render_template(
            "security.html",
            auto_lock_seconds=auto_lock_seconds,
            audit_events=audit_events,
        )

    @app.get("/export")
    def export_vault() -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        export_bytes = g.vault.export_data(g.master_password)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        return send_file(
            BytesIO(export_bytes),
            as_attachment=True,
            download_name=f"password-shield-backup-{stamp}.json",
            mimetype="application/json",
        )

    @app.get("/autofill/export")
    def export_autofill() -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        export_bytes = g.vault.export_autofill_json(g.master_password)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        return send_file(
            BytesIO(export_bytes),
            as_attachment=True,
            download_name=f"password-shield-autofill-{stamp}.json",
            mimetype="application/json",
        )

    @app.get("/api/entries")
    def api_entries() -> Any:
        if redirect_response := _require_auth():
            return redirect_response
        return jsonify({"items": g.vault.list_api_entries(g.master_password)})

    @app.get("/api/entries/<service>/autofill")
    def api_autofill(service: str) -> Any:
        if redirect_response := _require_auth():
            return redirect_response
        try:
            payload = g.vault.get_autofill_payload(g.master_password, service)
        except EntryNotFoundError:
            return jsonify({"error": "Entry not found."}), 404

        totp_data = _build_totp_payload_from_secret(payload.get("totp_secret", ""))
        if totp_data:
            payload["totp_code"] = totp_data["code"]
            payload["totp_remaining"] = totp_data["remaining"]
        return jsonify(payload)

    @app.post("/import")
    def import_vault() -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        upload = request.files.get("backup_file")
        import_password = request.form.get("import_password", "")
        import_mode = request.form.get("import_mode", "merge")

        if upload is None or not upload.filename:
            flash("Choose a backup file to import.", "error")
            return redirect(url_for("transfer_center"))
        if not import_password:
            flash("Enter the backup file master password.", "error")
            return redirect(url_for("transfer_center"))

        try:
            stats = g.vault.import_data(
                current_master_password=g.master_password,
                import_bytes=upload.read(),
                import_password=import_password,
                mode=import_mode,
            )
        except (ImportExportFormatError, InvalidMasterPasswordError, VaultError) as error:
            flash(str(error), "error")
            return redirect(url_for("transfer_center"))

        flash(
            f"Imported {stats['imported']} entries. Added {stats['added']} and updated {stats['updated']}.",
            "success",
        )
        return redirect(url_for("dashboard"))

    @app.post("/import-csv")
    def import_csv() -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        upload = request.files.get("csv_file")
        import_mode = request.form.get("csv_mode", "merge")

        if upload is None or not upload.filename:
            flash("Choose a CSV file to import.", "error")
            return redirect(url_for("transfer_center"))

        try:
            stats = g.vault.import_csv_data(
                current_master_password=g.master_password,
                csv_bytes=upload.read(),
                mode=import_mode,
            )
        except (ImportExportFormatError, VaultError) as error:
            flash(str(error), "error")
            return redirect(url_for("transfer_center"))

        flash(
            f"CSV imported {stats['imported']} entries. Added {stats['added']} and updated {stats['updated']}.",
            "success",
        )
        return redirect(url_for("dashboard"))

    @app.post("/security/change-password")
    def change_master_password() -> Any:
        if redirect_response := _require_auth():
            return redirect_response

        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not current_password or not new_password:
            flash("Current and new master passwords are required.", "error")
            return redirect(url_for("security_center"))
        if new_password != confirm_password:
            flash("New master password confirmation did not match.", "error")
            return redirect(url_for("security_center"))

        try:
            g.vault.change_master_password(current_password, new_password)
        except (InvalidMasterPasswordError, VaultError) as error:
            flash(str(error), "error")
            return redirect(url_for("security_center"))

        _start_session(new_password)
        flash("Master password updated.", "success")
        return redirect(url_for("security_center"))

    def _require_auth() -> Any:
        if not g.vault.exists():
            flash("Set up your vault first.", "error")
            return redirect(url_for("home"))
        if not g.master_password:
            if not g.auto_locked:
                flash("Unlock your vault to continue.", "error")
            return redirect(url_for("home"))
        return None

    def _start_session(master_password: str) -> None:
        session_id = session.get("vault_session_id")
        if session_id:
            SESSION_STORE.pop(session_id, None)

        session_id = secrets.token_urlsafe(24)
        SESSION_STORE[session_id] = master_password
        session["vault_session_id"] = session_id
        session["last_activity"] = time()

    def _end_session() -> None:
        session_id = session.pop("vault_session_id", None)
        session.pop("last_activity", None)
        if session_id:
            SESSION_STORE.pop(session_id, None)

    def _entry_form_data(service: str = "") -> dict[str, Any]:
        length_raw = request.form.get("length", str(DEFAULT_PASSWORD_LENGTH))
        try:
            length = int(length_raw)
        except ValueError:
            length = DEFAULT_PASSWORD_LENGTH

        return {
            "service": request.form.get("service", service).strip(),
            "username": request.form.get("username", "").strip(),
            "password": request.form.get("password", ""),
            "url": request.form.get("url", "").strip(),
            "note": request.form.get("note", "").strip(),
            "category": request.form.get("category", "").strip(),
            "tags_input": request.form.get("tags_input", "").strip(),
            "favorite": request.form.get("favorite") == "on",
            "totp_secret": request.form.get("totp_secret", "").strip(),
            "password_health": {},
            "length": length,
            "generate_password": request.form.get("generate_password") == "on",
        }

    def _resolve_entry_password(
        form_data: dict[str, Any], existing_password: str | None = None
    ) -> str:
        if not form_data["service"]:
            raise VaultError("Service name is required.")
        if not form_data["username"]:
            raise VaultError("Username is required.")

        if form_data["generate_password"]:
            generated = generate_password(length=form_data["length"])
            form_data["password"] = generated
            return generated

        if form_data["password"]:
            return form_data["password"]

        if existing_password is not None:
            return existing_password

        raise VaultError("Password is required unless you generate one.")

    def _build_password_health(password: str) -> dict[str, Any]:
        fetcher = app.config.get("PASSWORD_BREACH_FETCHER")
        return build_password_health_report(
            password=password,
            fetcher=fetcher,
            checked_at=_utc_timestamp(),
        )

    def _flash_password_health(health: dict[str, Any]) -> None:
        if health.get("breached"):
            flash(
                f"Warning: this password appears in breach data {health['breach_count']} time(s).",
                "error",
            )
        elif health.get("error"):
            flash("Password breach check could not be completed right now.", "error")

        if int(health.get("score", 0)) <= 1:
            flash("Password strength is weak. Consider a longer, more complex password.", "error")

    def _mask_password(password: str) -> str:
        return "*" * len(password)

    def _parse_tags_input(tags_input: str) -> list[str]:
        return [tag.strip() for tag in tags_input.split(",") if tag.strip()]

    def _sort_options() -> list[tuple[str, str]]:
        return [
            ("updated-desc", "Recently updated"),
            ("favorite-first", "Pinned first"),
            ("service-asc", "Service A-Z"),
            ("service-desc", "Service Z-A"),
            ("created-desc", "Newest created"),
            ("username-asc", "Username A-Z"),
            ("category-asc", "Category A-Z"),
        ]

    def _sort_entries(entries: list[Any], sort: str) -> list[Any]:
        favorites = [entry for entry in entries if entry.favorite]
        regular = [entry for entry in entries if not entry.favorite]

        def join(
            favorite_key: Any,
            regular_key: Any,
            reverse_favorites: bool = False,
            reverse_regular: bool = False,
        ) -> list[Any]:
            return sorted(favorites, key=favorite_key, reverse=reverse_favorites) + sorted(
                regular, key=regular_key, reverse=reverse_regular
            )

        if sort == "favorite-first":
            return join(lambda entry: entry.updated_at, lambda entry: entry.updated_at, True, True)
        if sort == "service-asc":
            return join(lambda entry: entry.service.casefold(), lambda entry: entry.service.casefold())
        if sort == "service-desc":
            return join(
                lambda entry: entry.service.casefold(),
                lambda entry: entry.service.casefold(),
                True,
                True,
            )
        if sort == "created-desc":
            return join(lambda entry: entry.created_at, lambda entry: entry.created_at, True, True)
        if sort == "username-asc":
            return join(lambda entry: entry.username.casefold(), lambda entry: entry.username.casefold())
        if sort == "category-asc":
            return join(
                lambda entry: (entry.category.casefold(), entry.service.casefold()),
                lambda entry: (entry.category.casefold(), entry.service.casefold()),
            )
        return join(lambda entry: entry.updated_at, lambda entry: entry.updated_at, True, True)

    def _parse_positive_int(raw_value: str, default: int) -> int:
        try:
            value = int(raw_value)
        except (TypeError, ValueError):
            return default
        return value if value > 0 else default

    def _dashboard_url(**updates: Any) -> str:
        params = {
            "q": request.args.get("q", ""),
            "sort": request.args.get("sort", "updated-desc"),
            "page": request.args.get("page", "1"),
        }
        params.update(updates)
        if params.get("page") in {"", None}:
            params.pop("page", None)
        return url_for("dashboard", **params)

    def _safe_next_url() -> str:
        next_url = request.form.get("next", "")
        return next_url if next_url.startswith("/") else url_for("dashboard")

    def _health_class(score: int | str) -> str:
        try:
            value = int(score)
        except (TypeError, ValueError):
            value = 0
        if value <= 1:
            return "health-weak"
        if value == 2:
            return "health-fair"
        if value == 3:
            return "health-strong"
        return "health-very-strong"

    def _entry_to_form(entry: Any) -> dict[str, Any]:
        return {
            "service": entry.service,
            "username": entry.username,
            "password": "",
            "url": entry.url,
            "note": entry.note,
            "category": entry.category,
            "tags_input": ", ".join(entry.tags or []),
            "favorite": entry.favorite,
            "totp_secret": entry.totp_secret,
            "password_health": entry.password_health,
            "length": DEFAULT_PASSWORD_LENGTH,
            "generate_password": False,
        }

    def _build_totp_payload(entry: Any) -> dict[str, Any] | None:
        return _build_totp_payload_from_secret(getattr(entry, "totp_secret", ""))

    return app


def _build_totp_payload_from_secret(secret: str) -> dict[str, Any] | None:
    if not secret:
        return None
    try:
        code, remaining = generate_totp_code(secret)
    except ValueError:
        return {"code": "Invalid secret", "remaining": 0}
    return {"code": code, "remaining": remaining}


def _utc_timestamp() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
