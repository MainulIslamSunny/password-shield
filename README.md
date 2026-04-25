# Password Shield

Password Shield is a small Python Flask web app that stores passwords in an encrypted local vault. It uses a master password to derive an encryption key, then protects every saved login entry inside a single vault file.

## Features

- Create and unlock the vault from a browser
- Add, update, view, and delete saved logins from a dashboard
- Organize entries with categories and comma-separated tags
- Pin important entries to keep them at the top of the dashboard
- Search and filter entries by service, username, URL, note, category, or tag
- Sort the dashboard and page through large vaults
- Bulk-select entries and delete them from the dashboard in one action
- Show a password strength meter and breach-warning checks when passwords are saved
- Store encrypted per-entry attachments and small vault documents
- Generate TOTP / 2FA codes from saved secrets
- Copy usernames, revealed passwords, URLs, and notes to the clipboard
- Export encrypted backups and import them with merge or replace mode
- Import CSV files from other password tools
- Export autofill-ready JSON and query a local authenticated autofill API
- Change the master password from the security screen
- Keep encrypted note history and an encrypted vault audit trail
- Generate strong passwords while creating or editing entries
- Store optional URLs and notes for each login
- Keep data encrypted with Fernet and PBKDF2 key derivation
- Preserve the original CLI for terminal-based usage

## Project structure

```text
password_shield/
  __init__.py
  security.py
  vault.py
  web.py
  static/
  templates/
tests/
  test_vault.py
  test_web.py
main.py
requirements.txt
```

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Run the web app

```bash
python main.py
```

Then open `http://127.0.0.1:5000` in your browser.

## Web flow

- On first launch, create a master password
- Sign in to unlock the encrypted vault
- Add entries for services such as GitHub, Gmail, or banking apps, then label them with categories, tags, and optional pins
- Search, sort, page, bulk-select, and remove dashboard entries quickly
- Reveal, copy, edit, or delete entries from the dashboard
- Upload encrypted attachments and view TOTP codes on each entry detail screen
- Review password health details, note history, and entry audit events on the detail screen
- Generate strong passwords directly in the entry form
- Open the import/export page to download encrypted backups, restore them later, import CSV data, or export autofill JSON
- Open the security page to rotate the master password

## Optional environment variables

You can customize the web app with environment variables:

```bash
set PASSWORD_SHIELD_SECRET_KEY=replace-this-in-production
set PASSWORD_SHIELD_VAULT_PATH=C:\path\to\vault.json
set PASSWORD_SHIELD_AUTO_LOCK_SECONDS=300
set PASSWORD_SHIELD_ENTRIES_PER_PAGE=6
set PASSWORD_SHIELD_MAX_ATTACHMENT_BYTES=2097152
python main.py
```

## CLI mode

The original CLI is still available:

```bash
python -m password_shield.cli list
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Notes and safety

- The default vault location is `~/.password_shield/vault.json`
- Keep your master password safe because the vault cannot be recovered without it
- The Flask app keeps the unlocked master password in an in-memory server-side session store for the current process
- By default, the vault auto-locks after 300 seconds of inactivity
- Changing the master password re-encrypts the vault with a fresh derived key
- Breach checks use the privacy-preserving Have I Been Pwned password range API so the full password is never sent
- TOTP codes are generated locally from stored Base32 secrets
- Exported backup files are encrypted and require the original backup password during import
- CSV import accepts common columns such as `service`, `username`, `password`, `url`, `note`, `category`, `tags`, and `favorite`
- The local autofill API is available after you unlock the vault in the browser session at `/api/entries` and `/api/entries/<service>/autofill`
- Import with `merge` to combine backups into the current vault or `replace` to overwrite the current vault contents
- For real deployment beyond local use, run behind HTTPS and set a stable `PASSWORD_SHIELD_SECRET_KEY`
