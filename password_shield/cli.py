"""Command-line interface for Password Shield."""

from __future__ import annotations

import argparse
import os
import sys
from getpass import getpass
from pathlib import Path

from password_shield.security import DEFAULT_PASSWORD_LENGTH, generate_password
from password_shield.vault import (
    EntryAlreadyExistsError,
    EntryNotFoundError,
    InvalidMasterPasswordError,
    PasswordVault,
    VaultAlreadyExistsError,
    VaultError,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="password-shield",
        description="A lightweight encrypted password vault built with Python.",
    )
    parser.add_argument(
        "--vault",
        type=Path,
        help="Custom path to the encrypted vault file.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="Create a new encrypted vault.")

    add_parser = subparsers.add_parser("add", help="Add a new password entry.")
    add_parser.add_argument("service", help="Service name, for example GitHub or Gmail.")
    add_parser.add_argument("--username", required=True, help="Username or email.")
    add_parser.add_argument("--password", help="Password to store.")
    add_parser.add_argument(
        "--generate",
        action="store_true",
        help="Generate a secure password instead of typing one.",
    )
    add_parser.add_argument(
        "--length",
        type=int,
        default=DEFAULT_PASSWORD_LENGTH,
        help="Generated password length. Minimum is 12.",
    )
    add_parser.add_argument("--url", default="", help="Optional login URL.")
    add_parser.add_argument("--note", default="", help="Optional note.")
    add_parser.add_argument(
        "--update",
        action="store_true",
        help="Update the entry if the service already exists.",
    )

    subparsers.add_parser("list", help="List saved services.")

    show_parser = subparsers.add_parser("show", help="Display one password entry.")
    show_parser.add_argument("service", help="Service name to display.")
    show_parser.add_argument(
        "--reveal",
        action="store_true",
        help="Show the stored password instead of masking it.",
    )

    delete_parser = subparsers.add_parser("delete", help="Delete a password entry.")
    delete_parser.add_argument("service", help="Service name to delete.")
    delete_parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip the delete confirmation prompt.",
    )

    generate_parser = subparsers.add_parser("generate", help="Generate a strong password.")
    generate_parser.add_argument(
        "--length",
        type=int,
        default=DEFAULT_PASSWORD_LENGTH,
        help="Generated password length. Minimum is 12.",
    )
    generate_parser.add_argument(
        "--no-symbols",
        action="store_true",
        help="Generate a password using only letters and numbers.",
    )

    return parser


def resolve_master_password(confirm: bool = False) -> str:
    env_password = os.environ.get("PASSWORD_SHIELD_MASTER_PASSWORD")
    if env_password:
        return env_password

    password = getpass("Master password: ")
    if not password:
        raise VaultError("Master password cannot be empty.")

    if confirm:
        confirmation = getpass("Confirm master password: ")
        if confirmation != password:
            raise VaultError("Master passwords did not match.")

    return password


def resolve_entry_password(args: argparse.Namespace) -> str:
    if args.generate:
        return generate_password(length=args.length)
    if args.password:
        return args.password

    password = getpass("Entry password: ")
    if not password:
        raise VaultError("Entry password cannot be empty.")
    return password


def mask_password(password: str) -> str:
    if len(password) <= 4:
        return "*" * len(password)
    return "*" * (len(password) - 4) + password[-4:]


def handle_init(vault: PasswordVault) -> int:
    master_password = resolve_master_password(confirm=True)
    vault.initialize(master_password)
    print(f"Vault created at {vault.path}")
    return 0


def handle_add(args: argparse.Namespace, vault: PasswordVault) -> int:
    master_password = resolve_master_password()
    entry_password = resolve_entry_password(args)
    entry = vault.save_entry(
        master_password=master_password,
        service=args.service,
        username=args.username,
        password=entry_password,
        url=args.url,
        note=args.note,
        allow_update=args.update,
    )

    print(f"Saved entry for {entry.service}")
    if args.generate:
        print(f"Generated password: {entry.password}")
    return 0


def handle_list(vault: PasswordVault) -> int:
    master_password = resolve_master_password()
    entries = vault.list_entries(master_password)

    if not entries:
        print("Vault is empty.")
        return 0

    for entry in entries:
        print(f"{entry.service} | {entry.username}")
    return 0


def handle_show(args: argparse.Namespace, vault: PasswordVault) -> int:
    master_password = resolve_master_password()
    entry = vault.get_entry(master_password, args.service)

    print(f"Service : {entry.service}")
    print(f"Username: {entry.username}")
    print(f"Password: {entry.password if args.reveal else mask_password(entry.password)}")
    if entry.url:
        print(f"URL     : {entry.url}")
    if entry.note:
        print(f"Note    : {entry.note}")
    print(f"Created : {entry.created_at}")
    print(f"Updated : {entry.updated_at}")
    return 0


def handle_delete(args: argparse.Namespace, vault: PasswordVault) -> int:
    master_password = resolve_master_password()
    if not args.yes:
        confirmation = input(f"Delete '{args.service}'? Type 'yes' to confirm: ").strip()
        if confirmation.lower() != "yes":
            print("Delete cancelled.")
            return 0

    vault.delete_entry(master_password, args.service)
    print(f"Deleted entry for {args.service}")
    return 0


def handle_generate(args: argparse.Namespace) -> int:
    password = generate_password(length=args.length, use_symbols=not args.no_symbols)
    print(password)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    vault = PasswordVault(path=args.vault)

    try:
        if args.command == "init":
            return handle_init(vault)
        if args.command == "add":
            return handle_add(args, vault)
        if args.command == "list":
            return handle_list(vault)
        if args.command == "show":
            return handle_show(args, vault)
        if args.command == "delete":
            return handle_delete(args, vault)
        if args.command == "generate":
            return handle_generate(args)

        parser.error(f"Unknown command: {args.command}")
        return 2
    except (
        EntryAlreadyExistsError,
        EntryNotFoundError,
        InvalidMasterPasswordError,
        VaultAlreadyExistsError,
        VaultError,
    ) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

