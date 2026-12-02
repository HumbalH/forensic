"""Create a user from the command line. This is how the first admin gets made.

    python -m scripts.create_user --username alice --role admin

The password is prompted for, so it stays out of shell history.
"""

import argparse
import getpass
import re
import sys
from datetime import UTC, datetime

from app.core.config import Settings
from app.repositories.base import AuditEvent, DuplicateRecord, RepositoryUnavailable
from app.repositories.postgres import PostgresRepository
from security_engine.credentials import USERNAME_PATTERN, check_password_strength, hash_password
from security_engine.policy import Role


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a ForensicVault user.")
    parser.add_argument("--username", required=True, help="3-64 chars: a-z 0-9 . _ -")
    parser.add_argument("--role", required=True, choices=[role.value for role in Role])
    args = parser.parse_args()

    # Checked before asking for a password, with the same rule the API and database use.
    username = args.username.strip().lower()
    if not re.fullmatch(USERNAME_PATTERN, username):
        print(
            "The username must be 3 to 64 characters: lower-case letters, digits, '.', '_' or '-'.",
            file=sys.stderr,
        )
        return 1

    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Confirm password: "):
        print("Passwords do not match.", file=sys.stderr)
        return 1

    strength = check_password_strength(password)
    if not strength.ok:
        print(strength.reason, file=sys.stderr)
        return 1

    settings = Settings()
    repository = PostgresRepository(settings.database_url.get_secret_value(), max_size=1)
    repository.open()
    try:
        user = repository.create_user(username, hash_password(password), args.role)
        repository.append_audit(
            AuditEvent(
                occurred_at=datetime.now(UTC),
                action="user.create",
                outcome="success",
                target_type="user",
                target_id=str(user.id),
                rule="password.ok",
                details={"username": user.username, "role": args.role, "source": "cli"},
            )
        )
    except DuplicateRecord:
        print("That username is already taken.", file=sys.stderr)
        return 1
    except RepositoryUnavailable:
        print("Could not reach the database. Check DATABASE_URL.", file=sys.stderr)
        return 1
    finally:
        repository.close()

    print(f"Created {args.role} '{user.username}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
