"""PostgreSQL / Supabase repository. Every query is parameterized.

Tables are schema-qualified rather than relying on search_path, because Supabase
poolers can reuse a connection between clients.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool, PoolTimeout

from app.repositories.base import (
    AuditEvent,
    DuplicateRecord,
    RepositoryUnavailable,
    SessionRecord,
    UserRecord,
)
from security_engine.audit_chain import compute_entry_hash
from security_engine.canonical import canonical_json

# Arbitrary fixed key. Serializes writers to the audit chain, so two concurrent
# entries can never both link to the same previous hash.
_AUDIT_CHAIN_LOCK = 7_204_113

_AUDIT_COLUMNS = """
    sequence_no, occurred_at, actor_user_id, actor_role, action, outcome, target_type,
    target_id, request_id, source_ip, rule, policy_version, details, previous_hash, entry_hash
"""


def _clean_audit_row(row: dict[str, Any]) -> dict[str, Any]:
    """Turn driver types back into the plain values the entry was hashed with."""
    row["actor_user_id"] = str(row["actor_user_id"]) if row["actor_user_id"] else None
    row["source_ip"] = str(row["source_ip"]) if row["source_ip"] else None
    return row


class PostgresRepository:
    def __init__(self, database_url: str, *, min_size: int = 1, max_size: int = 10) -> None:
        self._pool = ConnectionPool(
            database_url,
            min_size=min_size,
            max_size=max_size,
            open=False,
            timeout=5,
            # prepare_threshold=None: Supabase's transaction pooler cannot use
            # server-side prepared statements.
            kwargs={"row_factory": dict_row, "prepare_threshold": None},
        )

    def open(self) -> None:
        # wait=False: the API should start and answer 503 if the database is down,
        # then recover on its own once it comes back.
        self._pool.open(wait=False)

    def close(self) -> None:
        self._pool.close()

    @contextmanager
    def _connection(self) -> Iterator[psycopg.Connection]:
        try:
            with self._pool.connection() as connection:
                yield connection
        except (PoolTimeout, psycopg.OperationalError) as error:
            raise RepositoryUnavailable from error

    def ping(self) -> None:
        with self._connection() as connection:
            connection.execute("select 1")

    def create_user(self, username: str, password_hash: str, role: str) -> UserRecord:
        try:
            with self._connection() as connection:
                row = connection.execute(
                    """
                    insert into forensicvault.users (username, password_hash, role)
                    values (%s, %s, %s)
                    returning id, username, password_hash, role, is_active
                    """,
                    (username, password_hash, role),
                ).fetchone()
        except psycopg.errors.UniqueViolation as error:
            raise DuplicateRecord from error
        return UserRecord(**row)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select id, username, password_hash, role, is_active
                from forensicvault.users
                where username = %s
                """,
                (username,),
            ).fetchone()
        return UserRecord(**row) if row else None

    def record_login(self, user_id: UUID) -> None:
        with self._connection() as connection:
            connection.execute(
                "update forensicvault.users set last_login_at = now() where id = %s",
                (user_id,),
            )

    def create_session(self, user_id: UUID, token_hash: str, expires_at: datetime) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                insert into forensicvault.sessions (user_id, token_hash, expires_at)
                values (%s, %s, %s)
                """,
                (user_id, token_hash, expires_at),
            )

    def get_live_session(self, token_hash: str) -> SessionRecord | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select s.id as session_id, s.user_id, u.username, u.role, s.expires_at
                from forensicvault.sessions s
                join forensicvault.users u on u.id = s.user_id
                where s.token_hash = %s
                  and s.revoked_at is null
                  and s.expires_at > now()
                  and u.is_active
                """,
                (token_hash,),
            ).fetchone()
        return SessionRecord(**row) if row else None

    def revoke_session(self, token_hash: str) -> None:
        with self._connection() as connection:
            connection.execute(
                """
                update forensicvault.sessions
                set revoked_at = now()
                where token_hash = %s and revoked_at is null
                """,
                (token_hash,),
            )

    def get_case_role(self, case_id: UUID, user_id: UUID) -> str | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                select role
                from forensicvault.case_members
                where case_id = %s and user_id = %s
                """,
                (case_id, user_id),
            ).fetchone()
        return row["role"] if row else None

    def append_audit(self, event: AuditEvent) -> dict[str, Any]:
        entry = {
            "occurred_at": event.occurred_at,
            "actor_user_id": event.actor_user_id,
            "actor_role": event.actor_role,
            "action": event.action,
            "outcome": event.outcome,
            "target_type": event.target_type,
            "target_id": event.target_id,
            "request_id": event.request_id,
            "source_ip": event.source_ip,
            "rule": event.rule,
            "policy_version": event.policy_version,
            "details": event.details,
        }
        # Reject anything that cannot be stored and hashed identically, up front.
        canonical_json(event.details)

        with self._connection() as connection:
            with connection.transaction():
                connection.execute("select pg_advisory_xact_lock(%s)", (_AUDIT_CHAIN_LOCK,))
                tail = connection.execute(
                    """
                    select entry_hash
                    from forensicvault.audit_log
                    order by sequence_no desc
                    limit 1
                    """
                ).fetchone()
                previous_hash = tail["entry_hash"] if tail else None
                entry_hash = compute_entry_hash(entry, previous_hash)
                row = connection.execute(
                    f"""
                    insert into forensicvault.audit_log (
                        occurred_at, actor_user_id, actor_role, action, outcome, target_type,
                        target_id, request_id, source_ip, rule, policy_version, details,
                        previous_hash, entry_hash
                    )
                    values (
                        %(occurred_at)s, %(actor_user_id)s, %(actor_role)s, %(action)s,
                        %(outcome)s, %(target_type)s, %(target_id)s, %(request_id)s,
                        %(source_ip)s, %(rule)s, %(policy_version)s, %(details_json)s,
                        %(previous_hash)s, %(entry_hash)s
                    )
                    returning {_AUDIT_COLUMNS}
                    """,
                    {
                        **entry,
                        "details_json": Jsonb(event.details),
                        "previous_hash": previous_hash,
                        "entry_hash": entry_hash,
                    },
                ).fetchone()
        return _clean_audit_row(row)

    def list_audit(
        self, *, limit: int, before_sequence: int | None, action: str | None
    ) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                f"""
                select {_AUDIT_COLUMNS}
                from forensicvault.audit_log
                where (%(before)s::bigint is null or sequence_no < %(before)s)
                  and (%(action)s::text is null or action = %(action)s)
                order by sequence_no desc
                limit %(limit)s
                """,
                {"before": before_sequence, "action": action, "limit": limit},
            ).fetchall()
        return [_clean_audit_row(row) for row in rows]

    def iter_audit_chain(self) -> Iterator[dict[str, Any]]:
        with self._connection() as connection:
            # A named cursor streams from the server rather than loading the whole log.
            with connection.cursor(name="audit_chain_walk") as cursor:
                cursor.itersize = 1000
                cursor.execute(
                    f"select {_AUDIT_COLUMNS} from forensicvault.audit_log order by sequence_no"
                )
                for row in cursor:
                    yield _clean_audit_row(row)
