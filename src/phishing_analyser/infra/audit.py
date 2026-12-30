"""Append-only audit log helper."""
from __future__ import annotations
import sqlite3


def record(conn: sqlite3.Connection, actor: str, action: str, entity: str,
           entity_id: object = "", detail: str = "", now: str = "") -> None:
    conn.execute(
        "INSERT INTO audit_log(actor, action, entity, entity_id, detail, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (actor, action, entity, str(entity_id), detail, now))
