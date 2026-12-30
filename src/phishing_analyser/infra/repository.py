"""Repository: all SQL for cases, notes, lists, quarantine and stats."""
from __future__ import annotations
import json
import sqlite3


class Repository:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    # -- cases ---------------------------------------------------------
    def insert_case(self, *, message_id, subject, sender, sender_domain, score,
                    verdict, source_filename, findings, urls, attachments,
                    summary, now) -> int:
        cur = self.conn.execute(
            "INSERT INTO cases(message_id, subject, sender, sender_domain, score,"
            " verdict, source_filename, findings_json, urls_json, attachments_json,"
            " summary_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (message_id, subject, sender, sender_domain, score, verdict,
             source_filename, json.dumps(findings), json.dumps(urls),
             json.dumps(attachments), json.dumps(summary), now))
        return int(cur.lastrowid)

    @staticmethod
    def _case_row(row: sqlite3.Row) -> dict:
        data = dict(row)
        for key in ("findings_json", "urls_json", "attachments_json", "summary_json"):
            data[key[:-5]] = json.loads(data.pop(key))
        return data

    def get_case(self, case_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        return self._case_row(row) if row else None

    def list_cases(self, verdict: str = "", status: str = "",
                   min_score: int | None = None, limit: int = 100) -> list[dict]:
        sql, params = "SELECT * FROM cases WHERE 1=1", []
        if verdict:
            sql += " AND verdict = ?"; params.append(verdict)
        if status:
            sql += " AND status = ?"; params.append(status)
        if min_score is not None:
            sql += " AND score >= ?"; params.append(min_score)
        sql += " ORDER BY score DESC, id DESC LIMIT ?"; params.append(limit)
        return [self._case_row(r) for r in self.conn.execute(sql, params)]

    def update_case_status(self, case_id: int, status: str) -> None:
        self.conn.execute("UPDATE cases SET status = ? WHERE id = ?", (status, case_id))

    def assign_case(self, case_id: int, assignee: str) -> None:
        self.conn.execute("UPDATE cases SET assignee = ? WHERE id = ?", (assignee, case_id))

    # -- notes ---------------------------------------------------------
    def add_note(self, case_id: int, author: str, body: str, now: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO notes(case_id, author, body, created_at) VALUES (?, ?, ?, ?)",
            (case_id, author, body, now))
        return int(cur.lastrowid)

    def list_notes(self, case_id: int) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM notes WHERE case_id = ? ORDER BY id", (case_id,))]

    # -- allow/block lists ---------------------------------------------
    def add_list_entry(self, kind: str, value: str, reason: str, now: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO list_entries(kind, value, reason, created_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(kind, value) DO UPDATE SET reason = excluded.reason",
            (kind, value.lower(), reason, now))
        row = self.conn.execute(
            "SELECT id FROM list_entries WHERE kind = ? AND value = ?",
            (kind, value.lower())).fetchone()
        return int(row["id"])

    def remove_list_entry(self, entry_id: int) -> bool:
        cur = self.conn.execute("DELETE FROM list_entries WHERE id = ?", (entry_id,))
        return cur.rowcount > 0

    def list_entries(self, kind: str = "") -> list[dict]:
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM list_entries WHERE kind = ? ORDER BY value", (kind,))
        else:
            rows = self.conn.execute("SELECT * FROM list_entries ORDER BY kind, value")
        return [dict(r) for r in rows]

    def list_values(self, kind: str) -> set[str]:
        return {r["value"] for r in self.conn.execute(
            "SELECT value FROM list_entries WHERE kind = ?", (kind,))}

    # -- quarantine / audit --------------------------------------------
    def add_quarantine(self, filename: str, reason: str, size: int, now: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO quarantine(filename, reason, size, created_at) VALUES (?, ?, ?, ?)",
            (filename, reason, size, now))
        return int(cur.lastrowid)

    def list_quarantine(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM quarantine ORDER BY id DESC")]

    def list_audit(self, limit: int = 100) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]

    # -- dashboard stats -----------------------------------------------
    def verdict_counts(self) -> dict[str, int]:
        return {r["verdict"]: r["n"] for r in self.conn.execute(
            "SELECT verdict, COUNT(*) AS n FROM cases GROUP BY verdict")}

    def status_counts(self) -> dict[str, int]:
        return {r["status"]: r["n"] for r in self.conn.execute(
            "SELECT status, COUNT(*) AS n FROM cases GROUP BY status")}

    def top_sender_domains(self, limit: int = 10) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT sender_domain, COUNT(*) AS n, ROUND(AVG(score), 1) AS avg_score"
            " FROM cases GROUP BY sender_domain ORDER BY n DESC, sender_domain LIMIT ?",
            (limit,))]

    def trend_by_day(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS n,"
            " SUM(CASE WHEN score >= 45 THEN 1 ELSE 0 END) AS risky"
            " FROM cases GROUP BY day ORDER BY day")]

    def totals(self) -> dict:
        row = self.conn.execute(
            "SELECT COUNT(*) AS cases, COALESCE(ROUND(AVG(score), 1), 0) AS avg_score,"
            " COALESCE(MAX(score), 0) AS max_score FROM cases").fetchone()
        return dict(row)
