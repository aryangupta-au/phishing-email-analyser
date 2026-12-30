"""Platform service: case workflow, lists, stats and audit on top of the repo."""
from __future__ import annotations
from datetime import datetime, timezone
from ..analysis.engine import analyse_email
from ..infra import audit
from ..infra.db import connect
from ..infra.repository import Repository
from .parser import MalformedEmailError, parse_email_bytes

STATUSES = ("new", "triaging", "confirmed_phishing", "benign", "escalated", "closed")
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("triaging", "confirmed_phishing", "benign", "escalated"),
    "triaging": ("confirmed_phishing", "benign", "escalated", "closed"),
    "confirmed_phishing": ("escalated", "closed"),
    "benign": ("closed", "triaging"),
    "escalated": ("confirmed_phishing", "benign", "closed"),
    "closed": ("triaging",),  # reopen
}


class WorkflowError(ValueError):
    pass


def _now(now: str | None) -> str:
    return now or datetime.now(timezone.utc).isoformat(timespec="seconds")


class Platform:
    def __init__(self, db_path: str = ":memory:"):
        self.conn = connect(db_path)
        self.repo = Repository(self.conn)

    # -- ingestion -----------------------------------------------------
    def analyse_only(self, data: bytes) -> dict:
        """Analyse without persisting (used by the /api/analyse endpoint)."""
        email = parse_email_bytes(data)
        result = analyse_email(email, self.repo.list_values("allow"),
                               self.repo.list_values("block"))
        return result.to_dict()

    def import_email(self, data: bytes, filename: str = "message.eml",
                     actor: str = "analyst", now: str | None = None) -> dict:
        stamp = _now(now)
        try:
            email = parse_email_bytes(data)
        except MalformedEmailError as exc:
            qid = self.repo.add_quarantine(filename, str(exc), len(data), stamp)
            audit.record(self.conn, actor, "quarantine", "quarantine", qid,
                         f"{filename}: {exc}", stamp)
            self.conn.commit()
            return {"quarantined": True, "quarantine_id": qid, "reason": str(exc),
                    "filename": filename}
        result = analyse_email(email, self.repo.list_values("allow"),
                               self.repo.list_values("block"))
        case_id = self.repo.insert_case(
            message_id=email.message_id, subject=email.subject,
            sender=email.from_address, sender_domain=email.from_domain,
            score=result.score, verdict=result.verdict, source_filename=filename,
            findings=[f.to_dict() for f in result.findings],
            urls=[u.to_dict() for u in result.urls],
            attachments=[a.to_dict() for a in email.attachments],
            summary=email.to_summary_dict(), now=stamp)
        audit.record(self.conn, actor, "import", "case", case_id,
                     f"{filename} score={result.score} verdict={result.verdict}", stamp)
        self.conn.commit()
        return {"quarantined": False, "case": self.get_case(case_id)}

    def import_many(self, items: list[tuple[str, bytes]], actor: str = "analyst",
                    now: str | None = None) -> dict:
        imported, quarantined = [], []
        for filename, data in items:
            outcome = self.import_email(data, filename, actor=actor, now=now)
            (quarantined if outcome["quarantined"] else imported).append(outcome)
        return {"imported": len(imported), "quarantined": len(quarantined),
                "cases": [o["case"]["id"] for o in imported],
                "quarantine_reasons": [o["reason"] for o in quarantined]}

    # -- cases ---------------------------------------------------------
    def list_cases(self, **filters) -> list[dict]:
        return self.repo.list_cases(**filters)

    def get_case(self, case_id: int) -> dict:
        case = self.repo.get_case(case_id)
        if case is None:
            raise WorkflowError(f"case {case_id} not found")
        case["notes"] = self.repo.list_notes(case_id)
        return case

    def update_status(self, case_id: int, status: str, actor: str = "analyst",
                      now: str | None = None) -> dict:
        if status not in STATUSES:
            raise WorkflowError(f"unknown status: {status}")
        case = self.get_case(case_id)
        if status != case["status"] and status not in TRANSITIONS[case["status"]]:
            raise WorkflowError(
                f"cannot move case from {case['status']} to {status}")
        self.repo.update_case_status(case_id, status)
        audit.record(self.conn, actor, "status_change", "case", case_id,
                     f"{case['status']} -> {status}", _now(now))
        self.conn.commit()
        return self.get_case(case_id)

    def assign(self, case_id: int, assignee: str, actor: str = "analyst",
               now: str | None = None) -> dict:
        self.get_case(case_id)
        if not assignee.strip():
            raise WorkflowError("assignee must not be empty")
        self.repo.assign_case(case_id, assignee.strip())
        audit.record(self.conn, actor, "assign", "case", case_id,
                     f"assignee={assignee.strip()}", _now(now))
        self.conn.commit()
        return self.get_case(case_id)

    def add_note(self, case_id: int, author: str, body: str,
                 now: str | None = None) -> dict:
        self.get_case(case_id)
        if not body.strip():
            raise WorkflowError("note body must not be empty")
        note_id = self.repo.add_note(case_id, author, body.strip(), _now(now))
        audit.record(self.conn, author, "note", "case", case_id,
                     f"note {note_id}", _now(now))
        self.conn.commit()
        return self.get_case(case_id)

    # -- lists ---------------------------------------------------------
    def add_list_entry(self, kind: str, value: str, reason: str = "",
                       actor: str = "analyst", now: str | None = None) -> dict:
        if kind not in ("allow", "block"):
            raise WorkflowError("kind must be 'allow' or 'block'")
        if not value.strip():
            raise WorkflowError("value must not be empty")
        entry_id = self.repo.add_list_entry(kind, value.strip(), reason, _now(now))
        audit.record(self.conn, actor, f"{kind}list_add", "list_entry", entry_id,
                     value.strip().lower(), _now(now))
        self.conn.commit()
        return {"id": entry_id, "kind": kind, "value": value.strip().lower(),
                "reason": reason}

    def remove_list_entry(self, entry_id: int, actor: str = "analyst",
                          now: str | None = None) -> bool:
        removed = self.repo.remove_list_entry(entry_id)
        if removed:
            audit.record(self.conn, actor, "list_remove", "list_entry", entry_id,
                         "", _now(now))
            self.conn.commit()
        return removed

    def list_entries(self, kind: str = "") -> list[dict]:
        return self.repo.list_entries(kind)

    def list_quarantine(self) -> list[dict]:
        return self.repo.list_quarantine()

    def list_audit(self, limit: int = 100) -> list[dict]:
        return self.repo.list_audit(limit)

    # -- stats ---------------------------------------------------------
    def stats(self) -> dict:
        return {
            "totals": self.repo.totals(),
            "verdict_counts": self.repo.verdict_counts(),
            "status_counts": self.repo.status_counts(),
            "top_sender_domains": self.repo.top_sender_domains(),
            "trend_by_day": self.repo.trend_by_day(),
            "quarantined": len(self.repo.list_quarantine()),
        }
