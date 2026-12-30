"""Command-line interface (argparse).

Examples
--------
    python -m phishing_analyser analyse sample-data/paypal-phish.eml
    python -m phishing_analyser --db cases.db import sample-data/
    python -m phishing_analyser --db cases.db list --min-score 45
    python -m phishing_analyser --db cases.db status 3 confirmed_phishing
    python -m phishing_analyser --db cases.db stats
    python -m phishing_analyser --db cases.db serve --port 8765
"""
from __future__ import annotations
import argparse
import json
import os
import sys
from ..api.server import serve
from ..services.importer import import_directory
from ..services.parser import MalformedEmailError
from ..services.platform import Platform, WorkflowError
from ..services.reporting import case_report_html, case_report_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="phishing-analyser",
                                     description="Offline phishing email analysis")
    parser.add_argument("--db", default="phishing-cases.db",
                        help="SQLite database path (default: phishing-cases.db)")
    parser.add_argument("--actor", default="analyst", help="name recorded in audit log")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyse", help="analyse one .eml without saving")
    p.add_argument("file")

    p = sub.add_parser("import", help="import a .eml file or a directory of them")
    p.add_argument("path")

    p = sub.add_parser("list", help="list cases")
    p.add_argument("--verdict", default="")
    p.add_argument("--status", default="")
    p.add_argument("--min-score", type=int, default=None)

    p = sub.add_parser("show", help="show one case as JSON")
    p.add_argument("case_id", type=int)

    p = sub.add_parser("status", help="move a case through the workflow")
    p.add_argument("case_id", type=int)
    p.add_argument("status")

    p = sub.add_parser("assign", help="assign a case")
    p.add_argument("case_id", type=int)
    p.add_argument("assignee")

    p = sub.add_parser("note", help="add an analyst note")
    p.add_argument("case_id", type=int)
    p.add_argument("body")

    p = sub.add_parser("lists", help="manage allow/block lists")
    p.add_argument("action", choices=("list", "add", "remove"))
    p.add_argument("kind_or_id", nargs="?", default="")
    p.add_argument("value", nargs="?", default="")
    p.add_argument("--reason", default="")

    sub.add_parser("stats", help="dashboard statistics as JSON")
    sub.add_parser("quarantine", help="show quarantined malformed messages")

    p = sub.add_parser("report", help="export a case report")
    p.add_argument("case_id", type=int)
    p.add_argument("--format", choices=("json", "html"), default="json")
    p.add_argument("--out", default="")

    p = sub.add_parser("serve", help="run the REST API")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    return parser


def _print_case_summary(case: dict) -> None:
    print(f"#{case['id']}  score={case['score']:>3}  {case['verdict']:<28} "
          f"[{case['status']}]  {case['sender']}  —  {case['subject']}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    platform = Platform(args.db if args.command != "analyse" else ":memory:")
    try:
        if args.command == "analyse":
            with open(args.file, "rb") as fh:
                result = platform.analyse_only(fh.read())
            print(f"Score: {result['score']}/100 — {result['verdict']}")
            print(f"From: {result['email']['from_address']}  "
                  f"Subject: {result['email']['subject']}")
            for f in result["findings"]:
                print(f"  [{f['severity']:>8}] +{f['weight']:<3} {f['title']}"
                      + (f"  ({f['evidence']})" if f["evidence"] else ""))
            for u in result["urls"]:
                print(f"  URL (defanged): {u['defanged']}")
        elif args.command == "import":
            if os.path.isdir(args.path):
                outcome = import_directory(platform, args.path, actor=args.actor)
                print(f"Imported {outcome['imported']} case(s), quarantined "
                      f"{outcome['quarantined']} malformed message(s).")
                for case_id in outcome["cases"]:
                    _print_case_summary(platform.get_case(case_id))
            else:
                with open(args.path, "rb") as fh:
                    outcome = platform.import_email(
                        fh.read(), filename=os.path.basename(args.path),
                        actor=args.actor)
                if outcome["quarantined"]:
                    print(f"Quarantined: {outcome['reason']}")
                    return 2
                _print_case_summary(outcome["case"])
        elif args.command == "list":
            cases = platform.list_cases(verdict=args.verdict, status=args.status,
                                        min_score=args.min_score)
            for case in cases:
                _print_case_summary(case)
            print(f"{len(cases)} case(s)")
        elif args.command == "show":
            print(json.dumps(platform.get_case(args.case_id), indent=2))
        elif args.command == "status":
            _print_case_summary(platform.update_status(
                args.case_id, args.status, actor=args.actor))
        elif args.command == "assign":
            _print_case_summary(platform.assign(
                args.case_id, args.assignee, actor=args.actor))
        elif args.command == "note":
            platform.add_note(args.case_id, args.actor, args.body)
            print(f"Note added to case {args.case_id}.")
        elif args.command == "lists":
            if args.action == "list":
                for entry in platform.list_entries(args.kind_or_id):
                    print(f"#{entry['id']} {entry['kind']:<5} {entry['value']}"
                          f"  {entry['reason']}")
            elif args.action == "add":
                entry = platform.add_list_entry(args.kind_or_id, args.value,
                                                args.reason, actor=args.actor)
                print(f"Added {entry['kind']} entry #{entry['id']}: {entry['value']}")
            else:
                removed = platform.remove_list_entry(int(args.kind_or_id),
                                                     actor=args.actor)
                print("Removed." if removed else "No such entry.")
                return 0 if removed else 2
        elif args.command == "stats":
            print(json.dumps(platform.stats(), indent=2))
        elif args.command == "quarantine":
            for item in platform.list_quarantine():
                print(f"#{item['id']} {item['filename']}: {item['reason']}")
        elif args.command == "report":
            case = platform.get_case(args.case_id)
            text = (case_report_html(case) if args.format == "html"
                    else case_report_json(case))
            if args.out:
                with open(args.out, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"Report written to {args.out}")
            else:
                print(text)
        elif args.command == "serve":
            serve(platform, host=args.host, port=args.port)
    except (WorkflowError, MalformedEmailError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
