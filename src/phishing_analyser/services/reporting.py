"""JSON and standalone HTML report export for a case or the whole queue."""
from __future__ import annotations
import html
import json


def case_report_json(case: dict) -> str:
    return json.dumps({"case": case}, indent=2, ensure_ascii=False)


def summary_report_json(stats: dict, cases: list[dict]) -> str:
    return json.dumps({"stats": stats, "cases": cases}, indent=2,
                      ensure_ascii=False)


def case_report_html(case: dict) -> str:
    e = html.escape
    finding_rows = "".join(
        f"<tr><td>{e(f['severity'])}</td><td>{f['weight']}</td>"
        f"<td>{e(f['title'])}</td><td>{e(f['detail'])}</td>"
        f"<td><code>{e(f.get('evidence', ''))}</code></td></tr>"
        for f in case.get("findings", []))
    url_items = "".join(f"<li><code>{e(u['defanged'])}</code></li>"
                        for u in case.get("urls", [])) or "<li>None</li>"
    att_items = "".join(
        f"<li>{e(a['filename'])} ({e(a['content_type'])}, {a['size']} bytes,"
        f" sha256 <code>{e(a['sha256'][:16])}…</code>)</li>"
        for a in case.get("attachments", [])) or "<li>None</li>"
    note_items = "".join(
        f"<li><strong>{e(n['author'])}</strong> ({e(n['created_at'])}): "
        f"{e(n['body'])}</li>" for n in case.get("notes", [])) or "<li>None</li>"
    return f"""<!DOCTYPE html>
<html lang="en-AU"><head><meta charset="utf-8">
<title>Case {case['id']} — {e(case['subject'])}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#1c2430}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccd;
padding:.4rem;text-align:left;vertical-align:top}}
.badge{{background:#7a1f1f;color:#fff;padding:.2rem .6rem;border-radius:1rem}}
code{{word-break:break-all}}</style></head><body>
<h1>Phishing case #{case['id']}</h1>
<p><span class="badge">{e(case['verdict'])} · score {case['score']}/100</span></p>
<p><strong>Subject:</strong> {e(case['subject'])}<br>
<strong>Sender:</strong> {e(case['sender'])}<br>
<strong>Status:</strong> {e(case['status'])} ·
<strong>Assignee:</strong> {e(case.get('assignee') or 'unassigned')}</p>
<h2>Findings (explainable score)</h2>
<table><tr><th>Severity</th><th>Weight</th><th>Finding</th><th>Why it matters</th>
<th>Evidence (defanged)</th></tr>{finding_rows}</table>
<h2>URLs (defanged — do not visit)</h2><ul>{url_items}</ul>
<h2>Attachments (hashed, never opened)</h2><ul>{att_items}</ul>
<h2>Analyst notes</h2><ul>{note_items}</ul>
<p><small>Generated offline by Phishing Email Analyser. No URL was fetched
and no DNS lookup was performed.</small></p>
</body></html>"""
