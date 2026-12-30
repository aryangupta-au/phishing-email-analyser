# REST API

Base URL when running locally: `http://127.0.0.1:8765`
Start it with `python -m phishing_analyser --db cases.db serve`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Liveness check |
| GET | `/api/stats` | Verdict/status counts, top sender domains, daily trend |
| GET | `/api/cases?verdict=&status=&min_score=` | Case queue, highest score first |
| GET | `/api/cases/<id>` | One case with findings, URLs, attachments, notes |
| POST | `/api/cases/import` | `{"filename", "eml", "actor"}` — analyse + persist (201) |
| POST | `/api/analyse` | `{"eml"}` — analyse only, nothing persisted |
| POST | `/api/cases/<id>/status` | Workflow transition (validated) |
| POST | `/api/cases/<id>/assign` | Set assignee |
| POST | `/api/cases/<id>/notes` | Add analyst note |
| GET | `/api/cases/<id>/report?format=json\|html` | Exportable report |
| GET/POST | `/api/lists` | Allow/block list entries |
| DELETE | `/api/lists/<id>` | Remove a list entry |
| GET | `/api/quarantine` | Malformed messages held back from import |
| GET | `/api/audit` | Append-only audit trail |

Errors are JSON: `{"error": "..."}` with 400 (bad request / invalid
transition), 404 (unknown case/route) or 422 (malformed email on the
analyse-only endpoint; imports quarantine instead of failing).
