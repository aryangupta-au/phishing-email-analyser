# Architecture

Layered, dependency-inverted towards the domain:

- `domain/` — dataclasses (`Finding`, `ParsedEmail`, `AnalysisResult`),
  reference data (brands, shorteners, risky TLDs), domain helpers and the
  weighted scoring bands. No I/O.
- `analysis/` — pure functions over a parsed email: `headers`, `urls`,
  `attachments`, `content`, combined by `engine.analyse_email`. Every
  signal becomes a `Finding` with a weight, so the score is explainable.
- `services/` — `parser` (RFC 822/MIME via the standard library),
  `platform` (case workflow, lists, stats, audit), `importer` (bulk
  directory import with quarantine), `reporting` (JSON/HTML export).
- `infra/` — SQLite schema (`sql/schema.sql` mirrors it), repository
  (all SQL in one place) and the append-only audit log.
- `api/` — REST API on `http.server`; `cli/` — argparse front end.
  Both are thin adapters over `Platform`.
- `dashboard/` — React + TypeScript triage UI source (not compiled in
  this repo; see `dashboard/README.md`).

## Safety properties

- No network calls anywhere: URLs are analysed lexically and defanged,
  DNS is never queried, attachments are hashed but never opened or run.
- Malformed messages are quarantined with a reason instead of crashing
  a bulk import.
- Allow/block lists are analyst-controlled; a blocklist hit floors the
  score at 85, an allowlist hit caps it at 10, and findings are always
  shown either way. Blocklist wins if both match.
