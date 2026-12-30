# Phishing Email Analyser

![Phishing Email Analyser banner](assets/banner.svg)

An offline, explainable phishing-email triage tool built by **Aryan Gupta**
(Master of Networking in Cybersecurity, Melbourne Institute of Technology).
It parses raw `.eml` messages, scores them with transparent weighted
heuristics, and manages them as analyst cases — without ever fetching a
URL, querying DNS, or opening an attachment, so it is safe to run on
hostile samples.

> **Portfolio project.** The sample messages in `sample-data/` are
> synthetic and labelled as such. This is a triage aid that explains its
> reasoning, not a replacement for a mail gateway or a trained classifier.

## What it does

- **RFC 822 / MIME parsing** — headers, text + HTML bodies, attachment
  metadata with SHA-256 hashes (bytes are hashed, never executed).
- **Header analysis** — SPF/DKIM/DMARC results from
  `Authentication-Results` (with `Received-SPF` fallback), Received-chain
  hops, Reply-To / Return-Path domain mismatch, display-name brand
  spoofing and display-name email spoofing, missing Message-ID/Date.
- **URL analysis (lexical only)** — extraction from text and HTML hrefs,
  defanging (`hxxps://paypal[.]com`), IP-literal hosts, punycode and
  non-ASCII homograph hosts, URL shorteners, userinfo (`@`) tricks,
  brand-in-subdomain, digit-swap lookalikes (`paypa1`), brand-in-path,
  frequently abused TLDs, excessive subdomains, hyphen-heavy hosts,
  plain HTTP, odd ports and very long URLs.
- **Attachment risk** — double extensions (`Invoice.pdf.exe`),
  executables/scripts, macro-enabled Office files (`.docm`, `.xlsm`),
  disk images, archives, HTML credential-harvesting attachments and
  extension/content-type mismatches.
- **Content heuristics** — capped per-category scoring for urgency,
  credential, payment, threat and secrecy language, generic greetings,
  archive-password hints and brand impersonation in the body.
- **Explainable scoring** — every signal is a finding with a weight;
  the 0–100 score is their capped sum, mapped to verdict bands
  (Low risk / Suspicious / Likely phishing / High confidence phishing).
- **Case management** — SQLite-backed queue with a validated status
  workflow (`new → triaging → confirmed_phishing / benign / escalated →
  closed`, with reopen), assignment, analyst notes and an append-only
  audit log.
- **Allowlist / blocklist** — analyst-controlled sender/domain lists;
  a blocklist hit floors the score at 85, an allowlist hit caps it at
  10, and findings are always shown either way.
- **Bulk import with quarantine** — import a whole directory of `.eml`
  files; malformed messages are quarantined with a reason instead of
  aborting the batch.
- **Reports and stats** — JSON and standalone HTML case reports
  (URLs defanged, HTML escaped), plus dashboard statistics: verdict and
  status counts, top sender domains and a per-day trend.

## Architecture

![Architecture diagram](assets/architecture.svg)

Layered Python package (`src/phishing_analyser/`), standard library only:

| Layer | Responsibility |
| --- | --- |
| `domain/` | Dataclasses, brand/shortener/TLD reference data, scoring bands |
| `analysis/` | Pure signal checks: headers, URLs, attachments, content, engine |
| `services/` | `.eml` parser, platform/case workflow, bulk importer, reporting |
| `infra/` | SQLite schema, repository (all SQL), audit log |
| `api/` | REST API on `http.server` |
| `cli/` | `argparse` command-line interface |

Plus `sql/schema.sql` (the same DDL, for review/porting), a React +
TypeScript triage dashboard in `dashboard/`, `Dockerfile` +
`docker-compose.yml`, and a GitHub Actions workflow in
`.github/workflows/ci.yml`. More detail in
[docs/architecture.md](docs/architecture.md),
[docs/scoring.md](docs/scoring.md) and [docs/api.md](docs/api.md).

![Dashboard mockup](assets/dashboard-mockup.svg)

*Dashboard mockup using the synthetic sample scores. The dashboard source
is not compiled or bundled in this repository — see
[dashboard/README.md](dashboard/README.md) to run it locally.*

## Tech stack

- **Python 3.10+ standard library only** — `email`, `sqlite3`,
  `http.server`, `argparse`, `hashlib`, `unittest`. No pip installs.
- **SQLite** persistence with a reviewed SQL schema.
- **React + TypeScript + Vite** dashboard source (not compiled here).
- **Docker / docker-compose** for the API service.
- **GitHub Actions** CI across Python 3.10–3.12.

## Setup and usage

No dependencies to install:

```bash
git clone https://github.com/aryangupta-au/phishing-email-analyser.git
cd phishing-email-analyser

# Analyse one message (nothing saved)
PYTHONPATH=src python3 -m phishing_analyser analyse sample-data/02-paypal-credential-phish.eml

# Import all synthetic samples into a case database
PYTHONPATH=src python3 -m phishing_analyser --db cases.db import sample-data/

# Work the queue
PYTHONPATH=src python3 -m phishing_analyser --db cases.db list --min-score 45
PYTHONPATH=src python3 -m phishing_analyser --db cases.db show 2
PYTHONPATH=src python3 -m phishing_analyser --db cases.db status 2 triaging
PYTHONPATH=src python3 -m phishing_analyser --db cases.db assign 2 aryan
PYTHONPATH=src python3 -m phishing_analyser --db cases.db note 2 "Headers confirm spoofed sender."
PYTHONPATH=src python3 -m phishing_analyser --db cases.db lists add block paypa1-secure-verify.xyz --reason "confirmed phish"
PYTHONPATH=src python3 -m phishing_analyser --db cases.db stats
PYTHONPATH=src python3 -m phishing_analyser --db cases.db report 2 --format html --out case-2.html
```

Sample scores: legitimate newsletter **0 (Low risk)**, PayPal credential
phish **100**, macro invoice **85**, delivery scam **100**, CEO gift-card
fraud **77** (all High confidence phishing).

### REST API

```bash
PYTHONPATH=src python3 -m phishing_analyser --db cases.db serve --port 8765
curl http://127.0.0.1:8765/health
curl http://127.0.0.1:8765/api/stats
curl "http://127.0.0.1:8765/api/cases?min_score=45"
```

Endpoints cover case import/analyse, status, assignment, notes, reports,
allow/block lists, quarantine and audit — see [docs/api.md](docs/api.md).

### Docker

```bash
docker compose up --build   # API on http://127.0.0.1:8765, data in a volume
```

## Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

116 unit tests covering the parser, each analysis module, scoring bands,
allow/block-list behaviour, the case workflow, bulk import quarantine,
statistics, reporting (including HTML escaping), the REST API over a real
socket, the CLI, and the synthetic samples' expected verdicts.

## Honest limits

- **No live verification, by design:** no URL fetching/detonation, no DNS
  or WHOIS lookups, no attachment sandboxing. A clean score means "no
  lexical/header signals found", not "proven safe".
- Authentication results are read from the receiving server's
  `Authentication-Results` header as recorded in the `.eml`; the tool
  does not re-verify DKIM signatures or SPF policies itself.
- Brand, shortener and TLD lists are small and hand-maintained, and the
  registrable-domain logic handles common two-part suffixes (e.g.
  `.com.au`) rather than the full public suffix list.
- Weights are transparent hand-tuned heuristics for triage, not
  calibrated probabilities.
- All sample mail is synthetic; attachment payloads are text
  placeholders. The dashboard is source-only and uncompiled in this repo.

## What I learned

- How much signal lives in headers alone: authentication alignment,
  Reply-To mismatch and display-name spoofing catch most BEC and brand
  impersonation before the body is even read.
- Why explainability matters in security tooling — an analyst who can
  see every weight can defend a verdict to a user or a manager.
- Defensive parsing of untrusted MIME with the standard library, and
  quarantining malformed input instead of crashing a batch.
- Designing a small layered system (domain → analysis → services →
  infra → API/CLI) so the scoring engine stays pure and unit-testable.

## Licence

MIT — see [LICENSE](LICENSE).
