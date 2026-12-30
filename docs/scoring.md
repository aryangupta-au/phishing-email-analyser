# Scoring model

Each finding carries a weight; the score is the capped sum (0–100).

| Band | Score | Meaning |
| --- | --- | --- |
| Low risk | 0–19 | No strong phishing signals found |
| Suspicious | 20–44 | Some signals; analyst review advised |
| Likely phishing | 45–69 | Multiple independent signals agree |
| High confidence phishing | 70–100 | Treat as phishing unless proven otherwise |

(Scores 40–44 sit in "Suspicious" — the gap is deliberate so a single
medium signal cannot tip a message into "Likely phishing".)

Representative weights: SPF/DMARC fail 25, DKIM fail 20, Reply-To domain
mismatch 20, display-name brand spoof 25, brand-in-subdomain URL 30,
IP-literal URL 25, executable or double-extension attachment 35,
macro-enabled Office file 25, urgency/credential/payment language
6–8 per phrase group with per-category caps so keyword stuffing alone
cannot reach the top band.

Weights are hand-tuned heuristics for triage, not probabilities. They
are intentionally transparent — see `analysis/` — so an analyst can
argue with any individual number.
