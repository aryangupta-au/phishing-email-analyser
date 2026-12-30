import type { CaseRecord } from "../lib/types";

/** Shows the explainable score: every finding and its weight. */
export function FindingsPanel({ record }: { record: CaseRecord }) {
  return (
    <section className="findings-panel" aria-label={`Findings for case ${record.id}`}>
      <h2>Case #{record.id} — why this score?</h2>
      <ul>
        {record.findings.map((f) => (
          <li key={`${f.code}-${f.evidence}`}>
            <strong>[{f.severity}] +{f.weight}</strong> {f.title}
            <br />
            <span>{f.detail}</span>
            {f.evidence ? (
              <>
                <br />
                <code>{f.evidence}</code>
              </>
            ) : null}
          </li>
        ))}
      </ul>
      <h3>URLs (defanged — do not visit)</h3>
      <ul>
        {record.urls.length === 0 ? <li>None</li> : null}
        {record.urls.map((u) => (
          <li key={u.url}><code>{u.defanged}</code></li>
        ))}
      </ul>
      <h3>Attachments (hashed, never opened)</h3>
      <ul>
        {record.attachments.length === 0 ? <li>None</li> : null}
        {record.attachments.map((a) => (
          <li key={a.sha256}>
            {a.filename} ({a.content_type}, {a.size} bytes, sha256{" "}
            <code>{a.sha256.slice(0, 16)}…</code>)
          </li>
        ))}
      </ul>
    </section>
  );
}
