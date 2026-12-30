import { useCallback, useEffect, useState } from "react";
import { api } from "./lib/api";
import type { CaseRecord, Stats } from "./lib/types";
import { StatCard } from "./components/StatCard";
import { CasesTable } from "./components/CasesTable";
import { FindingsPanel } from "./components/FindingsPanel";

export default function App() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [cases, setCases] = useState<CaseRecord[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [error, setError] = useState<string>("");

  const refresh = useCallback(async () => {
    try {
      const [s, c] = await Promise.all([api.stats(), api.cases()]);
      setStats(s);
      setCases(c);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "failed to load");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const selected = cases.find((c) => c.id === selectedId) ?? null;
  const risky = cases.filter((c) => c.score >= 45).length;

  return (
    <main className="dashboard">
      <header>
        <h1>Phishing Email Analyser</h1>
        <p>Offline triage queue — no URL is fetched, no DNS lookup is made.</p>
      </header>
      {error ? <p role="alert">Could not reach the API: {error}</p> : null}
      <div className="stat-row">
        <StatCard label="Cases" value={stats?.totals.cases ?? "—"} />
        <StatCard label="Likely phishing or worse" value={risky} />
        <StatCard label="Average score" value={stats?.totals.avg_score ?? "—"} />
        <StatCard label="Quarantined (malformed)" value={stats?.quarantined ?? "—"} />
      </div>
      <CasesTable cases={cases} selectedId={selectedId} onSelect={setSelectedId} />
      {selected ? <FindingsPanel record={selected} /> : null}
    </main>
  );
}
