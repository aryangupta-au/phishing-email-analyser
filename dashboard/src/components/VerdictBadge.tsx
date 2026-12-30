const COLOURS: Record<string, string> = {
  "High confidence phishing": "#7a1f1f",
  "Likely phishing": "#b45309",
  Suspicious: "#a16207",
  "Low risk": "#166534",
};

export function VerdictBadge({ verdict, score }: { verdict: string; score: number }) {
  return (
    <span
      className="verdict-badge"
      style={{ background: COLOURS[verdict] ?? "#334155" }}
      title={`Risk score ${score} of 100`}
    >
      {verdict} · {score}
    </span>
  );
}
