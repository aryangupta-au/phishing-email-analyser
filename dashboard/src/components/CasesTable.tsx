import type { CaseRecord } from "../lib/types";
import { VerdictBadge } from "./VerdictBadge";

interface Props {
  cases: CaseRecord[];
  selectedId: number | null;
  onSelect: (id: number) => void;
}

export function CasesTable({ cases, selectedId, onSelect }: Props) {
  if (cases.length === 0) {
    return <p>No cases yet. Import an .eml file to start triage.</p>;
  }
  return (
    <table className="cases-table">
      <thead>
        <tr>
          <th>Case</th><th>Verdict</th><th>Sender</th>
          <th>Subject</th><th>Status</th><th>Assignee</th>
        </tr>
      </thead>
      <tbody>
        {cases.map((c) => (
          <tr
            key={c.id}
            className={c.id === selectedId ? "selected" : ""}
            onClick={() => onSelect(c.id)}
          >
            <td>#{c.id}</td>
            <td><VerdictBadge verdict={c.verdict} score={c.score} /></td>
            <td>{c.sender}</td>
            <td>{c.subject}</td>
            <td>{c.status.replaceAll("_", " ")}</td>
            <td>{c.assignee || "unassigned"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
