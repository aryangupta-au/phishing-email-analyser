import type { CaseRecord, CaseStatus, Stats } from "./types";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(body.error ?? `request failed: ${res.status}`);
  }
  return (await res.json()) as T;
}

export const api = {
  stats: () => request<Stats>("/api/stats"),
  cases: (minScore?: number) =>
    request<{ cases: CaseRecord[] }>(
      `/api/cases${minScore ? `?min_score=${minScore}` : ""}`,
    ).then((r) => r.cases),
  setStatus: (id: number, status: CaseStatus, actor: string) =>
    request<CaseRecord>(`/api/cases/${id}/status`, {
      method: "POST",
      body: JSON.stringify({ status, actor }),
    }),
  assign: (id: number, assignee: string, actor: string) =>
    request<CaseRecord>(`/api/cases/${id}/assign`, {
      method: "POST",
      body: JSON.stringify({ assignee, actor }),
    }),
  addNote: (id: number, author: string, body: string) =>
    request<CaseRecord>(`/api/cases/${id}/notes`, {
      method: "POST",
      body: JSON.stringify({ author, body }),
    }),
  importEml: (filename: string, eml: string, actor: string) =>
    request<{ quarantined: boolean; case?: CaseRecord; reason?: string }>(
      "/api/cases/import",
      { method: "POST", body: JSON.stringify({ filename, eml, actor }) },
    ),
};
