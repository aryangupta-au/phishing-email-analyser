export interface Finding {
  code: string;
  category: "headers" | "url" | "attachment" | "content" | "list";
  severity: "info" | "low" | "medium" | "high" | "critical";
  weight: number;
  title: string;
  detail: string;
  evidence: string;
}

export interface UrlInfo {
  url: string;
  defanged: string;
  scheme: string;
  host: string;
  registrable_domain: string;
  path: string;
}

export interface AttachmentInfo {
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
  extensions: string[];
}

export type CaseStatus =
  | "new" | "triaging" | "confirmed_phishing" | "benign" | "escalated" | "closed";

export interface CaseRecord {
  id: number;
  subject: string;
  sender: string;
  sender_domain: string;
  score: number;
  verdict: string;
  status: CaseStatus;
  assignee: string;
  findings: Finding[];
  urls: UrlInfo[];
  attachments: AttachmentInfo[];
  created_at: string;
}

export interface Stats {
  totals: { cases: number; avg_score: number; max_score: number };
  verdict_counts: Record<string, number>;
  status_counts: Record<string, number>;
  top_sender_domains: { sender_domain: string; n: number; avg_score: number }[];
  trend_by_day: { day: string; n: number; risky: number }[];
  quarantined: number;
}
