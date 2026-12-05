// Mirrors forensics/serializers.py.
export type Status = "queued" | "analyzing" | "enriching" | "completed" | "failed";
export type Verdict = "pending" | "clean" | "suspicious" | "phishing" | "malicious";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Category = "header" | "routing" | "auth" | "spoofing" | "url" | "domain" | "attachment" | "yara" | "virustotal" | "content";

export interface User { username: string; display_name: string; is_staff: boolean }

export interface EmailListItem {
  id: string;
  case_reference: string;
  original_filename: string;
  file_type: "eml" | "msg";
  status: Status;
  verdict: Verdict;
  risk_score: number;
  subject: string;
  from_address: string;
  sent_date: string | null;
  created_at: string;
  analyzed_at: string | null;
  uploaded_by: string;
}

export interface Finding { id: number; category: Category; severity: Severity; title: string; description: string; evidence: Record<string, unknown>; score: number }

export interface YaraMatch { rule: string; namespace: string; tags: string[]; meta: Record<string, string>; strings?: { identifier: string; offset: number }[] }

export interface Attachment {
  id: number; filename: string; content_type: string; detected_type: string; size: number;
  md5: string; sha1: string; sha256: string; yara_matches: YaraMatch[];
  virustotal: Record<string, unknown>; is_suspicious: boolean;
}

export interface UrlIndicator { indicator: string; detail: string; score: number }
export interface ExtractedUrl {
  id: number; url: string; unwrapped_url: string; domain: string; registered_domain: string;
  source: "text" | "html" | "attachment" | "header"; anchor_text: string; indicators: UrlIndicator[];
  virustotal: Record<string, unknown>; is_suspicious: boolean;
}

export interface Hop {
  hop: number; raw: string; from: string; by: string; with: string; id: string; for: string;
  from_ip: string; timestamp: string | null; delay_seconds: number | null;
}

export interface AuthResult { method: string; result: string; props: Record<string, string>; reason: string; raw: string }
export interface Authentication {
  authserv_id?: string;
  spf?: { result: string; mailfrom_domain?: string; aligned?: boolean };
  dkim?: { results: { result: string; domain: string; selector: string }[]; signatures: unknown[]; aligned?: boolean };
  dmarc?: { result: string; policy?: string };
  from_domain?: string;
  dmarc_alignment_pass?: boolean;
  all_authentication_results?: { authserv_id: string; results: AuthResult[] }[];
  untrusted_authentication_results?: number;
  live?: Record<string, unknown>;
}

export interface EmailDetail extends EmailListItem {
  notes: string; file_sha256: string; file_size: number; error: string; from_display_name: string;
  to_addresses: string[]; cc_addresses: string[]; reply_to: string; return_path: string; message_id: string;
  origin_ip: string; received_hops: Hop[]; authentication: Authentication;
  virustotal_summary: Record<string, unknown>; findings: Finding[]; attachments: Attachment[]; urls: ExtractedUrl[];
}

export interface Summary { total: number; by_verdict: Partial<Record<Verdict, number>>; by_status: Partial<Record<Status, number>> }
export interface Paginated<T> { count: number; next: string | null; previous: string | null; results: T[] }

export const VERDICT_LABEL: Record<Verdict, string> = {
  pending: "Pending", clean: "Likely clean", suspicious: "Suspicious", phishing: "Likely phishing", malicious: "Malicious",
};
export const STATUS_LABEL: Record<Status, string> = {
  queued: "Queued", analyzing: "Analysing", enriching: "Enriching", completed: "Completed", failed: "Failed",
};
export const CATEGORY_LABEL: Record<Category, string> = {
  header: "Header anomaly", routing: "Received chain", auth: "SPF / DKIM / DMARC", spoofing: "Spoofing",
  url: "URL", domain: "Suspicious domain", attachment: "Attachment", yara: "YARA match", virustotal: "VirusTotal",
  content: "Message content",
};
export const IN_PROGRESS: Status[] = ["queued", "analyzing", "enriching"];

// --- cross-email views (forensics/intel_views.py) ---
export interface CaseRow {
  case_reference: string; total: number; max_risk: number; worst_verdict: Verdict; in_progress: number;
  first_seen: string; last_activity: string; by_verdict: Record<Verdict, number>;
}
export type IndicatorType = "domain" | "url" | "ip" | "sender" | "hash";
export interface IndicatorRow {
  value: string; emails: number; max_risk: number; flagged: number; worst_verdict: Verdict; label: string;
  first_seen: string; last_seen: string;
}
export interface IndicatorResponse { type: IndicatorType; counts: Record<IndicatorType, number>; truncated: boolean; results: IndicatorRow[] }
export interface AttachmentRow extends Attachment {
  email_id: string; email_subject: string; email_verdict: Verdict; email_from: string; email_created_at: string;
}
