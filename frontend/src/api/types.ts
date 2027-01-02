export interface CsrfResponse {
  csrf_token: string;
}

export interface AuthConfig {
  oidc_enabled: boolean;
  dev_login_enabled: boolean;
}

export interface AuditEvent {
  id: string;
  actor: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  detail: Record<string, string | number | boolean | null>;
  created_at: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface MeResponse {
  subject: string;
  email: string | null;
}

export interface TenantMembership {
  slug: string;
  name: string;
  role: string;
}

export interface RepositoryRisk {
  repository: string;
  total_findings: number;
  blocking_findings: number;
  suppressed_findings: number;
  last_scan_commit: string | null;
  last_scan_decision: string | null;
  evidence_verified: boolean | null;
}

export interface BlockingFinding {
  id: string;
  repository: string;
  rule_id: string;
  severity: string;
  title: string;
  file: string;
  line: number;
  commit_sha: string;
  receipt_id: string | null;
  remediation_status: string;
}

export interface ExpiringOverride {
  id: string;
  repository: string | null;
  rule_id: string;
  owner: string;
  expires_at: string;
}

export interface ModelUsage {
  name: string;
  digest: string | null;
  policy_version: string | null;
  scans: number;
}

export interface EvidenceSummary {
  verified: number;
  invalid: number;
}

export interface PolicyReportCounts {
  passed: number;
  failed: number;
  warned: number;
  errored: number;
  skipped: number;
  total: number;
}

export interface PolicyReportNamespaceSummary {
  namespace: string | null;
  reports: number;
  failing_reports: number;
  failed_checks: number;
  warned_checks: number;
  errored_checks: number;
}

export interface PolicyReportViolation {
  report: string;
  namespace: string | null;
  policy: string;
  rule: string;
  result: string;
  severity: string | null;
  message: string;
  scope_kind: string | null;
  scope_name: string | null;
  scope_namespace: string | null;
}

export interface PolicyReportDashboard {
  total_reports: number;
  compliant_reports: number;
  failing_reports: number;
  error_reports: number;
  failed_checks: number;
  warned_checks: number;
  errored_checks: number;
  violations: PolicyReportViolation[];
  namespaces: PolicyReportNamespaceSummary[];
}

export interface DashboardResponse {
  tenant: string;
  generated_at: string;
  repositories: RepositoryRisk[];
  blocking_findings: BlockingFinding[];
  expiring_overrides: ExpiringOverride[];
  llm_invocations: number;
  models: ModelUsage[];
  model_drift: boolean;
  evidence: EvidenceSummary;
  policy_reports: PolicyReportDashboard;
}

export interface RepositoryRecord {
  id: string;
  slug: string;
  default_branch: string;
  created_at: string;
}

export interface MemberRecord {
  id: string;
  subject: string;
  role: string;
  created_at: string;
}

export interface ScanJob {
  id: string;
  repository: string;
  commit_sha: string;
  status: string;
  attempts: number;
  error: string | null;
  decision: string | null;
  evidence_id: string | null;
  evidence_verified: boolean | null;
  created_at: string;
  updated_at: string;
}

export interface ScanModelMetadata {
  name: string;
  digest?: string;
  policy_version?: string;
}

export interface FindingRecord {
  id: string;
  repository: string;
  rule_id: string;
  severity: string;
  category: string;
  title: string;
  message: string;
  file: string;
  line: number;
  remediation: string;
  fingerprint: string;
  status: string;
  remediation_status: string;
  scan_job_id: string;
  commit_sha: string;
  receipt_id: string | null;
  created_at: string;
}

export interface OverrideRecord {
  id: string;
  repository: string | null;
  rule_id: string;
  file_pattern: string;
  owner: string;
  reason: string;
  ticket: string;
  expires_at: string;
  created_by: string;
  created_at: string;
  revoked_at: string | null;
}

export interface VerifyResponse {
  valid: boolean;
  decision: string | null;
  errors: string[];
}

export interface ArtifactRecord {
  id: string;
  scan_job_id: string;
  repository: string;
  commit_sha: string;
  kind: string;
  media_type: string;
  digest: string;
  size_bytes: number;
  created_at: string;
  download_url: string;
}

export type ReceiptPayload = Record<string, unknown>;

export interface PolicyReportScope {
  api_version: string | null;
  kind: string | null;
  name: string | null;
  namespace: string | null;
}

export interface PolicyReportResult {
  policy: string;
  rule: string;
  result: string;
  severity: string | null;
  message: string;
}

export interface PolicyReportSummary {
  id: string;
  api_version: string;
  kind: string;
  namespace: string | null;
  name: string;
  scope: PolicyReportScope;
  counts: PolicyReportCounts;
  report_digest: string;
  received_by: string;
  received_at: string;
  updated_at: string;
}

export interface PolicyReportDetail extends PolicyReportSummary {
  results: PolicyReportResult[];
}
