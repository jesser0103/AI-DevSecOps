import type { DashboardResponse, PolicyReportViolation } from '../api/types';

export type PostureLevel = 'strong' | 'good' | 'attention' | 'critical';

export interface PostureSummary {
  score: number;
  level: PostureLevel;
  label: string;
  headline: string;
  detail: string;
  blocking: number;
  totalFindings: number;
  suppressed: number;
  blockingRepositories: number;
  complianceRate: number;
  evidenceRate: number | null;
  evidenceTotal: number;
}

const LEVEL_LABELS: Record<PostureLevel, string> = {
  strong: 'Strong posture',
  good: 'Good posture',
  attention: 'Needs attention',
  critical: 'Critical attention',
};

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function levelFor(score: number): PostureLevel {
  if (score >= 90) return 'strong';
  if (score >= 75) return 'good';
  if (score >= 50) return 'attention';
  return 'critical';
}

export function derivePosture(data: DashboardResponse): PostureSummary {
  const blocking = data.repositories.reduce(
    (total, repository) => total + repository.blocking_findings,
    0,
  );
  const totalFindings = data.repositories.reduce(
    (total, repository) => total + repository.total_findings,
    0,
  );
  const suppressed = data.repositories.reduce(
    (total, repository) => total + repository.suppressed_findings,
    0,
  );
  const blockingRepositories = data.repositories.filter(
    (repository) => repository.blocking_findings > 0,
  ).length;
  const policy = data.policy_reports;
  const evidenceTotal = data.evidence.verified + data.evidence.invalid;

  let score = 100;
  score -= Math.min(52, blocking * 18);
  score -= Math.min(20, policy.failing_reports * 10 + (policy.errored_checks > 0 ? 6 : 0));
  score -= Math.min(40, data.evidence.invalid * 20);
  score -= Math.min(8, data.expiring_overrides.length * 2);
  if (data.model_drift) score -= 8;
  // Keep the score aligned with the verdict headline: invalid evidence or
  // blocking findings must never present as a healthy overall posture.
  if (data.evidence.invalid > 0) {
    score = Math.min(score, 59);
  } else if (blocking > 0) {
    score = Math.min(score, 70);
  } else if (policy.failing_reports > 0 || policy.errored_checks > 0) {
    score = Math.min(score, 84);
  }
  score = clamp(Math.round(score), 0, 100);

  const level = levelFor(score);
  const complianceRate =
    policy.total_reports > 0
      ? Math.round((policy.compliant_reports / policy.total_reports) * 100)
      : 100;
  const evidenceRate =
    evidenceTotal > 0 ? Math.round((data.evidence.verified / evidenceTotal) * 100) : null;

  let headline: string;
  if (blocking > 0 && data.evidence.invalid > 0) {
    headline = `${blocking} blocking finding${blocking === 1 ? '' : 's'} and invalid evidence`;
  } else if (blocking > 0) {
    headline = `${blocking} blocking finding${blocking === 1 ? ' requires' : 's require'} attention`;
  } else if (data.evidence.invalid > 0) {
    headline = `${data.evidence.invalid} evidence record${data.evidence.invalid === 1 ? ' has' : 's have'} failed verification`;
  } else if (policy.failing_reports > 0 || policy.errored_checks > 0) {
    headline = 'Policy checks need review';
  } else if (data.expiring_overrides.length > 0) {
    headline = `${data.expiring_overrides.length} override${data.expiring_overrides.length === 1 ? '' : 's'} expire this week`;
  } else if (data.repositories.length === 0) {
    headline = 'No repositories registered yet';
  } else {
    headline = 'No blocking findings or integrity failures';
  }

  const detailParts: string[] = [];
  if (data.repositories.length > 0) {
    detailParts.push(
      `${blockingRepositories} of ${data.repositories.length} repositor${data.repositories.length === 1 ? 'y' : 'ies'} blocked`,
    );
  }
  if (policy.total_reports > 0) {
    detailParts.push(`${policy.compliant_reports}/${policy.total_reports} policy reports compliant`);
  }
  if (evidenceTotal > 0) {
    detailParts.push(`${data.evidence.verified}/${evidenceTotal} evidence digests verified`);
  }
  if (detailParts.length === 0) {
    detailParts.push('Awaiting the first scan and policy report for this tenant');
  }

  return {
    score,
    level,
    label: LEVEL_LABELS[level],
    headline,
    detail: `${detailParts.join(' · ')}.`,
    blocking,
    totalFindings,
    suppressed,
    blockingRepositories,
    complianceRate,
    evidenceRate,
    evidenceTotal,
  };
}

export function daysUntil(value: string, now: number = Date.now()): number {
  const target = new Date(value).getTime();
  if (Number.isNaN(target)) return 0;
  return Math.ceil((target - now) / 86_400_000);
}

export function formatDaysRemaining(value: string, now: number = Date.now()): string {
  const days = daysUntil(value, now);
  if (days < 0) return `${Math.abs(days)}d overdue`;
  if (days === 0) return 'Expires today';
  if (days === 1) return 'Expires tomorrow';
  return `Expires in ${days}d`;
}

export function countViolationsByResult(
  violations: PolicyReportViolation[],
): { fail: number; warn: number; error: number; other: number } {
  const counts = { fail: 0, warn: 0, error: 0, other: 0 };
  for (const violation of violations) {
    if (violation.result === 'fail') counts.fail += 1;
    else if (violation.result === 'warn') counts.warn += 1;
    else if (violation.result === 'error') counts.error += 1;
    else counts.other += 1;
  }
  return counts;
}
