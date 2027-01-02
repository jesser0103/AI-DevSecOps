import { Link, useParams } from 'react-router-dom';
import type { BlockingFinding, DashboardResponse } from '../api/types';
import { Meter, PostureRing, SegmentedBar } from '../components/charts';
import {
  ActivityIcon,
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckCircleIcon,
  ClockIcon,
  CpuIcon,
  FingerprintIcon,
  LockIcon,
  PolicyIcon,
  RefreshIcon,
  RepositoryIcon,
  ShieldAlertIcon,
  ShieldIcon,
  SlidersIcon,
} from '../components/icons';
import {
  Badge,
  EmptyState,
  ErrorPanel,
  MetricCard,
  MiniStat,
  SectionCard,
  SeverityBadge,
  Spinner,
} from '../components/ui';
import { auditEventVisual } from '../lib/audit';
import { dashboardErrorMessage, useAuditEvents, useDashboard } from '../lib/dashboard';
import { formatRelativeTime, formatTimestamp } from '../lib/format';
import {
  derivePosture,
  type PostureLevel,
  type PostureSummary,
} from '../lib/posture';

function OverviewSkeleton() {
  return (
    <div className="space-y-6" aria-busy="true" aria-label="Loading tenant overview">
      <div className="panel h-64 animate-pulse bg-paper" />
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }, (_, index) => (
          <div key={index} className="panel h-40 animate-pulse bg-paper" />
        ))}
      </div>
      <div className="panel h-72 animate-pulse bg-paper" />
    </div>
  );
}

const verdictPalettes: Record<
  PostureLevel,
  { box: string; icon: string; badge: 'success' | 'warning' | 'danger' }
> = {
  strong: {
    box: 'border-pine/25 bg-pine/[0.06]',
    icon: 'text-pine',
    badge: 'success',
  },
  good: {
    box: 'border-mintink/25 bg-mintink/[0.06]',
    icon: 'text-mintink',
    badge: 'success',
  },
  attention: {
    box: 'border-brass/35 bg-brass/[0.1]',
    icon: 'text-brass-ink',
    badge: 'warning',
  },
  critical: {
    box: 'border-seal/25 bg-seal/[0.06]',
    icon: 'text-seal',
    badge: 'danger',
  },
};

function VerdictIcon({ level }: { level: PostureLevel }) {
  if (level === 'strong' || level === 'good') {
    return <CheckCircleIcon className="h-5 w-5" />;
  }
  if (level === 'attention') {
    return <AlertTriangleIcon className="h-5 w-5" />;
  }
  return <ShieldAlertIcon className="h-5 w-5" />;
}

function PostureHero({
  data,
  posture,
  isFetching,
  onRefresh,
}: {
  data: DashboardResponse;
  posture: PostureSummary;
  isFetching: boolean;
  onRefresh: () => void;
}) {
  const palette = verdictPalettes[posture.level];
  return (
    <section id="overview" className="panel scroll-mt-24 overflow-hidden">
      <div className="h-1 w-full bg-pine" aria-hidden="true" />
      <div className="p-6 sm:p-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="eyebrow shrink-0 whitespace-nowrap text-pine">Tenant overview</span>
            <span className="hidden h-1 w-1 rounded-full bg-rule sm:inline-block" />
            <span className="font-mono text-[11px] text-muted">
              Generated {formatTimestamp(data.generated_at)}
            </span>
          </div>
          <div className="flex items-center gap-3">
            {isFetching ? (
              <span className="flex items-center gap-1.5 text-[11px] font-medium text-pine" role="status">
                <Spinner className="h-3.5 w-3.5" />
                Syncing
              </span>
            ) : null}
            <button
              type="button"
              onClick={onRefresh}
              disabled={isFetching}
              className="btn-secondary h-9 px-3 text-xs"
            >
              <RefreshIcon className={isFetching ? 'h-3.5 w-3.5 animate-spin' : 'h-3.5 w-3.5'} />
              Refresh
            </button>
          </div>
        </div>

        <div className="mt-6 grid gap-8 xl:grid-cols-[minmax(0,1fr)_auto] xl:items-center">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-3">
              <h1 className="min-w-0 truncate font-display text-4xl font-medium tracking-tight text-ink sm:text-5xl">
                {data.tenant}
              </h1>
              <Badge tone={palette.badge} className="text-xs">
                {posture.label}
              </Badge>
            </div>
            <p className="mt-3 max-w-2xl text-[15px] leading-6 text-muted">
              Latest repository risk, evidence integrity, and Kubernetes admission policy posture
              for this workspace.
            </p>
            <div
              className={`mt-6 flex max-w-2xl items-start gap-3 rounded border-l-4 px-4 py-3.5 ${palette.box}`}
            >
              <span className={`mt-0.5 shrink-0 ${palette.icon}`}>
                <VerdictIcon level={posture.level} />
              </span>
              <div className="min-w-0">
                <p className="text-sm font-semibold text-ink">{posture.headline}</p>
                <p className="mt-0.5 text-xs leading-5 text-muted">{posture.detail}</p>
              </div>
            </div>
          </div>

          <div className="flex w-full items-center gap-4 rounded-md border border-rule bg-docket/70 px-4 py-5 sm:gap-5 sm:px-6 xl:w-auto xl:justify-self-end">
            <PostureRing
              score={posture.score}
              level={posture.level}
              className="h-24 w-24 shrink-0 sm:h-32 sm:w-32 xl:h-36 xl:w-36"
            />
            <div className="min-w-0 flex-1 sm:max-w-[16rem]">
              <p className="eyebrow text-muted">Posture score</p>
              <p className="mt-1.5 font-display text-2xl font-medium text-ink">{posture.label}</p>
              <p className="mt-1 text-[11px] leading-4 text-muted">
                Weighted from blocking findings, policy compliance, evidence integrity, and expiring
                exceptions.
              </p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

function MetricGrid({
  data,
  posture,
  basePath,
}: {
  data: DashboardResponse;
  posture: PostureSummary;
  basePath: string;
}) {
  const policy = data.policy_reports;
  const evidenceTone =
    data.evidence.invalid > 0
      ? 'danger'
      : posture.evidenceTotal === 0
        ? 'default'
        : 'success';
  const policyHasFailures = policy.failing_reports > 0 || policy.errored_checks > 0;
  const policyOther = Math.max(
    0,
    policy.total_reports - policy.compliant_reports - policy.failing_reports - policy.error_reports,
  );

  return (
    <div className="panel grid grid-cols-1 gap-px overflow-hidden bg-rule sm:grid-cols-2 xl:grid-cols-4">
      <MetricCard
        label="Repositories"
        value={data.repositories.length}
        hint={`${posture.blockingRepositories} with blockers · ${posture.totalFindings} total finding${posture.totalFindings === 1 ? '' : 's'}`}
        tone="default"
        icon={<RepositoryIcon className="h-4 w-4" />}
        footer={
          <div className="flex items-center justify-between text-[11px] text-muted">
            <span>Suppressed findings</span>
            <span className="font-mono text-ink tabular-nums">{posture.suppressed}</span>
          </div>
        }
        link={{ to: `${basePath}/repositories`, label: 'Open repositories' }}
      />
      <MetricCard
        label="Blocking findings"
        value={posture.blocking}
        hint={
          posture.blocking > 0
            ? 'Unsuppressed HIGH or CRITICAL findings'
            : 'No unsuppressed HIGH or CRITICAL findings'
        }
        tone={posture.blocking > 0 ? 'danger' : 'success'}
        icon={<AlertTriangleIcon className="h-4 w-4" />}
        meter={
          <Meter
            value={posture.blocking}
            max={Math.max(posture.totalFindings, posture.blocking, 1)}
            tone={posture.blocking > 0 ? 'rose' : 'emerald'}
          />
        }
        link={{ to: `${basePath}/findings`, label: 'Open blocking findings' }}
      />
      <MetricCard
        label="Evidence verified"
        value={data.evidence.verified}
        hint={
          posture.evidenceTotal === 0
            ? 'No evidence recorded yet'
            : `${data.evidence.invalid} invalid · digests re-verified on read`
        }
        tone={evidenceTone}
        icon={<FingerprintIcon className="h-4 w-4" />}
        meter={
          posture.evidenceTotal > 0 ? (
            <SegmentedBar
              max={posture.evidenceTotal}
              segments={[
                { value: data.evidence.verified, tone: 'emerald' },
                { value: data.evidence.invalid, tone: 'rose' },
              ]}
            />
          ) : undefined
        }
        link={{ to: `${basePath}/repositories`, label: 'Review repository evidence' }}
      />
      <MetricCard
        label="Policy compliance"
        value={policy.total_reports > 0 ? `${posture.complianceRate}%` : '—'}
        hint={
          policy.total_reports > 0
            ? `${policy.compliant_reports} of ${policy.total_reports} reports compliant · ${policy.failed_checks} failed checks`
            : 'No policy reports forwarded'
        }
        tone={policyHasFailures ? 'danger' : policy.total_reports > 0 ? 'success' : 'default'}
        icon={<PolicyIcon className="h-4 w-4" />}
        meter={
          policy.total_reports > 0 ? (
            <SegmentedBar
              max={policy.total_reports}
              segments={[
                { value: policy.compliant_reports, tone: 'emerald' },
                { value: policy.failing_reports, tone: 'rose' },
                { value: policy.error_reports, tone: 'amber' },
                { value: policyOther, tone: 'slate' },
              ]}
            />
          ) : undefined
        }
        link={{ to: `${basePath}/policy-reports`, label: 'Open policy reports' }}
      />
    </div>
  );
}

function SecondaryStrip({ data, posture }: { data: DashboardResponse; posture: PostureSummary }) {
  const overridesCount = data.expiring_overrides.length;
  return (
    <div className="panel grid grid-cols-1 gap-px overflow-hidden bg-rule sm:grid-cols-2 xl:grid-cols-4">
      <MiniStat
        icon={<ClockIcon className="h-4 w-4" />}
        label="Overrides expiring"
        value={overridesCount}
        hint="Within the next 7 days"
        tone={overridesCount > 0 ? 'warning' : 'success'}
      />
      <MiniStat
        icon={<CpuIcon className="h-4 w-4" />}
        label="LLM invocations"
        value={data.llm_invocations}
        hint="Recorded in scan evidence"
        tone={data.llm_invocations > 0 ? 'info' : 'default'}
      />
      <MiniStat
        icon={<ActivityIcon className="h-4 w-4" />}
        label="Model drift"
        value={data.model_drift ? 'Detected' : 'Stable'}
        hint={
          data.model_drift ? 'Multiple model identities observed' : 'One model identity across scans'
        }
        tone={data.model_drift ? 'danger' : 'success'}
      />
      <MiniStat
        icon={<SlidersIcon className="h-4 w-4" />}
        label="Suppressed findings"
        value={posture.suppressed}
        hint="Accepted or baselined"
        tone="default"
      />
    </div>
  );
}

function PriorityFindingsPanel({
  findings,
  basePath,
}: {
  findings: BlockingFinding[];
  basePath: string;
}) {
  const preview = findings.slice(0, 3);
  return (
    <SectionCard
      eyebrow="Risk queue"
      title="Blocking findings"
      description="Top open HIGH and CRITICAL findings across this workspace."
      icon={<AlertTriangleIcon className="h-4 w-4" />}
      className="h-full"
      action={
        findings.length > 0 ? (
          <Link
            to={`${basePath}/findings`}
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-pine transition-colors hover:text-mintink"
          >
            View all {findings.length}
            <ArrowRightIcon className="h-3.5 w-3.5" />
          </Link>
        ) : (
          <Badge tone="success">
            <CheckCircleIcon className="h-3 w-3" />
            Clear
          </Badge>
        )
      }
    >
      {findings.length === 0 ? (
        <EmptyState
          tone="success"
          title="No blocking findings"
          description="Every latest scan is clear of unsuppressed HIGH or CRITICAL findings."
        />
      ) : (
        <>
          <ul className="divide-y divide-rule">
            {preview.map((finding) => (
              <li key={finding.id} className="flex items-start gap-3 px-5 py-4 sm:px-6">
                <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded border border-seal/25 bg-seal/[0.06] text-seal">
                  <ShieldAlertIcon className="h-4 w-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={finding.severity} />
                    <span className="chip-mono">{finding.rule_id}</span>
                  </div>
                  <p className="mt-1.5 truncate text-sm font-medium text-ink">
                    {finding.title}
                  </p>
                  <p className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted">
                    <span className="inline-flex items-center gap-1 text-muted">
                      <RepositoryIcon className="h-3 w-3" />
                      {finding.repository}
                    </span>
                    <span className="font-mono">
                      {finding.file}:{finding.line}
                    </span>
                  </p>
                </div>
              </li>
            ))}
          </ul>
          {findings.length > preview.length ? (
            <div className="border-t border-rule px-5 py-3 text-[11px] text-muted sm:px-6">
              Showing {preview.length} of {findings.length} blocking findings.
            </div>
          ) : null}
        </>
      )}
    </SectionCard>
  );
}

function RecentActivityPanel({ tenant, basePath }: { tenant: string; basePath: string }) {
  const { data, isPending, isError, refetch, isFetching } = useAuditEvents(tenant);
  const events = data?.items.slice(0, 4) ?? [];

  return (
    <SectionCard
      eyebrow="Accountability"
      title="Recent activity"
      description="Latest sign-ins and security-relevant changes for this tenant."
      icon={<ShieldIcon className="h-4 w-4" />}
      className="h-full"
      action={
        <Link
          to={`${basePath}/audit`}
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-pine transition-colors hover:text-mintink"
        >
          Open audit trail
          <ArrowRightIcon className="h-3.5 w-3.5" />
        </Link>
      }
    >
      {isPending ? (
        <div className="space-y-3 p-5 sm:p-6" role="status" aria-label="Loading recent activity">
          {Array.from({ length: 4 }, (_, index) => (
            <div key={index} className="h-12 animate-pulse rounded bg-docket" />
          ))}
        </div>
      ) : null}

      {isError && !data ? (
        <div
          role="alert"
          className="flex flex-col gap-3 p-5 text-sm text-seal sm:flex-row sm:items-center sm:justify-between sm:p-6"
        >
          <span>Recent activity could not be loaded.</span>
          <button
            type="button"
            onClick={() => void refetch()}
            disabled={isFetching}
            className="btn-secondary h-9 shrink-0 px-3 text-xs"
          >
            <RefreshIcon className={isFetching ? 'h-3.5 w-3.5 animate-spin' : 'h-3.5 w-3.5'} />
            Retry
          </button>
        </div>
      ) : null}

      {data && events.length === 0 ? (
        <EmptyState
          title="No audit events yet"
          description="Sign-ins, role changes, triage updates, and override actions will appear here."
        />
      ) : null}

      {events.length > 0 ? (
        <ul className="divide-y divide-rule">
          {events.map((event) => {
            const visual = auditEventVisual(event.action);
            const EventIcon = visual.Icon;
            return (
              <li key={event.id} className="flex items-start gap-3 px-5 py-3.5 sm:px-6">
                <span
                  className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border ${visual.tile}`}
                >
                  <EventIcon className="h-3.5 w-3.5" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                    <span className="font-mono text-xs font-medium text-pine">
                      {event.action}
                    </span>
                    <span className="text-[11px] text-muted">
                      {formatRelativeTime(event.created_at)}
                    </span>
                  </div>
                  <p className="mt-1 truncate text-xs text-muted">
                    {event.actor}
                    <span className="text-rule"> · </span>
                    <span className="font-mono text-[11px] text-muted">
                      {event.resource_type}
                    </span>
                  </p>
                </div>
              </li>
            );
          })}
        </ul>
      ) : null}
    </SectionCard>
  );
}

export function OverviewPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const { data, isPending, isError, error, refetch, isFetching } = useDashboard(tenant);

  if (isPending) {
    return <OverviewSkeleton />;
  }

  if (isError && !data) {
    return (
      <ErrorPanel
        title="Tenant overview unavailable"
        message={dashboardErrorMessage(error)}
        onRetry={() => void refetch()}
      />
    );
  }

  if (!data) {
    return <OverviewSkeleton />;
  }

  const posture = derivePosture(data);
  const basePath = `/t/${encodeURIComponent(tenant)}`;

  return (
    <div className="space-y-6">
      <PostureHero
        data={data}
        posture={posture}
        isFetching={isFetching}
        onRefresh={() => void refetch()}
      />

      <MetricGrid data={data} posture={posture} basePath={basePath} />
      <SecondaryStrip data={data} posture={posture} />

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)]">
        <PriorityFindingsPanel findings={data.blocking_findings} basePath={basePath} />
        <RecentActivityPanel tenant={tenant} basePath={basePath} />
      </div>

      <p className="flex items-start gap-2 pb-4 text-xs leading-5 text-muted">
        <LockIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted" />
        Evidence is digest-backed and re-verified when this overview loads. Status labels reflect
        the latest recorded scan for each repository; older scans remain in API history.
      </p>
    </div>
  );
}
