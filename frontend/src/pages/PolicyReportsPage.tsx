import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import type {
  PolicyReportDashboard,
  PolicyReportNamespaceSummary,
  PolicyReportSummary as PolicyReportSummaryRecord,
  PolicyReportViolation,
} from '../api/types';
import { PageError, PageHeader, PageSkeleton } from '../components/page';
import {
  AlertTriangleIcon,
  FileTextIcon,
  LayersIcon,
  PolicyIcon,
  ShieldAlertIcon,
} from '../components/icons';
import {
  Badge,
  EmptyState,
  FilterChip,
  Notice,
  ResultBadge,
  SectionCard,
} from '../components/ui';
import { useDashboard } from '../lib/dashboard';
import { formatTimestamp, shortSha } from '../lib/format';
import { apiErrorMessage, usePolicyReports } from '../lib/management';
import { countViolationsByResult } from '../lib/posture';

function violationScope(violation: PolicyReportViolation): string {
  if (!violation.scope_kind && !violation.scope_name) {
    return '—';
  }
  const kind = violation.scope_kind ?? 'Resource';
  const resource = violation.scope_name ? `${kind}/${violation.scope_name}` : kind;
  return violation.scope_namespace ? `${resource} · ${violation.scope_namespace}` : resource;
}

function NamespaceCard({ entry }: { entry: PolicyReportNamespaceSummary }) {
  const failing = entry.failing_reports > 0 || entry.errored_checks > 0;
  const stats = [
    { label: 'Reports', value: entry.reports, tone: 'text-ink' },
    {
      label: 'Failed checks',
      value: entry.failed_checks,
      tone: entry.failed_checks > 0 ? 'text-seal' : 'text-muted',
    },
    {
      label: 'Warned',
      value: entry.warned_checks,
      tone: entry.warned_checks > 0 ? 'text-brass-ink' : 'text-muted',
    },
    {
      label: 'Errored',
      value: entry.errored_checks,
      tone: entry.errored_checks > 0 ? 'text-seal' : 'text-muted',
    },
  ];
  return (
    <div className="panel-inset p-4 transition-colors hover:border-pine/30">
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <LayersIcon className="h-4 w-4 shrink-0 text-muted" />
          <span className="truncate font-mono text-xs font-medium text-ink">
            {entry.namespace ?? 'cluster'}
          </span>
        </div>
        <Badge tone={failing ? 'danger' : 'success'}>
          {failing ? `${entry.failing_reports || entry.errored_checks} failing` : 'Compliant'}
        </Badge>
      </div>
      <dl className="mt-4 grid grid-cols-2 gap-x-3 gap-y-2.5 sm:grid-cols-4 sm:gap-2">
        {stats.map((stat) => (
          <div key={stat.label}>
            <dt className="text-[10px] text-muted">{stat.label}</dt>
            <dd className={`mt-1 font-mono text-sm font-semibold tabular-nums ${stat.tone}`}>
              {stat.value}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

const violationAccents: Record<string, { tile: string }> = {
  fail: { tile: 'border-seal/25 bg-seal/[0.08] text-seal' },
  error: { tile: 'border-seal/25 bg-seal/[0.08] text-seal' },
  warn: { tile: 'border-brass/35 bg-brass/[0.12] text-brass-ink' },
};

function ViolationIcon({ result }: { result: string }) {
  if (result === 'warn') return <AlertTriangleIcon className="h-3.5 w-3.5" />;
  return <ShieldAlertIcon className="h-3.5 w-3.5" />;
}

function PolicyReportSummary({ policy }: { policy: PolicyReportDashboard }) {
  const summaryStats = [
    {
      label: 'Compliant reports',
      value: policy.compliant_reports,
      tone: policy.compliant_reports > 0 ? 'text-pine' : 'text-muted',
    },
    {
      label: 'Failing reports',
      value: policy.failing_reports,
      tone: policy.failing_reports > 0 ? 'text-seal' : 'text-muted',
    },
    {
      label: 'Failed checks',
      value: policy.failed_checks,
      tone: policy.failed_checks > 0 ? 'text-seal' : 'text-muted',
    },
    {
      label: 'Warned checks',
      value: policy.warned_checks,
      tone: policy.warned_checks > 0 ? 'text-brass-ink' : 'text-muted',
    },
    {
      label: 'Check errors',
      value: policy.errored_checks,
      tone: policy.errored_checks > 0 ? 'text-seal' : 'text-muted',
    },
  ];
  return (
    <div className="panel grid grid-cols-2 gap-px overflow-hidden bg-rule sm:grid-cols-3 lg:grid-cols-5">
      {summaryStats.map((stat) => (
        <div key={stat.label} className="bg-paper px-4 py-4 sm:px-5">
          <p className="eyebrow text-muted">{stat.label}</p>
          <p className={`mt-1.5 font-display text-3xl font-medium tabular-nums ${stat.tone}`}>
            {stat.value}
          </p>
        </div>
      ))}
      <div aria-hidden="true" className="bg-paper lg:hidden" />
    </div>
  );
}

function PolicyReportListSection({
  tenant,
  reports,
  isLoading,
  isError,
  error,
  onRetry,
  reportCount,
}: {
  tenant: string;
  reports: PolicyReportSummaryRecord[];
  isLoading: boolean;
  isError: boolean;
  error: unknown;
  onRetry: () => void;
  reportCount: number;
}) {
  const basePath = `/t/${encodeURIComponent(tenant)}`;
  return (
    <SectionCard
      eyebrow="Inventory"
      title="Forwarded reports"
      description="Individual Kyverno policy reports received for this tenant."
      icon={<FileTextIcon className="h-4 w-4" />}
      action={<Badge tone="neutral">{reportCount} reports</Badge>}
    >
      {isLoading ? (
        <div className="space-y-3 p-5 sm:p-6" role="status" aria-label="Loading policy reports">
          {Array.from({ length: 3 }, (_, index) => (
            <div key={index} className="h-11 animate-pulse rounded bg-docket" />
          ))}
        </div>
      ) : isError ? (
        <div className="p-5 sm:p-6">
          <Notice tone="danger">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span>
                {apiErrorMessage(error, 'Forwarded policy reports could not be loaded.')}
              </span>
              <button
                type="button"
                onClick={onRetry}
                className="btn-secondary h-8 shrink-0 px-3 text-xs"
              >
                Retry
              </button>
            </div>
          </Notice>
        </div>
      ) : reports.length === 0 ? (
        <EmptyState
          title="No forwarded reports"
          description="Kyverno PolicyReports appear here after the forwarder ships them to the service."
        />
      ) : (
        <div className="overflow-x-auto">
          <table className="data-table">
            <caption className="sr-only">Forwarded Kyverno policy reports</caption>
            <thead>
              <tr>
                <th scope="col">Report</th>
                <th scope="col">Kind</th>
                <th scope="col">Namespace</th>
                <th scope="col">Checks</th>
                <th scope="col">Updated</th>
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {reports.map((report) => {
                const failing = report.counts.failed > 0 || report.counts.errored > 0;
                const scopeLabel = report.namespace ?? 'cluster';
                const detailPath = `${basePath}/policy-reports/${encodeURIComponent(report.id)}`;
                return (
                  <tr key={report.id}>
                    <td>
                      <Link
                        to={detailPath}
                        aria-label={`Open policy report ${report.name} in ${scopeLabel}`}
                        className="font-medium text-ink underline-offset-4 transition-colors hover:text-mintink hover:underline"
                      >
                        {report.name}
                      </Link>
                      <p className="mt-1 break-all font-mono text-[11px] text-muted">
                        {shortSha(report.report_digest, 19)}
                      </p>
                    </td>
                    <td>
                      <Badge tone="neutral">{report.kind}</Badge>
                    </td>
                    <td>
                      <span className="chip-mono">{scopeLabel}</span>
                    </td>
                    <td>
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                        <Badge tone={failing ? 'danger' : 'success'}>
                          {report.counts.passed}/{report.counts.total} passed
                        </Badge>
                        {report.counts.failed > 0 ? (
                          <span className="font-mono text-seal">
                            {report.counts.failed} fail
                          </span>
                        ) : null}
                        {report.counts.warned > 0 ? (
                          <span className="font-mono text-brass-ink">
                            {report.counts.warned} warn
                          </span>
                        ) : null}
                        {report.counts.errored > 0 ? (
                          <span className="font-mono text-seal">
                            {report.counts.errored} error
                          </span>
                        ) : null}
                      </div>
                    </td>
                    <td className="text-xs text-muted">
                      {formatTimestamp(report.updated_at)}
                    </td>
                    <td>
                      <Link
                        to={detailPath}
                        aria-label={`View policy report ${report.name} in ${scopeLabel}`}
                        className="btn-secondary h-8 px-2.5 text-xs"
                      >
                        View
                      </Link>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </SectionCard>
  );
}

function NamespacesSection({ namespaces }: { namespaces: PolicyReportNamespaceSummary[] }) {
  return (
    <SectionCard
      eyebrow="Coverage"
      title="Namespaces"
      description="Policy report outcomes forwarded for each Kubernetes namespace."
      icon={<LayersIcon className="h-4 w-4" />}
      action={
        <Badge tone="neutral">
          {namespaces.length} namespace{namespaces.length === 1 ? '' : 's'}
        </Badge>
      }
    >
      {namespaces.length === 0 ? (
        <EmptyState
          title="No policy reports forwarded"
          description="Kyverno PolicyReports appear here after the forwarder ships them to the service."
        />
      ) : (
        <div className="grid gap-3 p-5 sm:grid-cols-2 sm:p-6 xl:grid-cols-3">
          {namespaces.map((entry) => (
            <NamespaceCard key={entry.namespace ?? 'cluster'} entry={entry} />
          ))}
        </div>
      )}
    </SectionCard>
  );
}

function ViolationsSection({
  policy,
  basePath,
  reportIdFor,
}: {
  policy: PolicyReportDashboard;
  basePath: string;
  reportIdFor: (violation: PolicyReportViolation) => string | undefined;
}) {
  const [resultFilter, setResultFilter] = useState('ALL');
  const counts = countViolationsByResult(policy.violations);
  const resultOptions = [
    { id: 'fail', count: counts.fail },
    { id: 'warn', count: counts.warn },
    { id: 'error', count: counts.error },
  ].filter((option) => option.count > 0);
  const activeFilter =
    resultFilter !== 'ALL' && resultOptions.some((option) => option.id === resultFilter)
      ? resultFilter
      : 'ALL';
  const filteredViolations =
    activeFilter === 'ALL'
      ? policy.violations
      : policy.violations.filter((violation) => violation.result === activeFilter);
  const nonPassing = policy.failed_checks + policy.warned_checks + policy.errored_checks;

  return (
    <SectionCard
      eyebrow="Violations"
      title="Open violations"
      description="Non-passing admission policy checks reported by the forwarder."
      icon={<AlertTriangleIcon className="h-4 w-4" />}
      action={
        policy.violations.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1.5">
            <FilterChip
              active={activeFilter === 'ALL'}
              onClick={() => setResultFilter('ALL')}
              count={policy.violations.length}
            >
              All
            </FilterChip>
            {resultOptions.map((option) => (
              <FilterChip
                key={option.id}
                active={activeFilter === option.id}
                onClick={() => setResultFilter(option.id)}
                count={option.count}
              >
                {option.id}
              </FilterChip>
            ))}
          </div>
        ) : (
          <Badge tone="success">None</Badge>
        )
      }
    >
      {policy.violations.length === 0 ? (
        <EmptyState
          tone="success"
          title="No open violations"
          description="Every forwarded policy report check is passing."
        />
      ) : (
        <>
          {filteredViolations.length === 0 ? (
            <EmptyState
              title="No violations for this result"
              description="Choose another result filter to see the remaining violations."
            />
          ) : (
            <ul className="divide-y divide-rule">
              {filteredViolations.map((violation, index) => {
                const accent = violationAccents[violation.result] ?? {
                  tile: 'border-info/25 bg-info/[0.08] text-info',
                };
                return (
                  <li
                    key={`${violation.report}:${violation.policy}:${violation.rule}:${index}`}
                    className="flex flex-col gap-2.5 px-5 py-4 transition-colors hover:bg-pine/[0.035] sm:flex-row sm:items-start sm:gap-3.5 sm:px-6"
                  >
                    <span
                      className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border ${accent.tile}`}
                    >
                      <ViolationIcon result={violation.result} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
                        <ResultBadge result={violation.result} />
                        {violation.severity ? (
                          <span className="text-[11px] font-semibold text-muted">
                            {violation.severity}
                          </span>
                        ) : null}
                        <span className="font-mono text-xs font-medium text-ink">
                          {violation.policy}
                        </span>
                        <span className="font-mono text-[11px] text-muted">·</span>
                        {reportIdFor(violation) ? (
                          <Link
                            to={`${basePath}/policy-reports/${encodeURIComponent(
                              reportIdFor(violation) ?? '',
                            )}`}
                            className="font-mono text-[11px] text-muted underline-offset-4 transition-colors hover:text-mintink hover:underline"
                          >
                            {violation.report}
                          </Link>
                        ) : (
                          <span className="font-mono text-[11px] text-muted">
                            {violation.report}
                          </span>
                        )}
                      </div>
                      <p className="mt-1.5 text-sm leading-6 text-muted">{violation.message}</p>
                      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11px] text-muted">
                        <span className="chip-mono">{violation.namespace ?? 'cluster'}</span>
                        {violation.rule ? (
                          <span>
                            rule <span className="font-mono text-ink">{violation.rule}</span>
                          </span>
                        ) : null}
                        {violation.scope_kind || violation.scope_name ? (
                          <span>
                            scope{' '}
                            <span className="font-mono text-ink">
                              {violationScope(violation)}
                            </span>
                          </span>
                        ) : null}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
          {nonPassing > policy.violations.length ? (
            <p className="border-t border-rule px-5 py-3 text-[11px] text-muted sm:px-6">
              Showing {policy.violations.length} of {nonPassing} non-passing checks.
            </p>
          ) : null}
        </>
      )}
    </SectionCard>
  );
}

export function PolicyReportsPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const {
    data,
    isPending,
    isError,
    error,
    refetch,
    isFetching,
  } = useDashboard(tenant);
  const reportsQuery = usePolicyReports(tenant);

  if (isPending) return <PageSkeleton label="Loading policy reports" />;
  if (isError && !data) return <PageError error={error} onRetry={() => void refetch()} />;
  if (!data) return <PageSkeleton label="Loading policy reports" />;

  const policy = data.policy_reports;
  const hasFailures = policy.failing_reports > 0 || policy.errored_checks > 0;
  const reports = reportsQuery.data?.items ?? [];
  const basePath = `/t/${encodeURIComponent(tenant)}`;

  function reportIdFor(violation: PolicyReportViolation): string | undefined {
    const exact = reports.find(
      (report) =>
        report.name === violation.report &&
        (report.namespace ?? null) === (violation.namespace ?? null),
    );
    return (exact ?? reports.find((report) => report.name === violation.report))?.id;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Admission guardrails"
        title="Kyverno policy reports"
        description="Forwarded admission policy results, grouped by namespace with report drill-down."
        icon={<PolicyIcon className="h-4 w-4" />}
        meta={`Generated ${formatTimestamp(data.generated_at)}`}
        actions={
          <Badge tone={hasFailures ? 'danger' : 'success'}>
            {policy.compliant_reports}/{policy.total_reports} compliant
          </Badge>
        }
        isFetching={isFetching || reportsQuery.isFetching}
        onRefresh={() => {
          void refetch();
          void reportsQuery.refetch();
        }}
      />

      <PolicyReportSummary policy={policy} />
      <PolicyReportListSection
        tenant={tenant}
        reports={reports}
        isLoading={reportsQuery.isPending && !reportsQuery.data}
        isError={reportsQuery.isError && !reportsQuery.data}
        error={reportsQuery.error}
        onRetry={() => void reportsQuery.refetch()}
        reportCount={reportsQuery.data?.total ?? reports.length}
      />
      <NamespacesSection namespaces={policy.namespaces} />
      <ViolationsSection policy={policy} basePath={basePath} reportIdFor={reportIdFor} />
    </div>
  );
}
