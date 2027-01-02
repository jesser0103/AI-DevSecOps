import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import type { PolicyReportScope } from '../api/types';
import { PageHeader, PageSkeleton } from '../components/page';
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  CheckCircleIcon,
  FileTextIcon,
  InfoIcon,
  PolicyIcon,
  ShieldAlertIcon,
} from '../components/icons';
import {
  Badge,
  EmptyState,
  ErrorPanel,
  FilterChip,
  ResultBadge,
  SectionCard,
} from '../components/ui';
import { formatTimestamp } from '../lib/format';
import { apiErrorMessage, usePolicyReport } from '../lib/management';

const RESULT_ORDER = ['fail', 'error', 'warn', 'pass', 'skip'] as const;

function scopeLabel(scope: PolicyReportScope): string {
  const kind = scope.kind?.trim();
  const name = scope.name?.trim();
  const namespace = scope.namespace?.trim();
  const resource = kind && name ? `${kind}/${name}` : kind || name;
  if (resource && namespace) return `${resource} · ${namespace}`;
  return resource || namespace || '—';
}

export function PolicyReportDetailPage() {
  const { tenant = '', reportId = '' } = useParams<{ tenant: string; reportId: string }>();
  const reportQuery = usePolicyReport(tenant, reportId);
  const [resultFilter, setResultFilter] = useState('ALL');
  const basePath = `/t/${encodeURIComponent(tenant)}`;

  if (reportQuery.isPending && !reportQuery.data) {
    return <PageSkeleton label="Loading policy report" />;
  }
  if (reportQuery.isError && !reportQuery.data) {
    return (
      <div className="space-y-6">
        <Link
          to={`${basePath}/policy-reports`}
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted transition-colors hover:text-pine"
        >
          <ArrowLeftIcon className="h-3.5 w-3.5" />
          Back to policy reports
        </Link>
        <ErrorPanel
          title="Policy report unavailable"
          message={apiErrorMessage(
            reportQuery.error,
            'This policy report could not be loaded. Check the report ID and try again.',
          )}
          onRetry={() => void reportQuery.refetch()}
        />
      </div>
    );
  }
  if (!reportQuery.data) {
    return <PageSkeleton label="Loading policy report" />;
  }

  const report = reportQuery.data;
  const counts = report.counts;
  const results = report.results;
  const resultCounts = new Map<string, number>();
  for (const result of results) {
    resultCounts.set(result.result, (resultCounts.get(result.result) ?? 0) + 1);
  }
  const extraResults = [...resultCounts.keys()].filter(
    (result) => !RESULT_ORDER.includes(result as (typeof RESULT_ORDER)[number]),
  );
  const resultOptions = [...RESULT_ORDER, ...extraResults].filter(
    (result) => (resultCounts.get(result) ?? 0) > 0,
  );
  const activeResult =
    resultFilter !== 'ALL' && resultOptions.includes(resultFilter) ? resultFilter : 'ALL';
  const filteredResults =
    activeResult === 'ALL'
      ? results
      : results.filter((result) => result.result === activeResult);

  const hasFailures = counts.failed > 0 || counts.errored > 0;
  const hasWarnings = counts.warned > 0;
  const statusTone = hasFailures ? 'danger' : hasWarnings ? 'warning' : 'success';
  const statusLabel = hasFailures
    ? `${counts.failed} failed · ${counts.errored} errored`
    : hasWarnings
      ? `${counts.warned} warned`
      : 'Compliant';

  const stats = [
    { label: 'Total checks', value: counts.total, tone: 'text-ink' },
    { label: 'Passed', value: counts.passed, tone: 'text-pine' },
    {
      label: 'Failed',
      value: counts.failed,
      tone: counts.failed > 0 ? 'text-seal' : 'text-muted',
    },
    {
      label: 'Warned',
      value: counts.warned,
      tone: counts.warned > 0 ? 'text-brass-ink' : 'text-muted',
    },
    {
      label: 'Errored',
      value: counts.errored,
      tone: counts.errored > 0 ? 'text-seal' : 'text-muted',
    },
    { label: 'Skipped', value: counts.skipped, tone: 'text-muted' },
  ];

  return (
    <div className="space-y-6">
      <Link
        to={`${basePath}/policy-reports`}
        className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted transition-colors hover:text-pine"
      >
        <ArrowLeftIcon className="h-3.5 w-3.5" />
        Back to policy reports
      </Link>

      <PageHeader
        eyebrow="Policy report detail"
        title={report.name}
        description={`${report.kind}${report.namespace ? ` in namespace ${report.namespace}` : ' (cluster-scoped)'} with ${counts.total} recorded check${counts.total === 1 ? '' : 's'}.`}
        icon={<PolicyIcon className="h-4 w-4" />}
        meta={`Updated ${formatTimestamp(report.updated_at)}`}
        actions={<Badge tone={statusTone}>{statusLabel}</Badge>}
        isFetching={reportQuery.isFetching}
        onRefresh={() => void reportQuery.refetch()}
      />

      <div className="panel grid grid-cols-2 gap-px overflow-hidden bg-rule sm:grid-cols-3 lg:grid-cols-6">
        {stats.map((stat) => (
          <div key={stat.label} className="bg-paper px-4 py-4 sm:px-5">
            <p className="eyebrow text-muted">{stat.label}</p>
            <p className={`mt-1.5 font-display text-3xl font-medium tabular-nums ${stat.tone}`}>
              {stat.value}
            </p>
          </div>
        ))}
      </div>

      <SectionCard
        eyebrow="Scope & integrity"
        title="Report metadata"
        description="Where this report came from and the digest recorded for its content."
        icon={<FileTextIcon className="h-4 w-4" />}
      >
        <dl className="grid gap-4 p-5 text-xs sm:grid-cols-2 sm:p-6 xl:grid-cols-3">
          <div>
            <dt className="text-[11px] font-medium text-muted">Kind</dt>
            <dd className="mt-1 text-ink">{report.kind}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">API version</dt>
            <dd className="mt-1 font-mono text-ink">{report.api_version}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Namespace</dt>
            <dd className="mt-1 font-mono text-ink">{report.namespace ?? 'cluster'}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Scope</dt>
            <dd className="mt-1 font-mono text-ink">{scopeLabel(report.scope)}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Received by</dt>
            <dd className="mt-1 text-ink">{report.received_by}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Received / updated</dt>
            <dd className="mt-1 text-ink">
              {formatTimestamp(report.received_at)} → {formatTimestamp(report.updated_at)}
            </dd>
          </div>
          <div className="sm:col-span-2 xl:col-span-3">
            <dt className="text-[11px] font-medium text-muted">Report digest</dt>
            <dd className="mt-1 break-all font-mono text-[11px] text-muted">
              {report.report_digest}
            </dd>
          </div>
          <div className="sm:col-span-2 xl:col-span-3">
            <dt className="text-[11px] font-medium text-muted">Report ID</dt>
            <dd className="mt-1 break-all font-mono text-[11px] text-muted">{report.id}</dd>
          </div>
        </dl>
      </SectionCard>

      <SectionCard
        eyebrow="Checks"
        title="Results"
        description="Individual policy check outcomes recorded in this report."
        icon={<ShieldAlertIcon className="h-4 w-4" />}
        action={
          results.length > 0 ? (
            <div className="flex flex-wrap items-center gap-1.5">
              <FilterChip
                active={activeResult === 'ALL'}
                onClick={() => setResultFilter('ALL')}
                count={results.length}
              >
                All
              </FilterChip>
              {resultOptions.map((result) => (
                <FilterChip
                  key={result}
                  active={activeResult === result}
                  onClick={() => setResultFilter(result)}
                  count={resultCounts.get(result) ?? 0}
                >
                  {result}
                </FilterChip>
              ))}
            </div>
          ) : (
            <Badge tone="neutral">No results</Badge>
          )
        }
      >
        {results.length === 0 ? (
          <EmptyState
            title="No results recorded"
            description="This policy report contains no individual check results."
          />
        ) : filteredResults.length === 0 ? (
          <EmptyState
            title="No results for this filter"
            description="Choose another result filter to see the remaining checks."
          />
        ) : (
          <ul className="divide-y divide-rule">
            {filteredResults.map((result, index) => {
              const iconTile =
                result.result === 'fail' || result.result === 'error'
                  ? 'border-seal/25 bg-seal/[0.08] text-seal'
                  : result.result === 'warn'
                    ? 'border-brass/35 bg-brass/[0.12] text-brass-ink'
                    : result.result === 'pass'
                      ? 'border-pine/25 bg-pine/[0.08] text-pine'
                      : 'border-info/25 bg-info/[0.08] text-info';
              const ResultIcon =
                result.result === 'fail' || result.result === 'error'
                  ? ShieldAlertIcon
                  : result.result === 'warn'
                    ? AlertTriangleIcon
                    : result.result === 'pass'
                      ? CheckCircleIcon
                      : InfoIcon;
              return (
                <li
                  key={`${result.policy}:${result.rule}:${index}`}
                  className="flex flex-col gap-2.5 px-5 py-4 transition-colors hover:bg-pine/[0.035] sm:flex-row sm:items-start sm:gap-3.5 sm:px-6"
                >
                  <span
                    className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border ${iconTile}`}
                  >
                    <ResultIcon className="h-3.5 w-3.5" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
                      <ResultBadge result={result.result} />
                      {result.severity ? (
                        <span className="text-[11px] font-semibold text-muted">
                          {result.severity}
                        </span>
                      ) : null}
                      <span className="font-mono text-xs font-medium text-ink">
                        {result.policy}
                      </span>
                      {result.rule ? (
                        <span className="font-mono text-[11px] text-muted">
                          · {result.rule}
                        </span>
                      ) : null}
                    </div>
                    <p className="mt-1.5 text-sm leading-6 text-muted">
                      {result.message || 'No message recorded.'}
                    </p>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </SectionCard>
    </div>
  );
}
