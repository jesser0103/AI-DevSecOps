import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api/client';
import type { FindingRecord, Page } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { PageHeader, PagePanel, PageSkeleton } from '../components/page';
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  LockIcon,
  RepositoryIcon,
  ShieldAlertIcon,
} from '../components/icons';
import {
  Badge,
  EmptyState,
  ErrorPanel,
  Notice,
  RemediationBadge,
  SectionCard,
  SeverityBadge,
  Spinner,
} from '../components/ui';
import { formatStatus, formatTimestamp, shortId, shortSha } from '../lib/format';
import {
  apiErrorMessage,
  tenantApiPath,
  useFindings,
  useRepositories,
} from '../lib/management';
import { hasPermission, roleForTenant } from '../lib/permissions';

const SEVERITY_OPTIONS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
const REMEDIATION_OPTIONS = [
  { value: 'open', label: 'Open' },
  { value: 'in_progress', label: 'In progress' },
  { value: 'fixed', label: 'Fixed' },
  { value: 'accepted', label: 'Accepted' },
] as const;

function FindingDetail({
  tenant,
  finding,
  canTriage,
}: {
  tenant: string;
  finding: FindingRecord;
  canTriage: boolean;
}) {
  const queryClient = useQueryClient();
  const [remediationStatus, setRemediationStatus] = useState(finding.remediation_status);
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const triageFinding = useMutation({
    mutationFn: (payload: { remediation_status: string; note?: string }) =>
      api.patch<FindingRecord>(
        tenantApiPath(tenant, `/findings/${encodeURIComponent(finding.id)}`),
        payload,
      ),
    onSuccess: (updated) => {
      queryClient.setQueriesData<Page<FindingRecord>>(
        { queryKey: ['findings', tenant] },
        (current) => {
          if (!current) return current;
          return {
            ...current,
            items: current.items.map((item) => (item.id === updated.id ? updated : item)),
          };
        },
      );
      void queryClient.invalidateQueries({ queryKey: ['findings', tenant] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard', tenant] });
      void queryClient.invalidateQueries({ queryKey: ['audit', tenant] });
      setRemediationStatus(updated.remediation_status);
      setNote('');
      setError(null);
      setMessage(`Triage updated to ${formatStatus(updated.remediation_status)}.`);
    },
    onError: (caught) => {
      setMessage(null);
      setError(apiErrorMessage(caught, 'Unable to update triage for this finding.'));
    },
  });

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setMessage(null);
    const trimmedNote = note.trim();
    const payload: { remediation_status: string; note?: string } = {
      remediation_status: remediationStatus,
    };
    if (trimmedNote) payload.note = trimmedNote;
    triageFinding.mutate(payload);
  }

  return (
    <SectionCard
      eyebrow="Finding detail"
      title={finding.title}
      description={`${finding.rule_id} · ${finding.category}`}
      icon={<ShieldAlertIcon className="h-4 w-4" />}
      action={<SeverityBadge severity={finding.severity} />}
    >
      <div className="space-y-4 p-5 sm:p-6">
        <div className="flex flex-wrap items-center gap-2">
          <RemediationBadge status={finding.remediation_status} />
          <Badge tone={finding.status === 'suppressed' ? 'warning' : 'neutral'}>
            {finding.status}
          </Badge>
        </div>

        {finding.message ? (
          <p className="text-sm leading-6 text-muted">{finding.message}</p>
        ) : null}

        {finding.remediation ? (
          <div className="panel-inset p-3.5">
            <p className="eyebrow text-pine">Remediation</p>
            <p className="mt-1.5 text-xs leading-5 text-muted">{finding.remediation}</p>
          </div>
        ) : null}

        <dl className="grid gap-x-4 gap-y-3 text-xs sm:grid-cols-2">
          <div>
            <dt className="text-[11px] font-medium text-muted">Repository</dt>
            <dd className="mt-1 text-ink">{finding.repository}</dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Location</dt>
            <dd className="mt-1 break-all font-mono text-ink">
              {finding.file}:{finding.line}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Commit</dt>
            <dd className="mt-1">
              <span className="chip-mono">{shortSha(finding.commit_sha, 12)}</span>
            </dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Scan job</dt>
            <dd className="mt-1">
              <Link
                to={`/t/${encodeURIComponent(tenant)}/scans/${encodeURIComponent(finding.scan_job_id)}`}
                className="font-mono text-pine underline-offset-4 hover:text-mintink hover:underline"
              >
                {shortId(finding.scan_job_id)}
              </Link>
            </dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Receipt</dt>
            <dd className="mt-1 font-mono text-ink">
              {finding.receipt_id ? shortId(finding.receipt_id) : '—'}
            </dd>
          </div>
          <div>
            <dt className="text-[11px] font-medium text-muted">Recorded</dt>
            <dd className="mt-1 text-ink">{formatTimestamp(finding.created_at)}</dd>
          </div>
          <div className="sm:col-span-2">
            <dt className="text-[11px] font-medium text-muted">Fingerprint</dt>
            <dd className="mt-1 break-all font-mono text-[11px] text-muted">
              {finding.fingerprint}
            </dd>
          </div>
        </dl>

        <div className="border-t border-rule pt-4">
          {canTriage ? (
            <form onSubmit={handleSubmit} className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <p className="eyebrow text-muted">Triage</p>
                <Badge tone="accent">Finding update</Badge>
              </div>
              {message ? <Notice tone="success">{message}</Notice> : null}
              {error ? <Notice tone="danger">{error}</Notice> : null}
              <div>
                <label
                  htmlFor={`finding-status-${finding.id}`}
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Remediation status
                </label>
                <select
                  id={`finding-status-${finding.id}`}
                  value={remediationStatus}
                  onChange={(event) => setRemediationStatus(event.target.value)}
                  className="input-field text-xs"
                >
                  {REMEDIATION_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor={`finding-note-${finding.id}`}
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Triage note (optional)
                </label>
                <textarea
                  id={`finding-note-${finding.id}`}
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                  rows={2}
                  maxLength={300}
                  placeholder="Recorded in the audit trail"
                  className="input-field resize-none text-xs"
                />
                <p className="mt-1.5 text-[11px] leading-5 text-muted">
                  Notes are stored with the audit event and are not returned in finding responses.
                </p>
              </div>
              <button
                type="submit"
                disabled={triageFinding.isPending}
                className="btn-primary h-9 px-3 text-xs"
              >
                {triageFinding.isPending ? <Spinner className="h-3.5 w-3.5" /> : null}
                Update triage
              </button>
            </form>
          ) : (
            <p className="flex items-start gap-2 text-xs leading-5 text-muted">
              <LockIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted" />
              Your role can review findings but cannot change triage status.
            </p>
          )}
        </div>
      </div>
    </SectionCard>
  );
}

export function FindingsPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const { tenants } = useAuth();
  const role = roleForTenant(tenants, tenant);
  const canTriage = hasPermission(role, 'finding:update');
  const [repositoryFilter, setRepositoryFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [remediationFilter, setRemediationFilter] = useState('ALL');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const filters = useMemo(
    () => ({
      repository: repositoryFilter || undefined,
      severity: severityFilter === 'ALL' ? undefined : severityFilter,
      remediation_status: remediationFilter === 'ALL' ? undefined : remediationFilter,
      limit: 100,
    }),
    [remediationFilter, repositoryFilter, severityFilter],
  );

  const findingsQuery = useFindings(tenant, filters);
  const repositoriesQuery = useRepositories(tenant);

  if (findingsQuery.isPending && !findingsQuery.data) {
    return <PageSkeleton label="Loading findings" />;
  }
  if (findingsQuery.isError && !findingsQuery.data) {
    return (
      <ErrorPanel
        title="Findings unavailable"
        message={apiErrorMessage(
          findingsQuery.error,
          'Findings could not be loaded. Check the API and try again.',
        )}
        onRetry={() => void findingsQuery.refetch()}
      />
    );
  }
  if (!findingsQuery.data) {
    return <PageSkeleton label="Loading findings" />;
  }

  const findings = findingsQuery.data.items;
  const repositories = repositoriesQuery.data?.items ?? [];
  const hasFilters =
    Boolean(repositoryFilter) || severityFilter !== 'ALL' || remediationFilter !== 'ALL';
  const selected = findings.find((finding) => finding.id === selectedId) ?? findings[0] ?? null;

  function clearFilters() {
    setRepositoryFilter('');
    setSeverityFilter('ALL');
    setRemediationFilter('ALL');
  }

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Risk queue"
        title="Findings"
        description="Review findings across scans with server-side filters and remediation triage."
        icon={<AlertTriangleIcon className="h-4 w-4" />}
        meta={findingsQuery.data ? `${findingsQuery.data.total} recorded` : undefined}
        actions={
          findingsQuery.data ? (
            findingsQuery.data.total === 0 ? (
              <Badge tone="success">
                <CheckCircleIcon className="h-3 w-3" />
                Clear
              </Badge>
            ) : (
              <Badge tone="warning">
                <AlertTriangleIcon className="h-3 w-3" />
                {findingsQuery.data.total} recorded
              </Badge>
            )
          ) : undefined
        }
        isFetching={findingsQuery.isFetching}
        onRefresh={() => {
          void findingsQuery.refetch();
          void repositoriesQuery.refetch();
        }}
      />

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
        <PagePanel
          toolbar={
            <>
              <div>
                <p className="eyebrow text-muted">Filters</p>
                <p className="mt-0.5 text-xs text-muted">
                  Query the tenant finding ledger.
                </p>
              </div>
              <div className="flex flex-wrap items-end gap-2">
                <div>
                  <label
                    htmlFor="findings-repository-filter"
                    className="mb-1 block text-[11px] font-medium text-muted"
                  >
                    Repository
                  </label>
                  <select
                    id="findings-repository-filter"
                    value={repositoryFilter}
                    onChange={(event) => setRepositoryFilter(event.target.value)}
                    className="input-field h-9 w-40 py-1.5 text-xs"
                  >
                    <option value="">All repositories</option>
                    {repositories.map((repository) => (
                      <option key={repository.id} value={repository.slug}>
                        {repository.slug}
                      </option>
                    ))}
                    {repositoryFilter &&
                    !repositories.some((repository) => repository.slug === repositoryFilter) ? (
                      <option value={repositoryFilter}>{repositoryFilter}</option>
                    ) : null}
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="findings-severity-filter"
                    className="mb-1 block text-[11px] font-medium text-muted"
                  >
                    Severity
                  </label>
                  <select
                    id="findings-severity-filter"
                    value={severityFilter}
                    onChange={(event) => setSeverityFilter(event.target.value)}
                    className="input-field h-9 w-36 py-1.5 text-xs"
                  >
                    <option value="ALL">All severities</option>
                    {SEVERITY_OPTIONS.map((severity) => (
                      <option key={severity} value={severity}>
                        {severity}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="findings-remediation-filter"
                    className="mb-1 block text-[11px] font-medium text-muted"
                  >
                    Remediation
                  </label>
                  <select
                    id="findings-remediation-filter"
                    value={remediationFilter}
                    onChange={(event) => setRemediationFilter(event.target.value)}
                    className="input-field h-9 w-36 py-1.5 text-xs"
                  >
                    <option value="ALL">All statuses</option>
                    {REMEDIATION_OPTIONS.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </div>
                {hasFilters ? (
                  <button
                    type="button"
                    onClick={clearFilters}
                    className="btn-ghost h-9 px-2 text-xs"
                  >
                    Clear filters
                  </button>
                ) : null}
              </div>
            </>
          }
        >
          {findings.length === 0 ? (
            <EmptyState
              tone={hasFilters ? 'neutral' : 'success'}
              title={hasFilters ? 'No findings match these filters' : 'No findings recorded yet'}
              description={
                hasFilters
                  ? 'Adjust or clear the filters to see the rest of the tenant findings.'
                  : 'Findings appear here after a repository scan produces results.'
              }
            />
          ) : (
            <ul className="max-h-[40rem] divide-y divide-rule overflow-y-auto">
              {findings.map((finding) => {
                const isSelected = selected?.id === finding.id;
                return (
                  <li key={finding.id} className="relative">
                    <button
                      type="button"
                      aria-pressed={isSelected}
                      onClick={() => setSelectedId(finding.id)}
                      className={`block w-full px-5 py-4 text-left transition-colors sm:px-6 ${
                        isSelected
                          ? 'bg-pine/[0.07]'
                          : 'hover:bg-pine/[0.035]'
                      }`}
                    >
                      <span
                        aria-hidden="true"
                        className={`absolute inset-y-0 left-0 w-[3px] ${
                          isSelected ? 'bg-pine' : 'bg-transparent'
                        }`}
                      />
                      <span className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="chip-mono">{finding.rule_id}</span>
                        <RemediationBadge status={finding.remediation_status} />
                        {finding.status === 'suppressed' ? (
                          <Badge tone="warning">suppressed</Badge>
                        ) : null}
                      </span>
                      <span className="mt-2 block text-sm font-medium text-ink">
                        {finding.title}
                      </span>
                      <span className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] text-muted">
                        <span className="inline-flex items-center gap-1.5 text-ink">
                          <RepositoryIcon className="h-3.5 w-3.5 text-muted" />
                          {finding.repository}
                        </span>
                        <span className="font-mono">
                          <span className="text-muted">{finding.file}</span>
                          <span className="text-rule">:</span>
                          <span className="text-ink">{finding.line}</span>
                        </span>
                        <span>
                          commit{' '}
                          <span className="font-mono text-muted">
                            {shortSha(finding.commit_sha)}
                          </span>
                        </span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </PagePanel>

        <div className="min-w-0">
          {selected ? (
            <FindingDetail
              key={selected.id}
              tenant={tenant}
              finding={selected}
              canTriage={canTriage}
            />
          ) : (
            <SectionCard
              eyebrow="Finding detail"
              title="Select a finding"
              description="Choose a finding from the list to inspect details and triage."
              icon={<ShieldAlertIcon className="h-4 w-4" />}
            >
              <EmptyState
                title="No finding selected"
                description="Findings matching the current filters will appear in the list."
              />
            </SectionCard>
          )}
        </div>
      </div>
    </div>
  );
}
