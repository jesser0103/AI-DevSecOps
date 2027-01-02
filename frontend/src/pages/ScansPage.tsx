import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import type { ScanJob, ScanModelMetadata } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { PageHeader, PagePanel, PageSkeleton } from '../components/page';
import { PlusIcon, RepositoryIcon, ScanIcon } from '../components/icons';
import {
  Badge,
  DecisionBadge,
  EmptyState,
  ErrorPanel,
  EvidenceBadge,
  Notice,
  ScanStatusBadge,
  Spinner,
} from '../components/ui';
import { useDashboard } from '../lib/dashboard';
import { formatRelativeTime, formatStatus, formatTimestamp, shortSha } from '../lib/format';
import {
  apiErrorMessage,
  managementKeys,
  tenantApiPath,
  useRepositories,
  useScans,
} from '../lib/management';
import { hasPermission, roleForTenant } from '../lib/permissions';

export function ScansPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { tenants } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const role = roleForTenant(tenants, tenant);
  const canCreate = hasPermission(role, 'scan:create');
  const repositoryFilter = searchParams.get('repository') ?? '';
  const scansQuery = useScans(tenant, repositoryFilter);
  const repositoriesQuery = useRepositories(tenant);
  const { refetch: refetchDashboard } = useDashboard(tenant);

  const repositories = repositoriesQuery.data?.items ?? [];
  const [showForm, setShowForm] = useState(false);
  const [formRepository, setFormRepository] = useState(repositoryFilter);
  const [commitSha, setCommitSha] = useState('');
  const [modelName, setModelName] = useState('');
  const [modelDigest, setModelDigest] = useState('');
  const [modelPolicy, setModelPolicy] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const createScan = useMutation({
    mutationFn: ({
      repository,
      payload,
    }: {
      repository: string;
      payload: { commit_sha: string; model?: ScanModelMetadata };
    }) =>
      api.post<ScanJob>(
        tenantApiPath(tenant, `/repositories/${encodeURIComponent(repository)}/scans`),
        payload,
      ),
    onSuccess: (job) => {
      void queryClient.invalidateQueries({ queryKey: ['scans', tenant] });
      void queryClient.invalidateQueries({ queryKey: managementKeys.scan(tenant, job.id) });
      void queryClient.invalidateQueries({ queryKey: ['dashboard', tenant] });
    },
  });

  function updateRepositoryFilter(value: string) {
    const next = new URLSearchParams(searchParams);
    if (value) next.set('repository', value);
    else next.delete('repository');
    setSearchParams(next, { replace: true });
  }

  function openScanForm() {
    setFormError(null);
    setFormRepository((current) => current || repositoryFilter || repositories[0]?.slug || '');
    setShowForm((open) => !open);
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    if (!formRepository) {
      setFormError('Select a repository to scan.');
      return;
    }
    const sha = commitSha.trim();
    if (!/^[0-9a-fA-F]{7,64}$/.test(sha)) {
      setFormError('Commit SHA must contain 7 to 64 hexadecimal characters.');
      return;
    }
    const payload: { commit_sha: string; model?: ScanModelMetadata } = { commit_sha: sha };
    if (modelName.trim()) {
      const model: ScanModelMetadata = { name: modelName.trim() };
      if (modelDigest.trim()) model.digest = modelDigest.trim();
      if (modelPolicy.trim()) model.policy_version = modelPolicy.trim();
      payload.model = model;
    }
    try {
      const job = await createScan.mutateAsync({ repository: formRepository, payload });
      setCommitSha('');
      setModelName('');
      setModelDigest('');
      setModelPolicy('');
      setShowForm(false);
      navigate(`/t/${encodeURIComponent(tenant)}/scans/${encodeURIComponent(job.id)}`);
    } catch (caught) {
      setFormError(apiErrorMessage(caught, 'Unable to submit this scan. Check the inputs and try again.'));
    }
  }

  if (scansQuery.isPending && !scansQuery.data) {
    return <PageSkeleton label="Loading scans" />;
  }
  if (scansQuery.isError && !scansQuery.data) {
    return (
      <ErrorPanel
        title="Scans unavailable"
        message={apiErrorMessage(scansQuery.error, 'The scan history could not be loaded. Check the API and try again.')}
        onRetry={() => {
          void scansQuery.refetch();
          void refetchDashboard();
        }}
      />
    );
  }
  if (!scansQuery.data) return <PageSkeleton label="Loading scans" />;

  const scans = scansQuery.data.items;
  const basePath = `/t/${encodeURIComponent(tenant)}`;
  const repositoryOptions = repositories.length > 0 ? repositories : [];
  const hasActiveScan = scans.some((job) => job.status === 'queued' || job.status === 'running');

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Scan operations"
        title="Scans"
        description="Submit repository scans, follow queued work, and open evidence for each job."
        icon={<ScanIcon className="h-4 w-4" />}
        meta={`${scansQuery.data.total} recorded`}
        actions={
          canCreate ? (
            <button
              type="button"
              onClick={openScanForm}
              className="btn-primary h-9 shrink-0 px-3 text-xs"
              aria-expanded={showForm}
              aria-controls="submit-scan-form"
            >
              <PlusIcon className="h-3.5 w-3.5" />
              Submit scan
            </button>
          ) : undefined
        }
        isFetching={scansQuery.isFetching}
        onRefresh={() => void scansQuery.refetch()}
      />

      {repositoriesQuery.data && repositories.length === 0 ? (
        <Notice tone="info">
          No repositories are registered yet.{' '}
          {hasPermission(role, 'repository:manage') ? (
            <Link to={`${basePath}/repositories`} className="font-semibold text-pine underline underline-offset-4">
              Register a repository
            </Link>
          ) : (
            'Ask a security engineer or administrator to register one.'
          )}{' '}
          before submitting a scan.
        </Notice>
      ) : null}

      {canCreate && showForm ? (
        <section id="submit-scan-form" className="panel border-t-2 border-t-pine p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="eyebrow text-pine">New scan</p>
              <h2 className="mt-1 font-display text-xl font-medium tracking-tight text-ink">Submit scan</h2>
              <p className="mt-1 max-w-2xl text-sm leading-6 text-muted">
                Queue a scan for a commit in a registered repository. The worker records findings,
                decision, and signed evidence when it finishes.
              </p>
            </div>
            <Badge tone="accent">Scan create</Badge>
          </div>
          <form onSubmit={(event) => void handleSubmit(event)} className="mt-5 space-y-4">
            {formError ? <Notice tone="danger">{formError}</Notice> : null}
            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label htmlFor="scan-repository" className="mb-1.5 block text-xs font-medium text-ink">
                  Repository
                </label>
                <select
                  id="scan-repository"
                  value={formRepository}
                  onChange={(event) => setFormRepository(event.target.value)}
                  required
                  className="input-field text-xs"
                >
                  <option value="" disabled>
                    Select a repository
                  </option>
                  {repositoryOptions.map((repository) => (
                    <option key={repository.id} value={repository.slug}>
                      {repository.slug}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="scan-commit-sha" className="mb-1.5 block text-xs font-medium text-ink">
                  Commit SHA
                </label>
                <input
                  id="scan-commit-sha"
                  name="commit_sha"
                  value={commitSha}
                  onChange={(event) => setCommitSha(event.target.value)}
                  required
                  minLength={7}
                  maxLength={64}
                  pattern="[0-9a-fA-F]{7,64}"
                  placeholder="abcdef1234567890"
                  className="input-field font-mono text-xs"
                  autoComplete="off"
                />
                <p className="mt-1.5 text-[11px] text-muted">
                  Hex commit identifier, 7 to 64 characters.
                </p>
              </div>
            </div>
            <details className="panel-inset p-4">
              <summary className="cursor-pointer text-xs font-semibold text-ink">
                Model metadata (optional)
              </summary>
              <p className="mt-2 text-[11px] leading-5 text-muted">
                Records the model identity used upstream when the scan pipeline already ran LLM
                analysis. Leave blank when the service worker performs its own scan.
              </p>
              <div className="mt-3 grid gap-4 md:grid-cols-3">
                <div>
                  <label htmlFor="scan-model-name" className="mb-1.5 block text-xs font-medium text-ink">
                    Model name
                  </label>
                  <input
                    id="scan-model-name"
                    value={modelName}
                    onChange={(event) => setModelName(event.target.value)}
                    maxLength={120}
                    placeholder="not-invoked"
                    className="input-field font-mono text-xs"
                    autoComplete="off"
                  />
                </div>
                <div>
                  <label htmlFor="scan-model-digest" className="mb-1.5 block text-xs font-medium text-ink">
                    Model digest
                  </label>
                  <input
                    id="scan-model-digest"
                    value={modelDigest}
                    onChange={(event) => setModelDigest(event.target.value)}
                    placeholder="sha256:…"
                    className="input-field font-mono text-xs"
                    autoComplete="off"
                  />
                </div>
                <div>
                  <label htmlFor="scan-model-policy" className="mb-1.5 block text-xs font-medium text-ink">
                    Policy version
                  </label>
                  <input
                    id="scan-model-policy"
                    value={modelPolicy}
                    onChange={(event) => setModelPolicy(event.target.value)}
                    maxLength={120}
                    placeholder="2026.1"
                    className="input-field font-mono text-xs"
                    autoComplete="off"
                  />
                </div>
              </div>
            </details>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                disabled={createScan.isPending || repositories.length === 0}
                className="btn-primary h-9 px-3 text-xs"
              >
                {createScan.isPending ? <Spinner className="h-3.5 w-3.5" /> : <ScanIcon className="h-3.5 w-3.5" />}
                Queue scan
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowForm(false);
                  setFormError(null);
                }}
                className="btn-secondary h-9 px-3 text-xs"
              >
                Cancel
              </button>
            </div>
          </form>
        </section>
      ) : null}

      <PagePanel
        toolbar={
          <>
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="scan-repository-filter" className="text-xs font-medium text-muted">
                Repository
              </label>
              <select
                id="scan-repository-filter"
                value={repositoryFilter}
                onChange={(event) => updateRepositoryFilter(event.target.value)}
                className="input-field h-9 w-48 py-1.5 text-xs"
              >
                <option value="">All repositories</option>
                {repositories.map((repository) => (
                  <option key={repository.id} value={repository.slug}>
                    {repository.slug}
                  </option>
                ))}
                {repositoryFilter && !repositories.some((repository) => repository.slug === repositoryFilter) ? (
                  <option value={repositoryFilter}>{repositoryFilter}</option>
                ) : null}
              </select>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {hasActiveScan ? (
                <span className="flex items-center gap-1.5 text-[11px] font-medium text-pine" role="status">
                  <Spinner className="h-3.5 w-3.5" />
                  Live polling
                </span>
              ) : null}
              <Badge tone="neutral">
                {repositoryFilter ? `${scans.length} matching` : `${scansQuery.data.total} total`}
              </Badge>
            </div>
          </>
        }
      >
        {scans.length === 0 ? (
          <EmptyState
            title={repositoryFilter ? 'No scans for this repository' : 'No scans yet'}
            description={
              repositoryFilter
                ? 'Clear the repository filter or submit a scan for this repository.'
                : 'Submit a scan for a registered repository to populate findings, decisions, and evidence.'
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <caption className="sr-only">Scan jobs</caption>
              <thead>
                <tr>
                  <th scope="col">Repository</th>
                  <th scope="col">Commit</th>
                  <th scope="col">Status</th>
                  <th scope="col">Decision</th>
                  <th scope="col">Evidence</th>
                  <th scope="col">Attempts</th>
                  <th scope="col">Updated</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {scans.map((job) => (
                  <tr key={job.id}>
                    <td>
                      <div className="flex items-center gap-2.5">
                        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded border border-rule bg-docket text-pine">
                          <RepositoryIcon className="h-3.5 w-3.5" />
                        </span>
                        <span className="font-medium text-ink">{job.repository}</span>
                      </div>
                    </td>
                    <td>
                      <span className="chip-mono">{shortSha(job.commit_sha)}</span>
                    </td>
                    <td>
                      <ScanStatusBadge status={job.status} />
                      {job.error ? (
                        <p className="mt-1.5 max-w-56 truncate text-[11px] text-seal" title={job.error}>
                          {job.error}
                        </p>
                      ) : null}
                    </td>
                    <td>
                      {job.decision ? (
                        <DecisionBadge decision={job.decision} />
                      ) : (
                        <Badge tone="neutral">{formatStatus(job.status)}</Badge>
                      )}
                    </td>
                    <td>
                      <EvidenceBadge verified={job.evidence_verified} />
                    </td>
                    <td className="font-mono text-xs tabular-nums text-muted">{job.attempts}</td>
                    <td>
                      <span className="text-xs text-muted" title={formatTimestamp(job.updated_at)}>
                        {formatRelativeTime(job.updated_at)}
                      </span>
                    </td>
                    <td>
                      <Link
                        to={`${basePath}/scans/${encodeURIComponent(job.id)}`}
                        className="btn-secondary h-8 px-2.5 text-xs"
                        aria-label={`Open scan ${shortSha(job.commit_sha)} for ${job.repository}`}
                      >
                        Open
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </PagePanel>
    </div>
  );
}
