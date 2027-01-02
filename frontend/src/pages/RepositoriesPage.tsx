import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api/client';
import type { RepositoryRecord } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { PageError, PageHeader, PagePanel, PageSkeleton } from '../components/page';
import { PlusIcon, RepositoryIcon, SearchIcon } from '../components/icons';
import {
  Badge,
  DecisionBadge,
  EmptyState,
  EvidenceBadge,
  Notice,
  Spinner,
} from '../components/ui';
import { useDashboard } from '../lib/dashboard';
import { formatTimestamp, shortSha } from '../lib/format';
import { apiErrorMessage, managementKeys, tenantApiPath } from '../lib/management';
import { hasPermission, roleForTenant } from '../lib/permissions';

export function RepositoriesPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const { tenants } = useAuth();
  const queryClient = useQueryClient();
  const role = roleForTenant(tenants, tenant);
  const canManage = hasPermission(role, 'repository:manage');
  const { data, isPending, isError, error, refetch, isFetching } = useDashboard(tenant);
  const [query, setQuery] = useState('');
  const [showForm, setShowForm] = useState(false);
  const [slug, setSlug] = useState('');
  const [sourceType, setSourceType] = useState<'source_path' | 'clone_url'>('source_path');
  const [sourceValue, setSourceValue] = useState('');
  const [defaultBranch, setDefaultBranch] = useState('main');
  const [formError, setFormError] = useState<string | null>(null);
  const [createdMessage, setCreatedMessage] = useState<string | null>(null);

  const createRepository = useMutation({
    mutationFn: (payload: Record<string, string>) =>
      api.post<RepositoryRecord>(tenantApiPath(tenant, '/repositories'), payload),
    onSuccess: (repository) => {
      setCreatedMessage(`Repository “${repository.slug}” is registered and ready for scans.`);
      setSlug('');
      setSourceValue('');
      setDefaultBranch('main');
      setFormError(null);
      setShowForm(false);
      void queryClient.invalidateQueries({ queryKey: ['dashboard', tenant] });
      void queryClient.invalidateQueries({ queryKey: managementKeys.repositories(tenant) });
      void queryClient.invalidateQueries({ queryKey: ['audit', tenant] });
    },
  });

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    setCreatedMessage(null);
    const normalizedSlug = slug.trim();
    const source = sourceValue.trim();
    const branch = defaultBranch.trim();
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(normalizedSlug)) {
      setFormError('Slug must start with a lowercase letter or number and contain only lowercase letters, numbers, or hyphens.');
      return;
    }
    if (!source) {
      setFormError(sourceType === 'source_path' ? 'Enter the local checkout path.' : 'Enter the clone URL.');
      return;
    }
    if (!branch) {
      setFormError('Enter a default branch.');
      return;
    }
    const payload: Record<string, string> = {
      slug: normalizedSlug,
      default_branch: branch,
    };
    payload[sourceType] = source;
    try {
      await createRepository.mutateAsync(payload);
    } catch (caught) {
      setFormError(apiErrorMessage(caught, 'Unable to register this repository.'));
    }
  }

  if (isPending) return <PageSkeleton label="Loading repositories" />;
  if (isError && !data) return <PageError error={error} onRetry={() => void refetch()} />;
  if (!data) return <PageSkeleton label="Loading repositories" />;

  const repositories = data.repositories;
  const needle = query.trim().toLowerCase();
  const filtered = needle
    ? repositories.filter((repository) => repository.repository.toLowerCase().includes(needle))
    : repositories;
  const basePath = `/t/${encodeURIComponent(tenant)}`;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Asset inventory"
        title="Repositories"
        description="Registered repositories and the risk recorded by their latest scan."
        icon={<RepositoryIcon className="h-4 w-4" />}
        meta={`Generated ${formatTimestamp(data.generated_at)}`}
        actions={
          canManage ? (
            <button
              type="button"
              onClick={() => {
                setCreatedMessage(null);
                setFormError(null);
                setShowForm((open) => !open);
              }}
              className="btn-primary h-9 shrink-0 px-3 text-xs"
              aria-expanded={showForm}
              aria-controls="register-repository-form"
            >
              <PlusIcon className="h-3.5 w-3.5" />
              Register repository
            </button>
          ) : undefined
        }
        isFetching={isFetching}
        onRefresh={() => void refetch()}
      />

      {createdMessage ? <Notice tone="success">{createdMessage}</Notice> : null}

      {canManage && showForm ? (
        <section
          id="register-repository-form"
          className="panel border-t-2 border-t-pine p-5 sm:p-6"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="eyebrow text-pine">Onboarding</p>
              <h2 className="mt-1 font-display text-xl font-medium tracking-tight text-ink">
                Register repository
              </h2>
              <p className="mt-1 max-w-2xl text-sm leading-6 text-muted">
                Bind a local checkout or clone URL to this tenant so scans can target it.
              </p>
            </div>
            <Badge tone="accent">Repository manage</Badge>
          </div>
          <form onSubmit={(event) => void handleSubmit(event)} className="mt-5 space-y-4">
            {formError ? <Notice tone="danger">{formError}</Notice> : null}
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
              <div>
                <label htmlFor="repo-slug" className="mb-1.5 block text-xs font-medium text-ink">
                  Repository slug
                </label>
                <input
                  id="repo-slug"
                  name="slug"
                  value={slug}
                  onChange={(event) => setSlug(event.target.value)}
                  required
                  maxLength={64}
                  pattern="[a-z0-9][a-z0-9-]{0,63}"
                  placeholder="payments-api"
                  className="input-field font-mono text-xs"
                  autoComplete="off"
                />
                <p className="mt-1.5 text-[11px] text-muted">
                  Lowercase letters, numbers, and hyphens.
                </p>
              </div>
              <div>
                <label
                  htmlFor="repo-default-branch"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Default branch
                </label>
                <input
                  id="repo-default-branch"
                  name="default_branch"
                  value={defaultBranch}
                  onChange={(event) => setDefaultBranch(event.target.value)}
                  required
                  maxLength={120}
                  className="input-field font-mono text-xs"
                  autoComplete="off"
                />
              </div>
              <div>
                <label
                  htmlFor="repo-source-type"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Source type
                </label>
                <select
                  id="repo-source-type"
                  value={sourceType}
                  onChange={(event) =>
                    setSourceType(event.target.value === 'clone_url' ? 'clone_url' : 'source_path')
                  }
                  className="input-field text-xs"
                >
                  <option value="source_path">Local checkout path</option>
                  <option value="clone_url">Clone URL</option>
                </select>
              </div>
              <div>
                <label
                  htmlFor="repo-source-value"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  {sourceType === 'source_path' ? 'Local checkout path' : 'Clone URL'}
                </label>
                <input
                  id="repo-source-value"
                  name={sourceType}
                  value={sourceValue}
                  onChange={(event) => setSourceValue(event.target.value)}
                  required
                  maxLength={sourceType === 'source_path' ? 1024 : 2048}
                  placeholder={
                    sourceType === 'source_path'
                      ? '/data/checkouts/my-repository'
                      : 'https://github.com/org/repository.git'
                  }
                  className="input-field font-mono text-xs"
                  autoComplete="off"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                disabled={createRepository.isPending}
                className="btn-primary h-9 px-3 text-xs"
              >
                {createRepository.isPending ? <Spinner className="h-3.5 w-3.5" /> : <PlusIcon className="h-3.5 w-3.5" />}
                Register repository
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
          repositories.length > 0 ? (
            <>
              <p className="text-xs text-muted">
                Filter the list by repository name or review the latest decision and evidence status.
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <label htmlFor="repository-filter" className="sr-only">
                    Filter repositories
                  </label>
                  <SearchIcon className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
                  <input
                    id="repository-filter"
                    type="search"
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    placeholder="Filter repositories"
                    className="input-field h-9 w-44 py-1.5 pl-9 text-xs sm:w-56"
                  />
                </div>
                <Badge tone="neutral">
                  {filtered.length === repositories.length
                    ? `${repositories.length} total`
                    : `${filtered.length} of ${repositories.length}`}
                </Badge>
              </div>
            </>
          ) : undefined
        }
      >
        {repositories.length === 0 ? (
          <EmptyState
            title="No repositories yet"
            description={
              canManage
                ? 'Use Register repository to bind a checkout or clone URL, then submit the first scan.'
                : 'Ask a security engineer or administrator to register a repository for this tenant.'
            }
          />
        ) : filtered.length === 0 ? (
          <EmptyState
            title="No repositories match that filter"
            description="Try a different repository name, or clear the filter to see everything."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <caption className="sr-only">Repository risk from the latest scans</caption>
              <thead>
                <tr>
                  <th scope="col">Repository</th>
                  <th scope="col">Active</th>
                  <th scope="col">Blocking</th>
                  <th scope="col">Suppressed</th>
                  <th scope="col">Last commit</th>
                  <th scope="col">Decision</th>
                  <th scope="col">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((repository) => (
                  <tr key={repository.repository}>
                    <td>
                      <div className="flex items-center gap-3">
                        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded border border-rule bg-docket font-mono text-[10px] font-semibold text-pine">
                          {repository.repository.slice(0, 2).toUpperCase()}
                        </span>
                        <Link
                          to={`${basePath}/scans?repository=${encodeURIComponent(repository.repository)}`}
                          className="font-medium text-ink underline-offset-4 transition-colors hover:text-mintink hover:underline"
                        >
                          {repository.repository}
                        </Link>
                      </div>
                    </td>
                    <td className="font-mono text-xs tabular-nums text-muted">
                      {repository.total_findings}
                    </td>
                    <td>
                      {repository.blocking_findings > 0 ? (
                        <span className="inline-flex min-w-6 items-center justify-center rounded-[3px] border border-seal/25 bg-seal/[0.08] px-1.5 py-0.5 font-mono text-xs font-semibold text-seal tabular-nums">
                          {repository.blocking_findings}
                        </span>
                      ) : (
                        <span className="font-mono text-xs text-muted/70">0</span>
                      )}
                    </td>
                    <td className="font-mono text-xs tabular-nums text-muted">
                      {repository.suppressed_findings}
                    </td>
                    <td>
                      <span className="chip-mono">{shortSha(repository.last_scan_commit)}</span>
                    </td>
                    <td>
                      <DecisionBadge decision={repository.last_scan_decision} />
                    </td>
                    <td>
                      <EvidenceBadge verified={repository.evidence_verified} />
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
