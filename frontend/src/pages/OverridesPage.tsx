import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { useParams } from 'react-router-dom';
import { api } from '../api/client';
import type { OverrideRecord, Page } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { PageHeader, PagePanel, PageSkeleton } from '../components/page';
import { ClockIcon, PlusIcon, UserIcon } from '../components/icons';
import {
  Badge,
  EmptyState,
  ErrorPanel,
  FilterChip,
  Notice,
  Spinner,
} from '../components/ui';
import { formatTimestamp } from '../lib/format';
import {
  apiErrorMessage,
  managementKeys,
  tenantApiPath,
  useOverrides,
  useRepositories,
} from '../lib/management';
import { hasPermission, roleForTenant } from '../lib/permissions';
import { formatDaysRemaining } from '../lib/posture';

type OverrideState = 'active' | 'expired' | 'revoked';

function overrideState(override: OverrideRecord, now = Date.now()): OverrideState {
  if (override.revoked_at) return 'revoked';
  const expiry = new Date(override.expires_at).getTime();
  return Number.isFinite(expiry) && expiry > now ? 'active' : 'expired';
}

function StateBadge({ state }: { state: OverrideState }) {
  if (state === 'active') return <Badge tone="success">Active</Badge>;
  if (state === 'expired') return <Badge tone="warning">Expired</Badge>;
  return <Badge tone="neutral">Revoked</Badge>;
}

export function OverridesPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const { tenants } = useAuth();
  const queryClient = useQueryClient();
  const role = roleForTenant(tenants, tenant);
  const canManage = hasPermission(role, 'override:manage');
  const overridesQuery = useOverrides(tenant);
  const repositoriesQuery = useRepositories(tenant);

  const [stateFilter, setStateFilter] = useState<'ALL' | OverrideState>('ALL');
  const [showForm, setShowForm] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'success' | 'danger'; text: string } | null>(
    null,
  );
  const [formError, setFormError] = useState<string | null>(null);
  const [ruleId, setRuleId] = useState('');
  const [repository, setRepository] = useState('');
  const [filePattern, setFilePattern] = useState('*');
  const [owner, setOwner] = useState('');
  const [reason, setReason] = useState('');
  const [ticket, setTicket] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [confirmingId, setConfirmingId] = useState<string | null>(null);

  const createOverride = useMutation({
    mutationFn: (payload: Record<string, string>) =>
      api.post<OverrideRecord>(tenantApiPath(tenant, '/overrides'), payload),
    onSuccess: (created) => {
      queryClient.setQueryData<Page<OverrideRecord>>(
        managementKeys.overrides(tenant),
        (current) =>
          current
            ? {
                ...current,
                items: [...current.items, created],
                total: current.total + 1,
              }
            : current,
      );
      void queryClient.invalidateQueries({ queryKey: managementKeys.overrides(tenant) });
      void queryClient.invalidateQueries({ queryKey: ['dashboard', tenant] });
      void queryClient.invalidateQueries({ queryKey: ['audit', tenant] });
      setFeedback({ tone: 'success', text: `Override for ${created.rule_id} is active.` });
      setFormError(null);
      setRuleId('');
      setRepository('');
      setFilePattern('*');
      setOwner('');
      setReason('');
      setTicket('');
      setExpiresAt('');
      setShowForm(false);
    },
    onError: (caught) => {
      setFormError(apiErrorMessage(caught, 'Unable to create this override. Check the inputs.'));
    },
  });

  const revokeOverride = useMutation({
    mutationFn: (overrideId: string) =>
      api.post<OverrideRecord>(
        tenantApiPath(tenant, `/overrides/${encodeURIComponent(overrideId)}/revoke`),
      ),
    onSuccess: (updated) => {
      setConfirmingId(null);
      queryClient.setQueryData<Page<OverrideRecord>>(
        managementKeys.overrides(tenant),
        (current) =>
          current
            ? {
                ...current,
                items: current.items.map((item) => (item.id === updated.id ? updated : item)),
              }
            : current,
      );
      void queryClient.invalidateQueries({ queryKey: managementKeys.overrides(tenant) });
      void queryClient.invalidateQueries({ queryKey: ['dashboard', tenant] });
      void queryClient.invalidateQueries({ queryKey: ['audit', tenant] });
      setFeedback({ tone: 'success', text: `Override for ${updated.rule_id} revoked.` });
    },
    onError: (caught) => {
      setConfirmingId(null);
      setFeedback({
        tone: 'danger',
        text: apiErrorMessage(caught, 'Unable to revoke this override.'),
      });
    },
  });

  if (overridesQuery.isPending && !overridesQuery.data) {
    return <PageSkeleton label="Loading overrides" />;
  }
  if (overridesQuery.isError && !overridesQuery.data) {
    return (
      <ErrorPanel
        title="Overrides unavailable"
        message={apiErrorMessage(
          overridesQuery.error,
          'Overrides could not be loaded. Check the API and try again.',
        )}
        onRetry={() => void overridesQuery.refetch()}
      />
    );
  }
  if (!overridesQuery.data) {
    return <PageSkeleton label="Loading overrides" />;
  }

  const overrides = overridesQuery.data.items;
  const repositories = repositoriesQuery.data?.items ?? [];
  const stateCounts: Record<OverrideState, number> = { active: 0, expired: 0, revoked: 0 };
  for (const override of overrides) {
    stateCounts[overrideState(override)] += 1;
  }
  const stateOptions: { id: OverrideState; label: string }[] = [
    { id: 'active', label: 'Active' },
    { id: 'expired', label: 'Expired' },
    { id: 'revoked', label: 'Revoked' },
  ];
  const activeState =
    stateFilter === 'ALL' || stateCounts[stateFilter] > 0 ? stateFilter : 'ALL';
  const filtered =
    activeState === 'ALL'
      ? overrides
      : overrides.filter((override) => overrideState(override) === activeState);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    setFeedback(null);
    const rule = ruleId.trim();
    const overrideOwner = owner.trim();
    const overrideReason = reason.trim();
    const overrideTicket = ticket.trim();
    const pattern = filePattern.trim() || '*';
    if (!rule) {
      setFormError('Enter the rule ID this override applies to.');
      return;
    }
    if (!overrideOwner) {
      setFormError('Enter the owner accountable for this exception.');
      return;
    }
    if (!overrideTicket) {
      setFormError('Enter a tracking ticket for this exception.');
      return;
    }
    if (!overrideReason) {
      setFormError('Explain why this exception is needed.');
      return;
    }
    const expiry = new Date(expiresAt);
    if (!expiresAt || Number.isNaN(expiry.getTime())) {
      setFormError('Enter a valid expiry date and time.');
      return;
    }
    if (expiry.getTime() <= Date.now()) {
      setFormError('Expiry must be in the future.');
      return;
    }
    const payload: Record<string, string> = {
      rule_id: rule,
      file_pattern: pattern,
      owner: overrideOwner,
      reason: overrideReason,
      ticket: overrideTicket,
      expires_at: expiry.toISOString(),
    };
    if (repository) payload.repository = repository;
    createOverride.mutate(payload);
  }

  function toggleForm() {
    setFeedback(null);
    setFormError(null);
    setShowForm((open) => !open);
  }

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Exception governance"
        title="Overrides"
        description="Request time-bound exceptions, review lifecycle status, and revoke overrides when no longer needed."
        icon={<ClockIcon className="h-4 w-4" />}
        meta={`${overridesQuery.data.total} total`}
        actions={
          canManage ? (
            <button
              type="button"
              onClick={toggleForm}
              aria-expanded={showForm}
              aria-controls="create-override-form"
              className="btn-primary h-9 shrink-0 px-3 text-xs"
            >
              <PlusIcon className="h-3.5 w-3.5" />
              New override
            </button>
          ) : undefined
        }
        isFetching={overridesQuery.isFetching}
        onRefresh={() => {
          void overridesQuery.refetch();
          void repositoriesQuery.refetch();
        }}
      />

      {feedback ? <Notice tone={feedback.tone}>{feedback.text}</Notice> : null}

      {canManage && showForm ? (
        <section
          id="create-override-form"
          className="panel border-t-2 border-t-pine p-5 sm:p-6"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="eyebrow text-pine">Exception request</p>
              <h2 className="mt-1 font-display text-xl font-medium tracking-tight text-ink">
                New override
              </h2>
              <p className="mt-1 max-w-2xl text-sm leading-6 text-muted">
                New overrides become active immediately and remain in effect until they expire or
                are revoked.
              </p>
            </div>
            <Badge tone="accent">Override manage</Badge>
          </div>
          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {formError ? <Notice tone="danger">{formError}</Notice> : null}
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              <div>
                <label
                  htmlFor="override-rule-id"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Rule ID
                </label>
                <input
                  id="override-rule-id"
                  name="rule_id"
                  value={ruleId}
                  onChange={(event) => setRuleId(event.target.value)}
                  required
                  maxLength={120}
                  placeholder="SEC001"
                  className="input-field font-mono text-xs"
                  autoComplete="off"
                />
              </div>
              <div>
                <label
                  htmlFor="override-repository"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Repository
                </label>
                <select
                  id="override-repository"
                  value={repository}
                  onChange={(event) => setRepository(event.target.value)}
                  className="input-field text-xs"
                >
                  <option value="">All repositories</option>
                  {repositories.map((repo) => (
                    <option key={repo.id} value={repo.slug}>
                      {repo.slug}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label
                  htmlFor="override-file-pattern"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  File pattern
                </label>
                <input
                  id="override-file-pattern"
                  name="file_pattern"
                  value={filePattern}
                  onChange={(event) => setFilePattern(event.target.value)}
                  required
                  maxLength={512}
                  placeholder="*"
                  className="input-field font-mono text-xs"
                  autoComplete="off"
                />
              </div>
              <div>
                <label
                  htmlFor="override-owner"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Owner
                </label>
                <input
                  id="override-owner"
                  name="owner"
                  value={owner}
                  onChange={(event) => setOwner(event.target.value)}
                  required
                  maxLength={200}
                  placeholder="security-team"
                  className="input-field text-xs"
                  autoComplete="off"
                />
              </div>
              <div>
                <label
                  htmlFor="override-ticket"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Ticket
                </label>
                <input
                  id="override-ticket"
                  name="ticket"
                  value={ticket}
                  onChange={(event) => setTicket(event.target.value)}
                  required
                  maxLength={120}
                  placeholder="SEC-123"
                  className="input-field font-mono text-xs"
                  autoComplete="off"
                />
              </div>
              <div>
                <label
                  htmlFor="override-expires-at"
                  className="mb-1.5 block text-xs font-medium text-ink"
                >
                  Expires at
                </label>
                <input
                  id="override-expires-at"
                  name="expires_at"
                  type="datetime-local"
                  value={expiresAt}
                  onChange={(event) => setExpiresAt(event.target.value)}
                  required
                  className="input-field text-xs"
                />
              </div>
            </div>
            <div>
              <label
                htmlFor="override-reason"
                className="mb-1.5 block text-xs font-medium text-ink"
              >
                Reason
              </label>
              <textarea
                id="override-reason"
                name="reason"
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                required
                rows={3}
                maxLength={2000}
                placeholder="Explain the risk acceptance and compensating control."
                className="input-field resize-none text-xs"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                disabled={createOverride.isPending}
                className="btn-primary h-9 px-3 text-xs"
              >
                {createOverride.isPending ? (
                  <Spinner className="h-3.5 w-3.5" />
                ) : (
                  <PlusIcon className="h-3.5 w-3.5" />
                )}
                Create override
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
            <div>
              <p className="eyebrow text-muted">Lifecycle</p>
              <p className="mt-0.5 text-xs text-muted">
                Active, expired, and revoked exceptions for this tenant.
              </p>
            </div>
            {overrides.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5">
                <FilterChip
                  active={activeState === 'ALL'}
                  onClick={() => setStateFilter('ALL')}
                  count={overrides.length}
                >
                  All
                </FilterChip>
                {stateOptions.map((option) => (
                  <FilterChip
                    key={option.id}
                    active={activeState === option.id}
                    onClick={() => setStateFilter(option.id)}
                    count={stateCounts[option.id]}
                  >
                    {option.label}
                  </FilterChip>
                ))}
              </div>
            ) : undefined}
          </>
        }
      >
        {overrides.length === 0 ? (
          <EmptyState
            title="No overrides yet"
            description={
              canManage
                ? 'Use New override to record a time-bound exception, or wait for one to be requested.'
                : 'Reviewers and security engineers can create overrides when an exception is needed.'
            }
          />
        ) : filtered.length === 0 ? (
          <EmptyState
            title="No overrides in this state"
            description="Choose another lifecycle filter to see the remaining overrides."
          />
        ) : (
          <ul className="divide-y divide-rule">
            {filtered.map((override) => {
              const state = overrideState(override);
              const isConfirming = confirmingId === override.id;
              const isRevoking =
                revokeOverride.isPending && revokeOverride.variables === override.id;
              const labelTarget = `${override.rule_id} for ${override.repository ?? 'all repositories'}`;
              return (
                <li
                  key={override.id}
                  className="px-5 py-4 transition-colors hover:bg-pine/[0.035] sm:px-6"
                >
                  <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="chip-mono">{override.rule_id}</span>
                        <StateBadge state={state} />
                        <span className="text-sm font-medium text-ink">
                          {override.repository ?? 'All repositories'}
                        </span>
                        <span className="chip-mono">{override.file_pattern}</span>
                      </div>
                      <p className="mt-2 text-sm leading-6 text-muted">{override.reason}</p>
                      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px] text-muted">
                        <span className="inline-flex items-center gap-1">
                          <UserIcon className="h-3 w-3" />
                          {override.owner}
                        </span>
                        <span>
                          Ticket <span className="font-mono text-ink">{override.ticket}</span>
                        </span>
                        <span>
                          {state === 'revoked' && override.revoked_at
                            ? `Revoked ${formatTimestamp(override.revoked_at)}`
                            : `Expires ${formatTimestamp(override.expires_at)}`}
                        </span>
                        {state === 'active' ? (
                          <span className="font-mono font-medium text-brass-ink">
                            {formatDaysRemaining(override.expires_at)}
                          </span>
                        ) : null}
                        {state === 'revoked' && override.revoked_at ? (
                          <span>Expired {formatTimestamp(override.expires_at)}</span>
                        ) : null}
                        <span>
                          Created by {override.created_by} on {formatTimestamp(override.created_at)}
                        </span>
                      </div>
                    </div>

                    {canManage && !override.revoked_at ? (
                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        {isConfirming ? (
                          <>
                            <span className="text-xs font-medium text-seal">Revoke this override?</span>
                            <button
                              type="button"
                              onClick={() => {
                                setFeedback(null);
                                revokeOverride.mutate(override.id);
                              }}
                              disabled={isRevoking}
                              aria-label={`Confirm revoke override ${labelTarget}`}
                              className="btn-primary h-8 px-3 text-xs"
                            >
                              {isRevoking ? <Spinner className="h-3.5 w-3.5" /> : null}
                              Confirm revoke
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmingId(null)}
                              disabled={isRevoking}
                              className="btn-secondary h-8 px-3 text-xs"
                            >
                              Keep override
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            onClick={() => {
                              setFeedback(null);
                              setConfirmingId(override.id);
                            }}
                            aria-label={`Revoke override ${labelTarget}`}
                            className="btn-secondary h-8 border-seal/30 px-3 text-xs text-seal hover:border-seal/50 hover:bg-seal/[0.06]"
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </PagePanel>
    </div>
  );
}
