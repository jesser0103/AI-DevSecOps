import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { useParams } from 'react-router-dom';
import { api } from '../api/client';
import type { MemberRecord } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { PageHeader, PagePanel, PageSkeleton } from '../components/page';
import { LockIcon, PlusIcon, TrashIcon, UsersIcon } from '../components/icons';
import {
  Badge,
  EmptyState,
  ErrorPanel,
  Notice,
  Spinner,
} from '../components/ui';
import { formatTimestamp, initials, shortId } from '../lib/format';
import {
  apiErrorMessage,
  managementKeys,
  tenantApiPath,
  useMembers,
} from '../lib/management';
import {
  hasPermission,
  ROLE_OPTIONS,
  roleForTenant,
  roleLabel,
} from '../lib/permissions';

interface Feedback {
  tone: 'success' | 'danger';
  text: string;
}

function invalidateMembers(queryClient: ReturnType<typeof useQueryClient>, tenant: string) {
  void queryClient.invalidateQueries({ queryKey: managementKeys.members(tenant) });
  void queryClient.invalidateQueries({ queryKey: ['audit', tenant] });
  void queryClient.invalidateQueries({ queryKey: ['dashboard', tenant] });
}

function MemberRow({
  tenant,
  member,
  canManage,
  isSelf,
  onFeedback,
  onClearFeedback,
}: {
  tenant: string;
  member: MemberRecord;
  canManage: boolean;
  isSelf: boolean;
  onFeedback: (feedback: Feedback) => void;
  onClearFeedback: () => void;
}) {
  const queryClient = useQueryClient();
  const [roleValue, setRoleValue] = useState(member.role);
  const [confirming, setConfirming] = useState(false);

  const updateMember = useMutation({
    mutationFn: (nextRole: string) =>
      api.patch<MemberRecord>(
        tenantApiPath(tenant, `/members/${encodeURIComponent(member.id)}`),
        { role: nextRole },
      ),
    onSuccess: (updated) => {
      setRoleValue(updated.role);
      invalidateMembers(queryClient, tenant);
      onFeedback({
        tone: 'success',
        text: `Role for ${updated.subject} updated to ${roleLabel(updated.role)}.`,
      });
    },
    onError: (caught) => {
      setRoleValue(member.role);
      onFeedback({
        tone: 'danger',
        text: apiErrorMessage(caught, 'Unable to update this member role.'),
      });
    },
  });

  const deleteMember = useMutation({
    mutationFn: () =>
      api.delete<void>(tenantApiPath(tenant, `/members/${encodeURIComponent(member.id)}`)),
    onSuccess: () => {
      invalidateMembers(queryClient, tenant);
      onFeedback({
        tone: 'success',
        text: `Removed ${member.subject} from the tenant.`,
      });
    },
    onError: (caught) => {
      setConfirming(false);
      onFeedback({
        tone: 'danger',
        text: apiErrorMessage(caught, 'Unable to remove this member.'),
      });
    },
  });

  const busy = updateMember.isPending || deleteMember.isPending;

  return (
    <tr>
      <td>
        <div className="flex items-center gap-3">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded border border-pine/25 bg-pine/[0.08] text-[11px] font-semibold text-pine">
            {initials(member.subject)}
          </span>
          <div className="min-w-0">
            <p className="truncate font-medium text-ink">{member.subject}</p>
            <p className="mt-0.5 font-mono text-[11px] text-muted">
              {isSelf ? 'Current session' : shortId(member.id)}
            </p>
          </div>
        </div>
      </td>
      <td>
        <label htmlFor={`member-role-${member.id}`} className="sr-only">
          Role for {member.subject}
        </label>
        <select
          id={`member-role-${member.id}`}
          value={roleValue}
          disabled={!canManage || busy}
          onChange={(event) => {
            const nextRole = event.target.value;
            setRoleValue(nextRole);
            onClearFeedback();
            updateMember.mutate(nextRole);
          }}
          className="input-field h-9 w-44 py-1.5 text-xs"
        >
          {ROLE_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </td>
      <td className="text-xs text-muted">{formatTimestamp(member.created_at)}</td>
      <td>
        {canManage ? (
          confirming ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium text-seal">Remove {member.subject}?</span>
              <button
                type="button"
                onClick={() => deleteMember.mutate()}
                disabled={busy}
                aria-label={`Confirm remove member ${member.subject}`}
                className="btn-primary h-8 px-3 text-xs"
              >
                {deleteMember.isPending ? <Spinner className="h-3.5 w-3.5" /> : null}
                Confirm remove
              </button>
              <button
                type="button"
                onClick={() => setConfirming(false)}
                disabled={busy}
                className="btn-secondary h-8 px-3 text-xs"
              >
                Keep member
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => {
                onClearFeedback();
                setConfirming(true);
              }}
              aria-label={`Remove member ${member.subject}`}
              className="btn-secondary h-8 border-seal/30 px-2.5 text-xs text-seal hover:border-seal/50 hover:bg-seal/[0.06]"
            >
              <TrashIcon className="h-3.5 w-3.5" />
              Remove
            </button>
          )
        ) : null}
      </td>
    </tr>
  );
}

export function MembersPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const { tenants, user } = useAuth();
  const queryClient = useQueryClient();
  const role = roleForTenant(tenants, tenant);
  const canManage = hasPermission(role, 'member:manage');
  const membersQuery = useMembers(tenant, canManage);

  const [subject, setSubject] = useState('');
  const [newRole, setNewRole] = useState<string>('developer');
  const [formError, setFormError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<Feedback | null>(null);

  const addMember = useMutation({
    mutationFn: (payload: { subject: string; role: string }) =>
      api.post<MemberRecord>(tenantApiPath(tenant, '/members'), payload),
    onSuccess: (member) => {
      invalidateMembers(queryClient, tenant);
      setFeedback({
        tone: 'success',
        text: `${member.subject} is now ${roleLabel(member.role)}.`,
      });
      setFormError(null);
      setSubject('');
      setNewRole('developer');
    },
    onError: (caught) => {
      setFeedback(null);
      setFormError(apiErrorMessage(caught, 'Unable to save this member.'));
    },
  });

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    setFeedback(null);
    const trimmed = subject.trim();
    if (!trimmed) {
      setFormError('Enter the member subject.');
      return;
    }
    if (!ROLE_OPTIONS.some((option) => option.value === newRole)) {
      setFormError('Choose a valid role.');
      return;
    }
    addMember.mutate({ subject: trimmed, role: newRole });
  }

  if (!canManage) {
    return (
      <div className="space-y-6">
        <PageHeader
          eyebrow="Access control"
          title="Members"
          description="Manage tenant members and their roles."
          icon={<UsersIcon className="h-4 w-4" />}
        />
        <section className="panel">
          <EmptyState
            tone="warning"
            title="Administrator access required"
            description="Only tenant administrators can view or manage members and roles."
            icon={<LockIcon className="h-5 w-5" />}
          />
        </section>
      </div>
    );
  }

  if (membersQuery.isPending && !membersQuery.data) {
    return <PageSkeleton label="Loading members" />;
  }
  if (membersQuery.isError && !membersQuery.data) {
    return (
      <ErrorPanel
        title="Members unavailable"
        message={apiErrorMessage(
          membersQuery.error,
          'Members could not be loaded. Check the API and try again.',
        )}
        onRetry={() => void membersQuery.refetch()}
      />
    );
  }
  if (!membersQuery.data) {
    return <PageSkeleton label="Loading members" />;
  }

  const members = membersQuery.data.items;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Access control"
        title="Members"
        description="Add tenant members and assign roles. At least one administrator is always required."
        icon={<UsersIcon className="h-4 w-4" />}
        meta={`${membersQuery.data.total} member${membersQuery.data.total === 1 ? '' : 's'}`}
        actions={<Badge tone="accent">Administrator</Badge>}
        isFetching={membersQuery.isFetching}
        onRefresh={() => void membersQuery.refetch()}
      />

      {feedback ? <Notice tone={feedback.tone}>{feedback.text}</Notice> : null}

      <section className="panel border-t-2 border-t-pine p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <p className="eyebrow text-pine">Role assignment</p>
            <h2 className="mt-1 font-display text-xl font-medium tracking-tight text-ink">
              Add or update member
            </h2>
            <p className="mt-1 max-w-2xl text-sm leading-6 text-muted">
              Entering an existing subject updates their role instead of creating a duplicate.
            </p>
          </div>
          <Badge tone="accent">Member manage</Badge>
        </div>
        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          {formError ? <Notice tone="danger">{formError}</Notice> : null}
          <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_14rem]">
            <div>
              <label
                htmlFor="member-subject"
                className="mb-1.5 block text-xs font-medium text-ink"
              >
                Subject
              </label>
              <input
                id="member-subject"
                name="subject"
                value={subject}
                onChange={(event) => setSubject(event.target.value)}
                required
                maxLength={200}
                placeholder="alice@example.test"
                className="input-field text-xs"
                autoComplete="off"
              />
            </div>
            <div>
              <label
                htmlFor="member-role"
                className="mb-1.5 block text-xs font-medium text-ink"
              >
                Role
              </label>
              <select
                id="member-role"
                name="role"
                value={newRole}
                onChange={(event) => setNewRole(event.target.value)}
                className="input-field text-xs"
              >
                {ROLE_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <button
            type="submit"
            disabled={addMember.isPending}
            className="btn-primary h-9 px-3 text-xs"
          >
            {addMember.isPending ? (
              <Spinner className="h-3.5 w-3.5" />
            ) : (
              <PlusIcon className="h-3.5 w-3.5" />
            )}
            Add member
          </button>
        </form>
      </section>

      <PagePanel
        toolbar={
          <>
            <div>
              <p className="eyebrow text-muted">Tenant access</p>
              <p className="mt-0.5 text-xs text-muted">
                Role changes are audited and enforced by the API.
              </p>
            </div>
            <Badge tone="neutral">{members.length} shown</Badge>
          </>
        }
      >
        {members.length === 0 ? (
          <EmptyState
            title="No members yet"
            description="Add the first administrator to grant access to this tenant."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <caption className="sr-only">Tenant members and roles</caption>
              <thead>
                <tr>
                  <th scope="col">Subject</th>
                  <th scope="col">Role</th>
                  <th scope="col">Added</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {members.map((member) => (
                  <MemberRow
                    key={member.id}
                    tenant={tenant}
                    member={member}
                    canManage={canManage}
                    isSelf={user?.subject === member.subject}
                    onFeedback={setFeedback}
                    onClearFeedback={() => setFeedback(null)}
                  />
                ))}
              </tbody>
            </table>
            {membersQuery.data.has_more ? (
              <p className="border-t border-rule px-5 py-3 text-[11px] text-muted sm:px-6">
                Showing {members.length} of {membersQuery.data.total} members.
              </p>
            ) : null}
          </div>
        )}
      </PagePanel>
    </div>
  );
}
