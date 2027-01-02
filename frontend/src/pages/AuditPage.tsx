import { useState } from 'react';
import { useParams } from 'react-router-dom';
import { PageHeader, PagePanel } from '../components/page';
import { RefreshIcon, ShieldIcon } from '../components/icons';
import { Badge, EmptyState, FilterChip } from '../components/ui';
import { auditCategories, auditEventVisual, type AuditCategoryId } from '../lib/audit';
import { useAuditEvents } from '../lib/dashboard';
import { formatRelativeTime, formatTimestamp, shortId } from '../lib/format';

export function AuditPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const [category, setCategory] = useState<AuditCategoryId>('all');
  const { data, isPending, isError, refetch, isFetching } = useAuditEvents(tenant);

  const items = data?.items ?? [];
  const categoryOptions = auditCategories
    .map((entry) => ({
      ...entry,
      count: items.filter((event) => entry.match(event.action)).length,
    }))
    .filter((entry) => entry.id === 'all' || entry.count > 0);
  const activeCategory = categoryOptions.some((entry) => entry.id === category) ? category : 'all';
  const activeMatcher =
    auditCategories.find((entry) => entry.id === activeCategory)?.match ?? (() => true);
  const filteredItems = items.filter((event) => activeMatcher(event.action));

  return (
    <section id="audit" className="scroll-mt-24 space-y-6">
      <PageHeader
        eyebrow="Accountability"
        title="Audit trail"
        description="Recent security-relevant mutations and sign-in events for this tenant."
        icon={<ShieldIcon className="h-4 w-4" />}
        actions={<Badge tone="neutral">{data ? `${data.total} recorded` : 'Read-only'}</Badge>}
        isFetching={isFetching}
        onRefresh={() => void refetch()}
      />

      <PagePanel
        toolbar={
          data && data.items.length > 0 ? (
            <>
              <span className="text-xs font-medium text-muted">Filter by category</span>
              <div className="flex flex-wrap items-center gap-1.5">
                {categoryOptions.map((option) => (
                  <FilterChip
                    key={option.id}
                    active={activeCategory === option.id}
                    onClick={() => setCategory(option.id)}
                    count={option.count}
                  >
                    {option.label}
                  </FilterChip>
                ))}
              </div>
            </>
          ) : undefined
        }
      >
        {isPending ? (
          <div className="space-y-3 p-5 sm:p-6" role="status" aria-label="Loading audit trail">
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
            <span>Audit events could not be loaded.</span>
            <button
              type="button"
              onClick={() => void refetch()}
              disabled={isFetching}
              className="btn-secondary shrink-0"
            >
              <RefreshIcon className={isFetching ? 'h-4 w-4 animate-spin' : 'h-4 w-4'} />
              Retry
            </button>
          </div>
        ) : null}

        {data && data.items.length === 0 ? (
          <EmptyState
            title="No audit events yet"
            description="Sign-ins, role changes, triage updates, and override actions will appear here."
          />
        ) : null}

        {data && data.items.length > 0 && filteredItems.length === 0 ? (
          <EmptyState
            title="No events in this category"
            description="Choose another category to see more audit activity."
          />
        ) : null}

        {filteredItems.length > 0 ? (
          <ol className="divide-y divide-rule">
            {filteredItems.map((event) => {
              const visual = auditEventVisual(event.action);
              const EventIcon = visual.Icon;
              const detailEntries = Object.entries(event.detail).filter(
                ([, value]) => value !== null && value !== '',
              );
              return (
                <li
                  key={event.id}
                  className="grid gap-2 px-5 py-4 transition-colors hover:bg-pine/[0.035] sm:grid-cols-[8.5rem_minmax(0,1fr)] sm:gap-4 sm:px-6"
                >
                  <div className="flex items-center gap-2 text-[11px] text-muted sm:flex-col sm:items-end sm:gap-0.5 sm:pt-1 sm:text-right">
                    <span className="font-medium text-ink">
                      {formatRelativeTime(event.created_at)}
                    </span>
                    <span className="font-mono text-[10px] text-muted/80">
                      {formatTimestamp(event.created_at)}
                    </span>
                  </div>
                  <div className="flex min-w-0 items-start gap-3">
                    <span
                      className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border ${visual.tile}`}
                    >
                      <EventIcon className="h-3.5 w-3.5" />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
                        <span className="font-mono text-xs font-medium text-pine">
                          {event.action}
                        </span>
                        <span className="text-sm text-ink">{event.actor}</span>
                        <span className="chip-mono">
                          {event.resource_type}
                          {event.resource_id ? ` · ${shortId(event.resource_id)}` : ''}
                        </span>
                      </div>
                      {detailEntries.length > 0 ? (
                        <div className="mt-2 flex flex-wrap items-center gap-1.5">
                          {detailEntries.map(([key, value]) => (
                            <span
                              key={key}
                              className="inline-flex items-center gap-1 rounded border border-rule bg-docket px-1.5 py-0.5 text-[11px] text-muted"
                            >
                              <span>{key}</span>
                              <span className="font-mono text-ink">{String(value)}</span>
                            </span>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  </div>
                </li>
              );
            })}
          </ol>
        ) : null}
      </PagePanel>
    </section>
  );
}
