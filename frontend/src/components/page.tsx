import type { ReactNode } from 'react';
import { RefreshIcon } from './icons';
import { ErrorPanel, Spinner } from './ui';
import { dashboardErrorMessage } from '../lib/dashboard';

export function PageHeader({
  eyebrow,
  title,
  description,
  icon,
  meta,
  actions,
  isFetching = false,
  onRefresh,
}: {
  eyebrow: string;
  title: string;
  description: string;
  icon?: ReactNode;
  meta?: string;
  actions?: ReactNode;
  isFetching?: boolean;
  onRefresh?: () => void;
}) {
  return (
    <header className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
          {icon ? (
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-rule bg-paper text-pine">
              {icon}
            </span>
          ) : null}
          <span className="eyebrow text-pine">{eyebrow}</span>
          {meta ? (
            <>
              <span aria-hidden="true" className="h-1 w-1 rounded-full bg-rule" />
              <span className="font-mono text-[11px] text-muted">{meta}</span>
            </>
          ) : null}
        </div>
        <h1 className="mt-3 font-display text-3xl font-medium leading-tight tracking-tight text-ink sm:text-4xl">
          {title}
        </h1>
        <p className="mt-2 max-w-3xl break-words text-sm leading-6 text-muted">{description}</p>
      </div>
      {actions || onRefresh ? (
        <div className="flex flex-wrap items-center gap-2 lg:justify-end">
          {actions}
          {isFetching && !onRefresh ? (
            <span
              className="flex items-center gap-1.5 text-[11px] font-medium text-pine"
              role="status"
            >
              <Spinner className="h-3.5 w-3.5" />
              Syncing
            </span>
          ) : null}
          {onRefresh ? (
            <button
              type="button"
              onClick={onRefresh}
              disabled={isFetching}
              className="btn-secondary h-9 shrink-0 px-3 text-xs"
            >
              <RefreshIcon className={isFetching ? 'h-3.5 w-3.5 animate-spin' : 'h-3.5 w-3.5'} />
              {isFetching ? 'Syncing' : 'Refresh'}
            </button>
          ) : null}
        </div>
      ) : null}
    </header>
  );
}

export function PagePanel({
  toolbar,
  children,
  className = '',
}: {
  toolbar?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel overflow-hidden ${className}`}>
      {toolbar ? (
        <div className="flex flex-col gap-3 border-b border-rule px-5 py-4 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          {toolbar}
        </div>
      ) : null}
      {children}
    </section>
  );
}

export function PageSkeleton({ label }: { label: string }) {
  return (
    <div className="space-y-6" aria-busy="true" aria-label={label}>
      <div className="space-y-3">
        <div className="h-4 w-40 animate-pulse rounded bg-rule/60" />
        <div className="h-10 w-64 max-w-full animate-pulse rounded bg-rule/70" />
        <div className="h-4 w-full max-w-xl animate-pulse rounded bg-rule/50" />
      </div>
      <div className="panel h-80 animate-pulse bg-paper" />
    </div>
  );
}

export function PageError({
  error,
  onRetry,
}: {
  error: unknown;
  onRetry: () => void;
}) {
  return (
    <ErrorPanel
      title="Tenant data unavailable"
      message={dashboardErrorMessage(error)}
      onRetry={onRetry}
    />
  );
}
