import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckCircleIcon,
  InfoIcon,
  RefreshIcon,
  XCircleIcon,
} from './icons';

export type BadgeTone =
  | 'neutral'
  | 'success'
  | 'danger'
  | 'warning'
  | 'info'
  | 'accent'
  | 'ink';

const badgeTones: Record<BadgeTone, string> = {
  neutral: 'border-rule bg-docket text-muted',
  success: 'border-pine/25 bg-pine/[0.08] text-pine',
  danger: 'border-seal/25 bg-seal/[0.08] text-seal',
  warning: 'border-brass/35 bg-brass/[0.12] text-brass-ink',
  info: 'border-info/25 bg-info/[0.08] text-info',
  accent: 'border-mintink/25 bg-mintink/[0.08] text-mintink',
  ink: 'border-white/10 bg-white/[0.06] text-docket/75',
};

const inkBadgeTones: Record<BadgeTone, string> = {
  neutral: 'border-white/15 bg-white/[0.06] text-docket/75',
  success: 'border-mint-400/30 bg-mint-400/[0.1] text-mint-200',
  danger: 'border-seal/50 bg-seal/20 text-rose-100',
  warning: 'border-brass/40 bg-brass/15 text-gold-300',
  info: 'border-sky-300/30 bg-sky-400/10 text-sky-200',
  accent: 'border-mint-400/25 bg-mint-400/[0.08] text-mint-200',
  ink: 'border-white/10 bg-white/[0.06] text-docket/75',
};

export function Badge({
  children,
  tone = 'neutral',
  className = '',
  variant = 'paper',
}: {
  children: ReactNode;
  tone?: BadgeTone;
  className?: string;
  variant?: 'paper' | 'ink';
}) {
  const tones = variant === 'ink' ? inkBadgeTones : badgeTones;
  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-[3px] border px-2 py-0.5 text-[11px] font-medium leading-5 ${tones[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function BrandMark({ className = 'h-9 w-9' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 64 64"
      shapeRendering="geometricPrecision"
      className={`shrink-0 ${className}`}
      aria-hidden="true"
    >
      <rect x="2" y="2" width="60" height="60" rx="16" fill="#142c37" />
      <rect
        x="2.75"
        y="2.75"
        width="58.5"
        height="58.5"
        rx="15.25"
        fill="none"
        stroke="#f8faf5"
        strokeOpacity="0.12"
        strokeWidth="1.5"
      />
      <path
        d="M25.8 36.2a8.2 8.2 0 0 1 0-11.6l4.6-4.6a8.2 8.2 0 0 1 11.6 0"
        fill="none"
        stroke="#4be0bd"
        strokeWidth="3.8"
        strokeLinecap="round"
      />
      <path
        d="M38.2 27.8a8.2 8.2 0 0 1 0 11.6l-4.6 4.6a8.2 8.2 0 0 1-11.6 0"
        fill="none"
        stroke="#c8963e"
        strokeWidth="3.8"
        strokeLinecap="round"
      />
    </svg>
  );
}

export type MetricTone = 'default' | 'accent' | 'success' | 'danger' | 'warning' | 'info';

const metricTones: Record<MetricTone, { value: string; tile: string }> = {
  default: {
    value: 'text-ink',
    tile: 'border-rule bg-docket text-muted',
  },
  accent: {
    value: 'text-mintink',
    tile: 'border-mintink/25 bg-mintink/[0.08] text-mintink',
  },
  success: {
    value: 'text-pine',
    tile: 'border-pine/25 bg-pine/[0.08] text-pine',
  },
  danger: {
    value: 'text-seal',
    tile: 'border-seal/25 bg-seal/[0.08] text-seal',
  },
  warning: {
    value: 'text-brass-ink',
    tile: 'border-brass/35 bg-brass/[0.12] text-brass-ink',
  },
  info: {
    value: 'text-info',
    tile: 'border-info/25 bg-info/[0.08] text-info',
  },
};

export function MetricCard({
  label,
  value,
  hint,
  tone = 'default',
  icon,
  meter,
  footer,
  link,
  className = '',
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  tone?: MetricTone;
  icon?: ReactNode;
  meter?: ReactNode;
  footer?: ReactNode;
  link?: { to: string; label: string };
  className?: string;
}) {
  const palette = metricTones[tone];
  return (
    <div
      className={`group relative flex h-full flex-col bg-paper p-5 transition-colors duration-150 hover:bg-docket/60 ${className}`}
    >
      <div className="relative flex items-start justify-between gap-3">
        <p className="eyebrow pt-1 text-muted">{label}</p>
        {icon ? (
          <span
            className={`flex h-8 w-8 shrink-0 items-center justify-center rounded border ${palette.tile}`}
          >
            {icon}
          </span>
        ) : null}
      </div>
      <p
        className={`relative mt-2 font-display text-4xl font-medium leading-none tracking-tight tabular-nums ${palette.value}`}
      >
        {value}
      </p>
      {hint ? <p className="relative mt-2 text-xs leading-5 text-muted">{hint}</p> : null}
      {meter ? <div className="relative mt-4">{meter}</div> : null}
      {footer || link ? (
        <div className="relative mt-auto flex flex-col gap-3 pt-4">
          {footer ? <div>{footer}</div> : null}
          {link ? (
            <Link
              to={link.to}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-pine transition-colors hover:text-mintink"
            >
              {link.label}
              <ArrowRightIcon className="h-3.5 w-3.5" />
            </Link>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function SectionCard({
  id,
  eyebrow,
  title,
  description,
  icon,
  action,
  children,
  className = '',
  variant = 'paper',
}: {
  id?: string;
  eyebrow?: string;
  title: string;
  description?: string;
  icon?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  variant?: 'paper' | 'ink';
}) {
  const isInk = variant === 'ink';
  return (
    <section
      id={id}
      className={`${
        isInk ? 'surface-ink panel-ink' : 'panel'
      } scroll-mt-24 overflow-hidden ${className}`}
    >
      <div
        className={`flex flex-col gap-3 border-b px-5 py-5 sm:flex-row sm:items-center sm:justify-between sm:px-6 ${
          isInk ? 'border-white/10' : 'border-rule'
        }`}
      >
        <div className="flex min-w-0 items-start gap-3">
          {icon ? (
            <span
              className={`mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded border ${
                isInk
                  ? 'border-mint-400/25 bg-mint-400/[0.08] text-mint-200'
                  : 'border-rule bg-docket text-pine'
              }`}
            >
              {icon}
            </span>
          ) : null}
          <div className="min-w-0">
            {eyebrow ? (
              <p className={`eyebrow mb-1 ${isInk ? 'text-mint-200' : 'text-muted'}`}>{eyebrow}</p>
            ) : null}
            <h2
              className={`font-display text-xl font-medium tracking-tight ${
                isInk ? 'text-docket' : 'text-ink'
              }`}
            >
              {title}
            </h2>
            {description ? (
              <p
                className={`mt-1 max-w-2xl text-sm leading-5 ${
                  isInk ? 'text-docket/60' : 'text-muted'
                }`}
              >
                {description}
              </p>
            ) : null}
          </div>
        </div>
        {action ? (
          <div className="flex shrink-0 flex-wrap items-center gap-2">{action}</div>
        ) : null}
      </div>
      {children}
    </section>
  );
}

export function EmptyState({
  title,
  description,
  tone = 'neutral',
  icon,
  variant = 'paper',
}: {
  title: string;
  description: string;
  tone?: 'neutral' | 'success' | 'warning';
  icon?: ReactNode;
  variant?: 'paper' | 'ink';
}) {
  const isInk = variant === 'ink';
  const palette = isInk
    ? tone === 'success'
      ? 'border-mint-400/30 bg-mint-400/[0.1] text-mint-200'
      : 'border-white/10 bg-white/[0.04] text-docket/60'
    : tone === 'success'
      ? 'border-pine/25 bg-pine/[0.08] text-pine'
      : tone === 'warning'
        ? 'border-brass/35 bg-brass/[0.12] text-brass-ink'
        : 'border-rule bg-docket text-muted';
  return (
    <div className="flex flex-col items-center justify-center px-4 py-12 text-center">
      <span
        className={`mb-4 flex h-11 w-11 items-center justify-center rounded border ${palette}`}
      >
        {icon ??
          (tone === 'success' ? (
            <CheckCircleIcon className="h-5 w-5" />
          ) : (
            <InfoIcon className="h-5 w-5" />
          ))}
      </span>
      <p
        className={`font-display text-lg font-medium ${isInk ? 'text-docket' : 'text-ink'}`}
      >
        {title}
      </p>
      <p
        className={`mt-1 max-w-md text-sm leading-6 ${isInk ? 'text-docket/60' : 'text-muted'}`}
      >
        {description}
      </p>
    </div>
  );
}

export function Spinner({ className = 'h-4 w-4' }: { className?: string }) {
  return (
    <svg className={`animate-spin ${className}`} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
      <path
        className="opacity-90"
        fill="currentColor"
        d="M4 12a8 8 0 0 1 8-8v3a5 5 0 0 0-5 5H4Z"
      />
    </svg>
  );
}

export function ErrorPanel({
  title,
  message,
  onRetry,
}: {
  title: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="panel flex flex-col gap-4 border-seal/30 p-5 sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="flex items-start gap-3">
        <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded border border-seal/25 bg-seal/[0.08] text-seal">
          <XCircleIcon className="h-5 w-5" />
        </span>
        <div>
          <p className="text-sm font-semibold text-seal">{title}</p>
          <p className="mt-1 text-sm leading-6 text-muted">{message}</p>
        </div>
      </div>
      {onRetry ? (
        <button type="button" onClick={onRetry} className="btn-secondary shrink-0">
          <RefreshIcon className="h-4 w-4" />
          Try again
        </button>
      ) : null}
    </div>
  );
}

export function FilterChip({
  active,
  onClick,
  children,
  count,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
  count?: number;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded border px-3 py-1.5 text-xs font-medium transition-colors duration-150 ${
        active
          ? 'border-pine/35 bg-pine/[0.09] text-pine'
          : 'border-rule bg-paper text-muted hover:border-pine/30 hover:bg-docket hover:text-ink'
      }`}
    >
      {children}
      {count !== undefined ? (
        <span
          className={`font-mono text-[10px] tabular-nums ${
            active ? 'text-mintink' : 'text-muted/80'
          }`}
        >
          {count}
        </span>
      ) : null}
    </button>
  );
}

export function DecisionBadge({
  decision,
  variant = 'paper',
}: {
  decision: string | null;
  variant?: 'paper' | 'ink';
}) {
  const stampClass = 'border-2 font-semibold';
  if (decision === 'BLOCK') {
    return (
      <Badge tone="danger" className={stampClass} variant={variant}>
        <AlertTriangleIcon className="h-3 w-3" />
        BLOCK
      </Badge>
    );
  }
  if (decision === 'MANUAL_REVIEW') {
    return (
      <Badge tone="warning" className={stampClass} variant={variant}>
        Manual review
      </Badge>
    );
  }
  if (decision === 'APPROVE') {
    return (
      <Badge tone="success" className={stampClass} variant={variant}>
        <CheckCircleIcon className="h-3 w-3" />
        Approve
      </Badge>
    );
  }
  return (
    <Badge tone="neutral" variant={variant}>
      No scans
    </Badge>
  );
}

export function EvidenceBadge({
  verified,
  variant = 'paper',
}: {
  verified: boolean | null;
  variant?: 'paper' | 'ink';
}) {
  if (verified === null) {
    return (
      <Badge tone="neutral" variant={variant}>
        None
      </Badge>
    );
  }
  if (verified) {
    return (
      <Badge tone="success" variant={variant}>
        <CheckCircleIcon className="h-3 w-3" />
        Verified
      </Badge>
    );
  }
  return (
    <Badge tone="danger" variant={variant}>
      <XCircleIcon className="h-3 w-3" />
      Invalid
    </Badge>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const tone: BadgeTone =
    severity === 'CRITICAL'
      ? 'danger'
      : severity === 'HIGH'
        ? 'warning'
        : severity === 'MEDIUM'
          ? 'info'
          : 'neutral';
  return <Badge tone={tone}>{severity}</Badge>;
}

export function RemediationBadge({ status }: { status: string }) {
  const label = status
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
  const tone: BadgeTone =
    status === 'fixed' ? 'success' : status === 'in_progress' ? 'warning' : 'neutral';
  return <Badge tone={tone}>{label}</Badge>;
}

export function ResultBadge({ result }: { result: string }) {
  const tone: BadgeTone =
    result === 'error' || result === 'fail'
      ? 'danger'
      : result === 'warn'
        ? 'warning'
        : 'success';
  return <Badge tone={tone}>{result}</Badge>;
}

export function LinkCard({
  href,
  icon,
  title,
  description,
}: {
  href: string;
  icon: ReactNode;
  title: string;
  description: string;
}) {
  return (
    <a
      href={href}
      className="group flex items-start gap-3 rounded border border-white/10 bg-white/[0.03] p-3 transition-colors hover:border-mint-400/30 hover:bg-white/[0.06]"
    >
      <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded border border-white/10 bg-white/[0.04] text-docket/60 transition-colors group-hover:text-mint-200">
        {icon}
      </span>
      <span className="min-w-0">
        <span className="block text-xs font-medium text-docket">{title}</span>
        <span className="mt-0.5 block text-[11px] leading-4 text-docket/50">{description}</span>
      </span>
    </a>
  );
}

export type MiniStatTone = 'default' | 'success' | 'danger' | 'warning' | 'info';

const miniStatValueTones: Record<MiniStatTone, string> = {
  default: 'text-ink',
  success: 'text-pine',
  danger: 'text-seal',
  warning: 'text-brass-ink',
  info: 'text-info',
};

export function MiniStat({
  icon,
  label,
  value,
  hint,
  tone = 'default',
}: {
  icon: ReactNode;
  label: string;
  value: ReactNode;
  hint: string;
  tone?: MiniStatTone;
}) {
  const valueTone = miniStatValueTones[tone];
  return (
    <div className="flex items-start gap-3 bg-paper px-4 py-4 sm:px-5">
      <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded border border-rule bg-docket text-muted">
        {icon}
      </span>
      <div className="min-w-0">
        <p className="eyebrow truncate text-muted">{label}</p>
        <p className={`mt-1 font-display text-2xl font-medium leading-none tabular-nums ${valueTone}`}>
          {value}
        </p>
        <p className="mt-1.5 truncate text-[11px] text-muted">{hint}</p>
      </div>
    </div>
  );
}

export function ScanStatusBadge({ status }: { status: string }) {
  const tone: BadgeTone =
    status === 'succeeded'
      ? 'success'
      : status === 'failed'
        ? 'danger'
        : status === 'running'
          ? 'info'
          : status === 'queued'
            ? 'warning'
            : 'neutral';
  return <Badge tone={tone}>{status}</Badge>;
}

const noticeTones = {
  success: 'border-pine/25 bg-pine/[0.07] text-pine',
  danger: 'border-seal/25 bg-seal/[0.07] text-seal',
  warning: 'border-brass/35 bg-brass/[0.12] text-brass-ink',
  info: 'border-info/25 bg-info/[0.07] text-info',
} as const;

const inkNoticeTones = {
  success: 'border-mint-400/30 bg-mint-400/[0.08] text-mint-100',
  danger: 'border-seal/50 bg-seal/20 text-rose-100',
  warning: 'border-brass/40 bg-brass/15 text-gold-300',
  info: 'border-sky-300/30 bg-sky-400/10 text-sky-100',
} as const;

export function Notice({
  tone = 'info',
  children,
  variant = 'paper',
}: {
  tone?: keyof typeof noticeTones;
  children: ReactNode;
  variant?: 'paper' | 'ink';
}) {
  const tones = variant === 'ink' ? inkNoticeTones : noticeTones;
  const Icon =
    tone === 'success'
      ? CheckCircleIcon
      : tone === 'danger'
        ? XCircleIcon
        : tone === 'warning'
          ? AlertTriangleIcon
          : InfoIcon;
  return (
    <div
      role={tone === 'danger' ? 'alert' : 'status'}
      className={`flex items-start gap-2.5 rounded border px-4 py-3 text-sm leading-6 ${tones[tone]}`}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="min-w-0">{children}</div>
    </div>
  );
}
