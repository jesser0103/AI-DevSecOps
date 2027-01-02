import type { PostureLevel } from '../lib/posture';

export type MeterTone = 'mint' | 'emerald' | 'rose' | 'amber' | 'sky' | 'slate';

const meterFills: Record<MeterTone, string> = {
  mint: 'fill-mintink',
  emerald: 'fill-pine',
  rose: 'fill-seal',
  amber: 'fill-brass',
  sky: 'fill-info',
  slate: 'fill-muted/50',
};

function clampPercent(value: number, max: number): number {
  if (max <= 0) return 0;
  return Math.min(100, Math.max(0, (value / max) * 100));
}

export function Meter({
  value,
  max,
  tone = 'mint',
  className = '',
}: {
  value: number;
  max: number;
  tone?: MeterTone;
  className?: string;
}) {
  const width = clampPercent(value, max);
  return (
    <svg
      viewBox="0 0 100 6"
      preserveAspectRatio="none"
      aria-hidden="true"
      className={`h-1.5 w-full overflow-hidden rounded-full ${className}`}
    >
      <rect x="0" y="0" width="100" height="6" rx="3" className="fill-rule" />
      {width > 0 ? (
        <rect
          x="0"
          y="0"
          width={Math.max(width, 1.5)}
          height="6"
          rx="3"
          className={meterFills[tone]}
        />
      ) : null}
    </svg>
  );
}

export interface Segment {
  value: number;
  tone: MeterTone;
}

export function SegmentedBar({
  segments,
  max,
  className = '',
}: {
  segments: Segment[];
  max?: number;
  className?: string;
}) {
  const sum = segments.reduce((total, segment) => total + segment.value, 0);
  const total = Math.max(max ?? sum, sum, 1);
  const positioned = segments.reduce<
    { segment: Segment; tone: MeterTone; x: number; width: number }[]
  >((acc, segment) => {
    const previous = acc[acc.length - 1];
    const x = previous ? previous.x + previous.width : 0;
    return [...acc, { segment, tone: segment.tone, x, width: (segment.value / total) * 100 }];
  }, []);
  return (
    <svg
      viewBox="0 0 100 6"
      preserveAspectRatio="none"
      aria-hidden="true"
      className={`h-1.5 w-full overflow-hidden rounded-full ${className}`}
    >
      <rect x="0" y="0" width="100" height="6" className="fill-rule" />
      {positioned.map((entry, index) => {
        if (entry.width <= 0) return null;
        return (
          <rect
            key={`${entry.tone}-${index}`}
            x={entry.x}
            y="0"
            width={entry.width}
            height="6"
            className={meterFills[entry.tone]}
          />
        );
      })}
    </svg>
  );
}

const ringTones: Record<PostureLevel, string> = {
  strong: 'text-pine',
  good: 'text-mintink',
  attention: 'text-brass',
  critical: 'text-seal',
};

const RING_RADIUS = 56;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

export function PostureRing({
  score,
  level,
  className = '',
}: {
  score: number;
  level: PostureLevel;
  className?: string;
}) {
  const clamped = Math.min(100, Math.max(0, score));
  const offset = RING_CIRCUMFERENCE * (1 - clamped / 100);
  return (
    <div
      className={`relative inline-flex shrink-0 items-center justify-center ${className}`}
      role="img"
      aria-label={`Derived posture score ${clamped} out of 100`}
    >
      <svg viewBox="0 0 140 140" className="h-full w-full -rotate-90">
        <circle
          cx="70"
          cy="70"
          r="65"
          fill="none"
          strokeWidth="1"
          strokeDasharray="1 5"
          className="stroke-rule"
        />
        <circle
          cx="70"
          cy="70"
          r={RING_RADIUS}
          fill="none"
          strokeWidth="8"
          className="stroke-rule"
        />
        <circle
          cx="70"
          cy="70"
          r={RING_RADIUS}
          fill="none"
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={RING_CIRCUMFERENCE}
          strokeDashoffset={offset}
          className={`stroke-current ${ringTones[level]} transition-[stroke-dashoffset] duration-700 ease-out`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-display text-5xl font-medium leading-none tracking-tight text-ink tabular-nums">
          {clamped}
        </span>
        <span className="mt-1.5 font-mono text-[10px] tracking-[0.08em] text-muted">/ 100</span>
      </div>
    </div>
  );
}
