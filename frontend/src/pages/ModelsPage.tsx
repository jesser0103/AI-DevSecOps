import { useParams } from 'react-router-dom';
import { Meter } from '../components/charts';
import { PageError, PageHeader, PagePanel, PageSkeleton } from '../components/page';
import { ActivityIcon, CpuIcon } from '../components/icons';
import { Badge, EmptyState, MiniStat } from '../components/ui';
import { useDashboard } from '../lib/dashboard';
import { formatTimestamp, shortSha } from '../lib/format';

export function ModelsPage() {
  const { tenant = '' } = useParams<{ tenant: string }>();
  const { data, isPending, isError, error, refetch, isFetching } = useDashboard(tenant);

  if (isPending) return <PageSkeleton label="Loading model usage" />;
  if (isError && !data) return <PageError error={error} onRetry={() => void refetch()} />;
  if (!data) return <PageSkeleton label="Loading model usage" />;

  const { models, model_drift: modelDrift, llm_invocations: llmInvocations } = data;
  const maxScans = Math.max(...models.map((model) => model.scans), 1);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Model provenance"
        title="Model usage & drift"
        description={`Model identities recorded in scan evidence across ${llmInvocations} LLM invocation${llmInvocations === 1 ? '' : 's'}.`}
        icon={<CpuIcon className="h-4 w-4" />}
        meta={`Generated ${formatTimestamp(data.generated_at)}`}
        actions={
          <Badge tone={modelDrift ? 'danger' : 'success'}>
            {modelDrift ? 'Drift detected' : 'Stable'}
          </Badge>
        }
        isFetching={isFetching}
        onRefresh={() => void refetch()}
      />

      <div className="panel grid grid-cols-1 gap-px overflow-hidden bg-rule sm:grid-cols-3">
        <MiniStat
          icon={<CpuIcon className="h-4 w-4" />}
          label="LLM invocations"
          value={llmInvocations}
          hint="Recorded in scan evidence"
          tone={llmInvocations > 0 ? 'info' : 'default'}
        />
        <MiniStat
          icon={<ActivityIcon className="h-4 w-4" />}
          label="Model identities"
          value={models.length}
          hint="Distinct name, digest, and policy combinations"
        />
        <MiniStat
          icon={<CpuIcon className="h-4 w-4" />}
          label="Model drift"
          value={modelDrift ? 'Detected' : 'Stable'}
          hint={
            modelDrift
              ? 'Multiple model identities observed'
              : 'One model identity across scans'
          }
          tone={modelDrift ? 'danger' : 'success'}
        />
      </div>

      <PagePanel
        toolbar={
          <>
            <div>
              <p className="eyebrow text-muted">Evidence provenance</p>
              <h2 className="mt-1 font-display text-xl font-medium tracking-tight text-ink">
                Recorded model identities
              </h2>
            </div>
            <Badge tone="neutral">
              {models.length} tracked
            </Badge>
          </>
        }
      >
        {models.length === 0 ? (
          <EmptyState
            title="No model evidence yet"
            description="Model metadata is recorded once scans produce verified evidence."
          />
        ) : (
          <ul className="divide-y divide-rule">
            {models.map((model) => (
              <li
                key={`${model.name}:${model.digest ?? 'none'}:${model.policy_version ?? 'none'}`}
                className="px-5 py-4 transition-colors hover:bg-pine/[0.035] sm:px-6"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-3">
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded border border-info/25 bg-info/[0.08] text-info">
                      <CpuIcon className="h-4 w-4" />
                    </span>
                    <div className="min-w-0">
                      <p className="truncate font-mono text-xs font-medium text-ink">
                        {model.name}
                      </p>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        <span className="chip-mono">
                          {model.digest ? shortSha(model.digest, 20) : 'no digest'}
                        </span>
                        {model.policy_version ? (
                          <Badge tone="neutral">policy {model.policy_version}</Badge>
                        ) : null}
                      </div>
                    </div>
                  </div>
                  <div className="text-right">
                    <p className="font-mono text-sm font-semibold text-ink tabular-nums">
                      {model.scans}
                    </p>
                    <p className="text-[11px] text-muted">
                      scan{model.scans === 1 ? '' : 's'}
                    </p>
                  </div>
                </div>
                <div className="mt-3">
                  <Meter value={model.scans} max={maxScans} tone={modelDrift ? 'amber' : 'sky'} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </PagePanel>
    </div>
  );
}
