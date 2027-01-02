import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api/client';
import type { ScanJob, VerifyResponse } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { PageHeader, PageSkeleton } from '../components/page';
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  DownloadIcon,
  FileTextIcon,
  FingerprintIcon,
  RepositoryIcon,
  ScanIcon,
} from '../components/icons';
import {
  Badge,
  DecisionBadge,
  EmptyState,
  ErrorPanel,
  EvidenceBadge,
  Notice,
  RemediationBadge,
  ScanStatusBadge,
  SectionCard,
  SeverityBadge,
  Spinner,
} from '../components/ui';
import {
  apiErrorMessage,
  isScanActive,
  managementKeys,
  tenantApiPath,
  useReceipt,
  useScan,
  useScanArtifacts,
  useScanFindings,
} from '../lib/management';
import {
  formatBytes,
  formatRelativeTime,
  formatTimestamp,
  shortId,
  shortSha,
} from '../lib/format';
import { hasPermission, roleForTenant } from '../lib/permissions';

interface Feedback {
  tone: 'success' | 'info' | 'danger';
  text: string;
}

function ScanDetailView({ tenant, jobId }: { tenant: string; jobId: string }) {
  const queryClient = useQueryClient();
  const { tenants } = useAuth();
  const role = roleForTenant(tenants, tenant);
  const canCreate = hasPermission(role, 'scan:create');
  const canReadReceipt = hasPermission(role, 'receipt:read');

  const scanQuery = useScan(tenant, jobId);
  const scan = scanQuery.data;
  const canLoadScanData = Boolean(scan);
  const findingsQuery = useScanFindings(tenant, jobId, canLoadScanData);
  const artifactsQuery = useScanArtifacts(
    tenant,
    jobId,
    canLoadScanData && canReadReceipt,
  );
  const receiptQuery = useReceipt(
    tenant,
    jobId,
    Boolean(scan?.evidence_id) && canReadReceipt,
  );

  const [confirmingCancel, setConfirmingCancel] = useState(false);
  const [cancelRequested, setCancelRequested] = useState(false);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [verification, setVerification] = useState<VerifyResponse | null>(null);
  const previousStatus = useRef<string | null>(null);

  const cancelScan = useMutation({
    mutationFn: () =>
      api.post<ScanJob>(
        tenantApiPath(tenant, `/scans/${encodeURIComponent(jobId)}/cancel`),
      ),
    onSuccess: (updatedJob) => {
      setConfirmingCancel(false);
      queryClient.setQueryData(managementKeys.scan(tenant, jobId), updatedJob);
      if (updatedJob.status === 'cancelled') {
        setCancelRequested(false);
        setFeedback({ tone: 'success', text: 'Scan cancelled.' });
      } else {
        setCancelRequested(true);
        setFeedback({
          tone: 'info',
          text: 'Cancellation requested. The worker will stop at its next checkpoint.',
        });
      }
      void queryClient.invalidateQueries({ queryKey: ['scans', tenant] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard', tenant] });
      void queryClient.invalidateQueries({ queryKey: ['audit', tenant] });
    },
    onError: (error) => {
      setConfirmingCancel(false);
      setFeedback({
        tone: 'danger',
        text: apiErrorMessage(error, 'Unable to cancel this scan right now.'),
      });
      void queryClient.invalidateQueries({ queryKey: managementKeys.scan(tenant, jobId) });
    },
  });

  const verifyEvidence = useMutation({
    mutationFn: () =>
      api.get<VerifyResponse>(
        tenantApiPath(tenant, `/receipts/${encodeURIComponent(jobId)}/verify`),
      ),
    onSuccess: (result) => {
      setVerification(result);
      void queryClient.invalidateQueries({ queryKey: managementKeys.scan(tenant, jobId) });
    },
  });

  useEffect(() => {
    const previous = previousStatus.current;
    previousStatus.current = scan?.status ?? null;
    if (!scan || !previous || previous === scan.status) return;
    if (!isScanActive(previous) || isScanActive(scan.status)) return;
    void queryClient.invalidateQueries({ queryKey: managementKeys.scanFindings(tenant, jobId) });
    void queryClient.invalidateQueries({
      queryKey: managementKeys.scanArtifacts(tenant, jobId),
    });
    void queryClient.invalidateQueries({ queryKey: managementKeys.receipt(tenant, jobId) });
    void queryClient.invalidateQueries({ queryKey: ['scans', tenant] });
    void queryClient.invalidateQueries({ queryKey: ['dashboard', tenant] });
  }, [jobId, queryClient, scan, tenant]);

  if (scanQuery.isPending && !scan) {
    return <PageSkeleton label="Loading scan detail" />;
  }
  if (scanQuery.isError && !scan) {
    return (
      <ErrorPanel
        title="Scan unavailable"
        message={apiErrorMessage(
          scanQuery.error,
          'This scan could not be loaded. Check the job ID and try again.',
        )}
        onRetry={() => void scanQuery.refetch()}
      />
    );
  }
  if (!scan) {
    return <PageSkeleton label="Loading scan detail" />;
  }

  const basePath = `/t/${encodeURIComponent(tenant)}`;
  const findings = findingsQuery.data?.items ?? [];
  const artifacts = artifactsQuery.data?.items ?? [];
  const active = isScanActive(scan.status);
  const receipt = receiptQuery.data;
  const receiptDigest =
    receipt && typeof receipt.receipt_digest === 'string' ? receipt.receipt_digest : '—';
  const receiptSchema =
    receipt && typeof receipt.schema_version === 'string' ? receipt.schema_version : '—';
  const receiptCreatedAt =
    receipt && typeof receipt.created_at === 'string' ? receipt.created_at : null;
  const receiptDecision =
    receipt && typeof receipt.decision === 'string' ? receipt.decision : null;

  function refreshAll() {
    void scanQuery.refetch();
    if (scan) {
      void findingsQuery.refetch();
      void artifactsQuery.refetch();
      if (scan.evidence_id) void receiptQuery.refetch();
    }
  }

  return (
    <div className="space-y-6">
      <Link
        to={`${basePath}/scans?repository=${encodeURIComponent(scan.repository)}`}
        className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted transition-colors hover:text-pine"
      >
        <ArrowLeftIcon className="h-3.5 w-3.5" />
        Back to scans
      </Link>

      <PageHeader
        eyebrow="Scan detail"
        title={`Scan ${shortSha(scan.commit_sha, 12)}`}
        description={`Repository ${scan.repository} · commit ${scan.commit_sha}`}
        icon={<ScanIcon className="h-4 w-4" />}
        meta={`Updated ${formatTimestamp(scan.updated_at)}`}
        actions={
          canCreate && active && !cancelRequested ? (
            <button
              type="button"
              onClick={() => {
                setFeedback(null);
                setConfirmingCancel(true);
              }}
              className="btn-secondary h-9 border-seal/30 px-3 text-xs text-seal hover:border-seal/50 hover:bg-seal/[0.06]"
            >
              Cancel scan
            </button>
          ) : undefined
        }
        isFetching={
          scanQuery.isFetching ||
          findingsQuery.isFetching ||
          artifactsQuery.isFetching ||
          receiptQuery.isFetching
        }
        onRefresh={refreshAll}
      />

      {feedback ? <Notice tone={feedback.tone}>{feedback.text}</Notice> : null}

      {confirmingCancel ? (
        <Notice tone="warning">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span>
              Cancel this {scan.status} scan? Running jobs stop at the worker&apos;s next
              checkpoint.
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => cancelScan.mutate()}
                disabled={cancelScan.isPending}
                className="btn-primary h-8 px-3 text-xs"
              >
                {cancelScan.isPending ? <Spinner className="h-3.5 w-3.5" /> : null}
                Confirm cancel
              </button>
              <button
                type="button"
                onClick={() => setConfirmingCancel(false)}
                disabled={cancelScan.isPending}
                className="btn-secondary h-8 px-3 text-xs"
              >
                Keep scan
              </button>
            </div>
          </div>
        </Notice>
      ) : null}

      {cancelRequested && active ? (
        <Notice tone="info">
          Cancellation requested. The worker will stop at its next checkpoint and mark the job
          cancelled.
        </Notice>
      ) : null}

      {scan.error ? (
        <Notice tone="danger">
          <span className="font-medium">Scan error:</span> {scan.error}
        </Notice>
      ) : null}

      <div className="panel overflow-hidden">
        <div className="grid gap-px bg-rule sm:grid-cols-2 xl:grid-cols-4">
          <div className="bg-paper p-5">
            <p className="eyebrow text-muted">Status</p>
            <div className="mt-2 flex items-center gap-2">
              <ScanStatusBadge status={scan.status} />
              {active ? <Spinner className="h-3.5 w-3.5 text-pine" /> : null}
            </div>
            <p className="mt-2 text-[11px] text-muted">
              Updated {formatRelativeTime(scan.updated_at)}
            </p>
          </div>
          <div className="bg-paper p-5">
            <p className="eyebrow text-muted">Decision</p>
            <div className="mt-2">
              {scan.decision ? (
                <DecisionBadge decision={scan.decision} />
              ) : (
                <Badge tone="neutral">Pending</Badge>
              )}
            </div>
            <p className="mt-2 text-[11px] text-muted">Derived from stored findings</p>
          </div>
          <div className="bg-paper p-5">
            <p className="eyebrow text-muted">Evidence</p>
            <div className="mt-2">
              <EvidenceBadge verified={scan.evidence_verified} />
            </div>
            <p className="mt-2 text-[11px] text-muted">
              {scan.evidence_id ? `Evidence ${shortId(scan.evidence_id)}` : 'No evidence generated yet'}
            </p>
          </div>
          <div className="bg-paper p-5">
            <p className="eyebrow text-muted">Attempts</p>
            <p className="mt-2 font-display text-3xl font-medium leading-none tabular-nums text-ink">
              {scan.attempts}
            </p>
            <p className="mt-2.5 text-[11px] text-muted">
              Created {formatTimestamp(scan.created_at)}
            </p>
          </div>
        </div>
      </div>

      <div className="panel-inset flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-3 text-xs text-muted">
        <span className="inline-flex items-center gap-1.5">
          <RepositoryIcon className="h-3.5 w-3.5 text-muted" />
          {scan.repository}
        </span>
        <span>
          Job <span className="font-mono text-ink">{scan.id}</span>
        </span>
        <span className="font-mono text-[11px] text-muted sm:ml-auto">
          {formatTimestamp(scan.created_at)} → {formatTimestamp(scan.updated_at)}
        </span>
      </div>

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <SectionCard
          eyebrow="Scan output"
          title="Findings"
          description="Findings recorded for this scan job."
          icon={<AlertTriangleIcon className="h-4 w-4" />}
          action={<Badge tone={findings.length > 0 ? 'warning' : 'neutral'}>{findings.length} recorded</Badge>}
        >
          {findingsQuery.isPending ? (
            <div className="flex items-center gap-2 px-5 py-8 text-xs text-muted sm:px-6">
              <Spinner className="h-4 w-4 text-pine" />
              Loading findings…
            </div>
          ) : findingsQuery.isError ? (
            <div className="p-5 sm:p-6">
              <Notice tone="danger">
                {apiErrorMessage(findingsQuery.error, 'Findings for this scan could not be loaded.')}
              </Notice>
            </div>
          ) : findings.length === 0 ? (
            <EmptyState
              tone={scan.status === 'succeeded' ? 'success' : 'neutral'}
              title="No findings recorded"
              description={
                scan.status === 'succeeded'
                  ? 'This scan completed without recording findings.'
                  : 'Findings appear here once the scan has produced output.'
              }
            />
          ) : (
            <ul className="divide-y divide-rule">
              {findings.map((finding) => (
                <li key={finding.id} className="px-5 py-4 sm:px-6">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={finding.severity} />
                    <span className="chip-mono">{finding.rule_id}</span>
                    <RemediationBadge status={finding.remediation_status} />
                    {finding.status === 'suppressed' ? (
                      <Badge tone="warning">suppressed</Badge>
                    ) : null}
                  </div>
                  <p className="mt-2 text-sm font-medium text-ink">{finding.title}</p>
                  {finding.message ? (
                    <p className="mt-1 text-xs leading-5 text-muted">{finding.message}</p>
                  ) : null}
                  <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted">
                    <span className="font-mono">
                      {finding.file}:{finding.line}
                    </span>
                    <span>
                      category <span className="text-ink">{finding.category}</span>
                    </span>
                  </div>
                  {finding.remediation ? (
                    <p className="mt-2 text-[11px] leading-5 text-muted">
                      <span className="font-medium text-ink">Remediation:</span> {finding.remediation}
                    </p>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </SectionCard>

        <div className="space-y-6">
          <SectionCard
            variant="ink"
            eyebrow="Integrity"
            title="Evidence verification"
            description="Re-check the signed receipt against stored findings and decision policy."
            icon={<FingerprintIcon className="h-4 w-4" />}
            action={<EvidenceBadge verified={scan.evidence_verified} variant="ink" />}
          >
            <div className="space-y-4 p-5 sm:p-6">
              {scan.evidence_id ? (
                <>
                  <dl className="grid gap-3 text-xs sm:grid-cols-1">
                    <div>
                      <dt className="text-[11px] font-medium text-docket/50">Evidence ID</dt>
                      <dd className="mt-1 break-all font-mono text-[11px] text-docket">
                        {scan.evidence_id}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] font-medium text-docket/50">
                        Recorded decision
                      </dt>
                      <dd className="mt-1">
                        {scan.decision ? (
                          <DecisionBadge decision={scan.decision} variant="ink" />
                        ) : (
                          <Badge tone="neutral" variant="ink">
                            Unknown
                          </Badge>
                        )}
                      </dd>
                    </div>
                  </dl>
                  {canReadReceipt ? (
                    <button
                      type="button"
                      onClick={() => verifyEvidence.mutate()}
                      disabled={verifyEvidence.isPending}
                      className="btn-secondary h-9 px-3 text-xs"
                    >
                      {verifyEvidence.isPending ? (
                        <Spinner className="h-3.5 w-3.5" />
                      ) : (
                        <FingerprintIcon className="h-3.5 w-3.5" />
                      )}
                      Verify evidence
                    </button>
                  ) : null}
                  {verifyEvidence.isError ? (
                    <Notice tone="danger" variant="ink">
                      {apiErrorMessage(
                        verifyEvidence.error,
                        'Evidence verification could not be completed.',
                      )}
                    </Notice>
                  ) : null}
                  {verification ? (
                    verification.valid ? (
                      <Notice tone="success" variant="ink">
                        <p className="font-medium">
                          Evidence is valid
                          {verification.decision
                            ? ` · decision ${verification.decision}`
                            : ''}
                          .
                        </p>
                        <p className="mt-1 text-xs text-mint-200/75">
                          Digest, findings, and decision checks passed.
                        </p>
                      </Notice>
                    ) : (
                      <Notice tone="danger" variant="ink">
                        <p className="font-medium">Evidence verification failed.</p>
                        {verification.errors.length > 0 ? (
                          <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">
                            {verification.errors.map((error) => (
                              <li key={error}>{error}</li>
                            ))}
                          </ul>
                        ) : null}
                      </Notice>
                    )
                  ) : null}
                </>
              ) : (
                <EmptyState
                  variant="ink"
                  title="No evidence yet"
                  description={
                    active
                      ? 'Evidence is generated after the worker completes the scan.'
                      : 'This scan did not produce a signed evidence record.'
                  }
                />
              )}
            </div>
          </SectionCard>

          <SectionCard
            eyebrow="Downloads"
            title="Artifacts"
            description="SARIF and SBOM blobs attached to this scan."
            icon={<DownloadIcon className="h-4 w-4" />}
            action={<Badge tone="neutral">{artifacts.length} available</Badge>}
          >
            {artifactsQuery.isPending && canReadReceipt ? (
              <div className="flex items-center gap-2 px-5 py-8 text-xs text-muted sm:px-6">
                <Spinner className="h-4 w-4 text-pine" />
                Loading artifacts…
              </div>
            ) : artifactsQuery.isError ? (
              <div className="p-5 sm:p-6">
                <Notice tone="danger">
                  {apiErrorMessage(
                    artifactsQuery.error,
                    'Artifacts for this scan could not be loaded.',
                  )}
                </Notice>
              </div>
            ) : artifacts.length === 0 ? (
              <EmptyState
                title="No artifacts yet"
                description="SARIF and SBOM artifacts appear here when the worker or build pipeline attaches them."
              />
            ) : (
              <ul className="divide-y divide-rule">
                {artifacts.map((artifact) => (
                  <li
                    key={artifact.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 sm:px-6"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone="accent">{artifact.kind.toUpperCase()}</Badge>
                        <span className="font-mono text-xs text-ink">
                          {artifact.media_type}
                        </span>
                        <span className="font-mono text-[11px] text-muted">
                          {formatBytes(artifact.size_bytes)}
                        </span>
                      </div>
                      <p className="mt-1.5 break-all font-mono text-[11px] text-muted">
                        {artifact.digest}
                      </p>
                      <p className="mt-0.5 text-[11px] text-muted">
                        Created {formatTimestamp(artifact.created_at)}
                      </p>
                    </div>
                    {canReadReceipt ? (
                      <a
                        href={artifact.download_url}
                        download
                        aria-label={`Download ${artifact.kind} artifact`}
                        className="btn-secondary h-8 shrink-0 px-2.5 text-xs"
                      >
                        <DownloadIcon className="h-3.5 w-3.5" />
                        Download
                      </a>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </SectionCard>
        </div>
      </div>

      <SectionCard
        variant="ink"
        eyebrow="Portable evidence"
        title="Signed receipt"
        description="The stored evidence document for this scan job."
        icon={<FileTextIcon className="h-4 w-4" />}
        action={
          canReadReceipt && scan.evidence_id ? (
            <a
              href={tenantApiPath(tenant, `/receipts/${encodeURIComponent(jobId)}`)}
              download={`receipt-${scan.repository}-${shortSha(scan.commit_sha, 8)}.json`}
              aria-label="Download receipt JSON"
              className="btn-secondary h-8 px-2.5 text-xs"
            >
              <DownloadIcon className="h-3.5 w-3.5" />
              Download receipt
            </a>
          ) : undefined
        }
      >
        {!scan.evidence_id ? (
          <EmptyState
            variant="ink"
            title="No signed receipt"
            description="A receipt is produced when the scan completes with evidence."
          />
        ) : receiptQuery.isPending ? (
          <div className="flex items-center gap-2 px-5 py-8 text-xs text-docket/60 sm:px-6">
            <Spinner className="h-4 w-4 text-mint-300" />
            Loading receipt…
          </div>
        ) : receiptQuery.isError ? (
          <div className="p-5 sm:p-6">
            <Notice tone="danger" variant="ink">
              {apiErrorMessage(receiptQuery.error, 'The receipt could not be loaded.')}
            </Notice>
          </div>
        ) : receipt ? (
          <div className="space-y-4 p-5 sm:p-6">
            <dl className="grid gap-4 text-xs sm:grid-cols-3">
              <div>
                <dt className="text-[11px] font-medium text-docket/50">Receipt digest</dt>
                <dd className="mt-1 break-all font-mono text-[11px] text-docket">
                  {receiptDigest}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] font-medium text-docket/50">Decision</dt>
                <dd className="mt-1">
                  {receiptDecision ? (
                    <DecisionBadge decision={receiptDecision} variant="ink" />
                  ) : (
                    <Badge tone="neutral" variant="ink">
                      Unknown
                    </Badge>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-[11px] font-medium text-docket/50">Schema / created</dt>
                <dd className="mt-1 font-mono text-[11px] text-docket">
                  {receiptSchema}
                  {receiptCreatedAt ? ` · ${formatTimestamp(receiptCreatedAt)}` : ''}
                </dd>
              </div>
            </dl>
            <details className="rounded border border-white/10 bg-ink-900 p-4" open>
              <summary className="cursor-pointer text-xs font-semibold text-docket">
                View raw receipt JSON
              </summary>
              <pre className="mt-3 max-h-[28rem] overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] leading-5 text-mint-100">
                {JSON.stringify(receipt, null, 2)}
              </pre>
            </details>
          </div>
        ) : null}
      </SectionCard>
    </div>
  );
}

export function ScanDetailPage() {
  const { tenant = '', jobId = '' } = useParams<{ tenant: string; jobId: string }>();
  return <ScanDetailView key={`${tenant}:${jobId}`} tenant={tenant} jobId={jobId} />;
}
