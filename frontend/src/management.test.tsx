import { QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import App from './App';
import { AuthProvider } from './auth/AuthProvider';
import { createQueryClient } from './lib/queryClient';
import {
  installMockApi,
  receiptDigest,
  type MockApiOptions,
  type RecordedRequest,
} from './test/mockApi';

function renderAt(path: string) {
  const queryClient = createQueryClient();
  return render(
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <MemoryRouter initialEntries={[path]}>
          <App />
        </MemoryRouter>
      </AuthProvider>
    </QueryClientProvider>,
  );
}

function lastRequest(
  mock: ReturnType<typeof installMockApi>,
  method: string,
  path: string,
): RecordedRequest | undefined {
  const matches = mock.requests.filter(
    (request) => request.method === method && request.path === path,
  );
  return matches[matches.length - 1];
}

function setup(options: MockApiOptions = {}) {
  return installMockApi({ authenticated: true, ...options });
}

describe('interactive management screens', () => {
  it('submits a scan, verifies evidence, and exposes receipt and artifact downloads', async () => {
    const user = userEvent.setup();
    const mock = setup({ scans: [] });
    renderAt('/t/demo/scans');

    expect(await screen.findByRole('heading', { level: 1, name: 'Scans' })).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: /submit scan/i }));

    const form = document.getElementById('submit-scan-form');
    expect(form).not.toBeNull();
    const formScope = within(form as HTMLElement);
    const repositorySelect = formScope.getByLabelText('Repository');
    await waitFor(() => {
      expect(
        within(repositorySelect).getByRole('option', { name: 'payments-api' }),
      ).toBeInTheDocument();
    });
    await user.selectOptions(repositorySelect, 'payments-api');
    await user.type(
      formScope.getByLabelText('Commit SHA'),
      'abcdef1234567890abcdef1234567890abcdef12',
    );
    await user.click(formScope.getByRole('button', { name: /queue scan/i }));

    expect(
      await screen.findByRole('heading', { level: 1, name: 'Scan abcdef123456' }),
    ).toBeInTheDocument();
    const submitted = lastRequest(
      mock,
      'POST',
      '/api/v1/tenants/demo/repositories/payments-api/scans',
    );
    expect(submitted?.body).toEqual({
      commit_sha: 'abcdef1234567890abcdef1234567890abcdef12',
    });
    expect(submitted?.headers.get('X-CSRF-Token')).toBe('csrf-test-token');

    expect(await screen.findByText('Hard-coded credential')).toBeInTheDocument();
    const artifactLink = await screen.findByRole('link', { name: 'Download sarif artifact' });
    expect(artifactLink).toHaveAttribute('href', '/api/v1/tenants/demo/artifacts/artifact-1');
    expect(artifactLink).toHaveAttribute('download');
    const receiptLink = await screen.findByRole('link', { name: 'Download receipt JSON' });
    expect(receiptLink).toHaveAttribute('href', '/api/v1/tenants/demo/receipts/scan-1');
    expect(await screen.findByText(receiptDigest)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Verify evidence' }));
    expect(await screen.findByText(/Evidence is valid/i)).toBeInTheDocument();
    expect(
      lastRequest(mock, 'GET', '/api/v1/tenants/demo/receipts/scan-1/verify'),
    ).toBeDefined();
  });

  it('cancels a queued scan after confirmation', async () => {
    const user = userEvent.setup();
    const mock = setup();
    renderAt('/t/demo/scans/scan-queued');

    expect(
      await screen.findByRole('heading', { level: 1, name: 'Scan bbbbbbbbbbbb' }),
    ).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'Cancel scan' }));
    expect(await screen.findByText(/Cancel this queued scan/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Confirm cancel' }));

    expect(await screen.findByText('Scan cancelled.')).toBeInTheDocument();
    expect(lastRequest(mock, 'POST', '/api/v1/tenants/demo/scans/scan-queued/cancel')).toBeDefined();
    expect(await screen.findByText('cancelled')).toBeInTheDocument();
  });

  it('requests cancellation for a running scan without claiming it stopped', async () => {
    const user = userEvent.setup();
    const mock = setup();
    renderAt('/t/demo/scans/scan-running');

    expect(
      await screen.findByRole('heading', { level: 1, name: 'Scan cccccccccccc' }),
    ).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'Cancel scan' }));
    await user.click(await screen.findByRole('button', { name: 'Confirm cancel' }));

    const notices = await screen.findAllByText(/Cancellation requested\./);
    expect(notices.length).toBeGreaterThan(0);
    expect(
      lastRequest(mock, 'POST', '/api/v1/tenants/demo/scans/scan-running/cancel'),
    ).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Cancel scan' })).not.toBeInTheDocument();
    expect(screen.queryByText('Scan cancelled.')).not.toBeInTheDocument();
  });

  it('filters findings and records triage updates with the CSRF header', async () => {
    const user = userEvent.setup();
    const mock = setup();
    renderAt('/t/demo/findings');

    await screen.findByRole('heading', { level: 1, name: 'Findings' });
    expect((await screen.findAllByText('Hard-coded credential')).length).toBeGreaterThan(0);

    await user.selectOptions(screen.getByLabelText('Severity'), 'HIGH');
    await waitFor(() => {
      expect(
        mock.requests.some(
          (request) =>
            request.method === 'GET' &&
            request.path === '/api/v1/tenants/demo/findings' &&
            new URLSearchParams(request.search).get('severity') === 'HIGH',
        ),
      ).toBe(true);
    });
    expect((await screen.findAllByText('Hard-coded credential')).length).toBeGreaterThan(0);

    await user.selectOptions(screen.getByLabelText('Remediation status'), 'in_progress');
    await user.type(screen.getByLabelText('Triage note (optional)'), 'Rotating credential now');
    await user.click(screen.getByRole('button', { name: 'Update triage' }));

    expect(await screen.findByText('Triage updated to In Progress.')).toBeInTheDocument();
    const updated = lastRequest(mock, 'PATCH', '/api/v1/tenants/demo/findings/finding-1');
    expect(updated?.body).toEqual({
      remediation_status: 'in_progress',
      note: 'Rotating credential now',
    });
    expect(updated?.headers.get('X-CSRF-Token')).toBe('csrf-test-token');
    expect(mock.state.findings[0]?.remediation_status).toBe('in_progress');
  });

  it('creates and revokes an override through the lifecycle', async () => {
    const user = userEvent.setup();
    const mock = setup();
    renderAt('/t/demo/overrides');

    expect(await screen.findByRole('heading', { level: 1, name: 'Overrides' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /new override/i }));

    const form = document.getElementById('create-override-form');
    expect(form).not.toBeNull();
    const formScope = within(form as HTMLElement);
    await user.type(formScope.getByLabelText('Rule ID'), 'SEC099');
    const repositorySelect = formScope.getByLabelText('Repository');
    await waitFor(() => {
      expect(
        within(repositorySelect).getByRole('option', { name: 'payments-api' }),
      ).toBeInTheDocument();
    });
    await user.selectOptions(repositorySelect, 'payments-api');
    await user.clear(formScope.getByLabelText('File pattern'));
    await user.type(formScope.getByLabelText('File pattern'), 'src/legacy/*');
    await user.type(formScope.getByLabelText('Owner'), 'security-team');
    await user.type(formScope.getByLabelText('Ticket'), 'SEC-77');
    fireEvent.change(formScope.getByLabelText('Expires at'), {
      target: { value: '2031-01-02T03:04' },
    });
    await user.type(
      formScope.getByLabelText('Reason'),
      'Temporary exception for legacy module.',
    );
    await user.click(formScope.getByRole('button', { name: 'Create override' }));

    expect(await screen.findByText('Override for SEC099 is active.')).toBeInTheDocument();
    const created = lastRequest(mock, 'POST', '/api/v1/tenants/demo/overrides');
    expect(created?.body).toEqual({
      rule_id: 'SEC099',
      file_pattern: 'src/legacy/*',
      owner: 'security-team',
      reason: 'Temporary exception for legacy module.',
      ticket: 'SEC-77',
      expires_at: new Date('2031-01-02T03:04').toISOString(),
      repository: 'payments-api',
    });
    expect(created?.headers.get('X-CSRF-Token')).toBe('csrf-test-token');

    await user.click(
      await screen.findByRole('button', { name: 'Revoke override SEC099 for payments-api' }),
    );
    await user.click(
      await screen.findByRole('button', {
        name: 'Confirm revoke override SEC099 for payments-api',
      }),
    );
    expect(await screen.findByText('Override for SEC099 revoked.')).toBeInTheDocument();
    expect(
      mock.requests.some(
        (request) =>
          request.method === 'POST' &&
          /^\/api\/v1\/tenants\/demo\/overrides\/[^/]+\/revoke$/.test(request.path),
      ),
    ).toBe(true);
    const stored = mock.state.overrides.find((override) => override.rule_id === 'SEC099');
    expect(stored?.revoked_at).not.toBeNull();
  });

  it('manages member roles and surfaces the last-administrator guard', async () => {
    const user = userEvent.setup();
    const mock = setup({ role: 'administrator' });
    renderAt('/t/demo/members');

    expect(await screen.findByRole('heading', { level: 1, name: 'Members' })).toBeInTheDocument();
    expect(await screen.findByText('bob@example.test')).toBeInTheDocument();

    await user.type(screen.getByLabelText('Subject'), 'carol@example.test');
    await user.selectOptions(screen.getByLabelText('Role'), 'reviewer');
    await user.click(screen.getByRole('button', { name: 'Add member' }));
    expect(await screen.findByText('carol@example.test is now Reviewer.')).toBeInTheDocument();
    expect(await screen.findByLabelText('Role for carol@example.test')).toBeInTheDocument();
    const added = lastRequest(mock, 'POST', '/api/v1/tenants/demo/members');
    expect(added?.body).toEqual({ subject: 'carol@example.test', role: 'reviewer' });
    expect(added?.headers.get('X-CSRF-Token')).toBe('csrf-test-token');

    await user.selectOptions(screen.getByLabelText('Role for bob@example.test'), 'reviewer');
    expect(
      await screen.findByText('Role for bob@example.test updated to Reviewer.'),
    ).toBeInTheDocument();
    const roleUpdate = lastRequest(mock, 'PATCH', '/api/v1/tenants/demo/members/member-bob');
    expect(roleUpdate?.body).toEqual({ role: 'reviewer' });

    const adminSelect = screen.getByLabelText('Role for security-user');
    await user.selectOptions(adminSelect, 'developer');
    expect(await screen.findByText('Tenant must keep at least one administrator')).toBeInTheDocument();
    await waitFor(() => expect(adminSelect).toHaveValue('administrator'));

    await user.click(screen.getByRole('button', { name: 'Remove member carol@example.test' }));
    await user.click(
      await screen.findByRole('button', { name: 'Confirm remove member carol@example.test' }),
    );
    expect(await screen.findByText('Removed carol@example.test from the tenant.')).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.queryByLabelText('Role for carol@example.test')).not.toBeInTheDocument(),
    );
    expect(
      mock.requests.some(
        (request) =>
          request.method === 'DELETE' &&
          request.path.startsWith('/api/v1/tenants/demo/members/'),
      ),
    ).toBe(true);
    expect(mock.state.members.some((member) => member.subject === 'carol@example.test')).toBe(false);
  });

  it('drills into policy reports and filters result details', async () => {
    const user = userEvent.setup();
    const mock = setup();
    renderAt('/t/demo/policy-reports');

    expect(
      await screen.findByRole('heading', { level: 1, name: 'Kyverno policy reports' }),
    ).toBeInTheDocument();
    await user.click(
      await screen.findByRole('link', { name: 'View policy report pol-rpt-1 in payments' }),
    );

    expect(await screen.findByRole('heading', { level: 1, name: 'pol-rpt-1' })).toBeInTheDocument();
    expect(document.title).toBe('Policy report detail · Demo · SentinelChain');
    expect(await screen.findByText('Privileged containers are not allowed')).toBeInTheDocument();
    expect(screen.getByText('Pod runs as non-root')).toBeInTheDocument();
    expect(lastRequest(mock, 'GET', '/api/v1/tenants/demo/policy-reports/report-1')).toBeDefined();

    await user.click(screen.getByRole('button', { name: /^fail/ }));
    expect(screen.getByText('Privileged containers are not allowed')).toBeInTheDocument();
    expect(screen.queryByText('Pod runs as non-root')).not.toBeInTheDocument();
  });

  it('registers a repository from the onboarding form', async () => {
    const user = userEvent.setup();
    const mock = setup();
    renderAt('/t/demo/repositories');

    expect(
      await screen.findByRole('heading', { level: 1, name: 'Repositories' }),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Register repository' }));
    const form = document.getElementById('register-repository-form');
    expect(form).not.toBeNull();
    const formScope = within(form as HTMLElement);
    await user.type(formScope.getByLabelText('Repository slug'), 'billing-api');
    await user.clear(formScope.getByLabelText('Default branch'));
    await user.type(formScope.getByLabelText('Default branch'), 'develop');
    await user.type(
      formScope.getByLabelText('Local checkout path'),
      '/data/checkouts/billing-api',
    );
    await user.click(formScope.getByRole('button', { name: 'Register repository' }));

    expect(
      await screen.findByText('Repository “billing-api” is registered and ready for scans.'),
    ).toBeInTheDocument();
    const created = lastRequest(mock, 'POST', '/api/v1/tenants/demo/repositories');
    expect(created?.body).toEqual({
      slug: 'billing-api',
      default_branch: 'develop',
      source_path: '/data/checkouts/billing-api',
    });
    expect(created?.headers.get('X-CSRF-Token')).toBe('csrf-test-token');
    expect(mock.state.repositories.some((repository) => repository.slug === 'billing-api')).toBe(
      true,
    );
  });

  it('hides mutation controls for roles without permission', async () => {
    const user = userEvent.setup();
    const mock = setup({ role: 'developer' });
    renderAt('/t/demo/findings');

    await screen.findByRole('heading', { level: 1, name: 'Findings' });
    expect((await screen.findAllByText('Hard-coded credential')).length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: 'Update triage' })).not.toBeInTheDocument();
    expect(screen.getByText(/cannot change triage status/i)).toBeInTheDocument();

    const nav = screen.getByRole('navigation', { name: 'Dashboard sections' });
    expect(within(nav).queryByRole('link', { name: /^members$/i })).not.toBeInTheDocument();

    await user.click(within(nav).getByRole('link', { name: /^overrides/i }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Overrides' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^new override$/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /revoke override/i })).not.toBeInTheDocument();

    await user.click(within(nav).getByRole('link', { name: /^repositories$/i }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Repositories' }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /register repository/i }),
    ).not.toBeInTheDocument();

    await user.click(within(nav).getByRole('link', { name: /^scans$/i }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Scans' })).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /submit scan/i })).toBeInTheDocument();
    expect(
      mock.requests.some((request) => request.path === '/api/v1/tenants/demo/members'),
    ).toBe(false);
  });
});
