import { useEffect, useState, type ChangeEvent } from 'react';
import {
  Link,
  NavLink,
  Outlet,
  useLocation,
  useMatch,
  useNavigate,
  useParams,
} from 'react-router-dom';
import type { TenantMembership } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import {
  AlertTriangleIcon,
  ChevronDownIcon,
  ClockIcon,
  CloseIcon,
  CpuIcon,
  DashboardIcon,
  FingerprintIcon,
  LockIcon,
  LogoutIcon,
  MenuIcon,
  PolicyIcon,
  RepositoryIcon,
  ScanIcon,
  ShieldIcon,
  TerminalIcon,
  UsersIcon,
} from '../components/icons';
import { Badge, BrandMark, LinkCard, Spinner } from '../components/ui';
import { useDashboard } from '../lib/dashboard';
import { formatStatus, initials } from '../lib/format';
import { hasPermission, type Permission } from '../lib/permissions';

interface NavigationItem {
  id: string;
  label: string;
  icon: typeof DashboardIcon;
  group: 'Monitor' | 'Govern';
  path: string;
  badge?: 'blocking' | 'overrides';
  permission?: Permission;
}

const navigation: readonly NavigationItem[] = [
  { id: 'overview', label: 'Overview', icon: DashboardIcon, group: 'Monitor', path: '' },
  {
    id: 'repositories',
    label: 'Repositories',
    icon: RepositoryIcon,
    group: 'Monitor',
    path: 'repositories',
  },
  {
    id: 'scans',
    label: 'Scans',
    icon: ScanIcon,
    group: 'Monitor',
    path: 'scans',
  },
  {
    id: 'findings',
    label: 'Findings',
    icon: AlertTriangleIcon,
    group: 'Monitor',
    badge: 'blocking',
    path: 'findings',
  },
  {
    id: 'policy-reports',
    label: 'Policy reports',
    icon: PolicyIcon,
    group: 'Monitor',
    path: 'policy-reports',
  },
  {
    id: 'overrides',
    label: 'Overrides',
    icon: ClockIcon,
    group: 'Govern',
    badge: 'overrides',
    path: 'overrides',
  },
  { id: 'models', label: 'Model usage', icon: CpuIcon, group: 'Govern', path: 'models' },
  {
    id: 'members',
    label: 'Members',
    icon: UsersIcon,
    group: 'Govern',
    path: 'members',
    permission: 'member:manage',
  },
  { id: 'audit', label: 'Audit trail', icon: ShieldIcon, group: 'Govern', path: 'audit' },
];

const navigationGroups = ['Monitor', 'Govern'] as const;

const pageTitles: Record<string, string> = {
  '': 'Overview',
  repositories: 'Repositories',
  scans: 'Scans',
  findings: 'Findings',
  'policy-reports': 'Policy reports',
  overrides: 'Overrides',
  models: 'Model usage',
  members: 'Members',
  audit: 'Audit trail',
};

const detailTitles: Record<string, string> = {
  scans: 'Scan detail',
  'policy-reports': 'Policy report detail',
};

const legacyHashRoutes: Record<string, string> = {
  repositories: 'repositories',
  scans: 'scans',
  findings: 'findings',
  'policy-reports': 'policy-reports',
  overrides: 'overrides',
  models: 'models',
  members: 'members',
  audit: 'audit',
};

function TenantSwitcher({
  id,
  tenants,
  value,
  onChange,
}: {
  id: string;
  tenants: TenantMembership[];
  value: string;
  onChange: (event: ChangeEvent<HTMLSelectElement>) => void;
}) {
  return (
    <div className="relative mt-3">
      <label htmlFor={id} className="sr-only">
        Switch workspace
      </label>
      <select
        id={id}
        value={value}
        onChange={onChange}
        className="w-full appearance-none rounded border border-white/10 bg-white/[0.05] py-2 pl-3 pr-8 text-xs text-docket"
      >
        {tenants.map((tenant) => (
          <option key={tenant.slug} value={tenant.slug} className="bg-ink-900 text-docket">
            {tenant.name || tenant.slug}
          </option>
        ))}
      </select>
      <ChevronDownIcon className="pointer-events-none absolute right-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-docket/50" />
    </div>
  );
}

function WorkspaceCard({
  membership,
  tenants,
  selectId,
  onTenantChange,
}: {
  membership: TenantMembership;
  tenants: TenantMembership[];
  selectId: string;
  onTenantChange: (event: ChangeEvent<HTMLSelectElement>) => void;
}) {
  return (
    <div className="rounded border border-white/10 bg-white/[0.04] p-3.5">
      <div className="flex items-center justify-between gap-2">
        <p className="eyebrow text-docket/50">Workspace</p>
        <Badge tone="ink" className="px-2 py-0 text-[10px]">
          {formatStatus(membership.role)}
        </Badge>
      </div>
      <div className="mt-3 flex items-center gap-3">
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded border border-mint-400/25 bg-mint-400/10 text-sm font-semibold text-mint-200">
          {(membership.name || membership.slug).slice(0, 1).toUpperCase()}
        </span>
        <div className="min-w-0 flex-1">
          <p className="truncate text-sm font-semibold text-docket">
            {membership.name || membership.slug}
          </p>
          <p className="truncate font-mono text-[11px] text-docket/50">{membership.slug}</p>
        </div>
      </div>
      {tenants.length > 1 ? (
        <TenantSwitcher
          id={selectId}
          tenants={tenants}
          value={membership.slug}
          onChange={onTenantChange}
        />
      ) : (
        <p className="mt-3 flex items-center gap-1.5 rounded border border-white/10 bg-white/[0.03] px-2.5 py-1.5 text-[11px] text-docket/55">
          <LockIcon className="h-3.5 w-3.5 text-mint-300" />
          Tenant-scoped access
        </p>
      )}
    </div>
  );
}

function SidebarNavigation({
  tenant,
  role,
  blockingCount,
  overrideCount,
  onNavigate,
}: {
  tenant: string;
  role: string | undefined;
  blockingCount: number;
  overrideCount: number;
  onNavigate?: () => void;
}) {
  const basePath = `/t/${encodeURIComponent(tenant)}`;
  return (
    <nav aria-label="Dashboard sections" className="mt-6 flex-1 space-y-6">
      {navigationGroups.map((group) => (
        <div key={group}>
          <p className="eyebrow px-3 pb-2 text-docket/45">{group}</p>
          <div className="space-y-1">
            {navigation
              .filter((item) => item.group === group)
              .filter((item) => !item.permission || hasPermission(role, item.permission))
              .map((item) => {
                const Icon = item.icon;
                const badgeValue =
                  item.badge === 'blocking'
                    ? blockingCount
                    : item.badge === 'overrides'
                      ? overrideCount
                      : 0;
                const badgeTone =
                  item.badge === 'blocking'
                    ? 'border-seal/40 bg-seal/20 text-rose-200'
                    : 'border-brass/40 bg-brass/15 text-gold-300';
                return (
                  <NavLink
                    key={item.id}
                    to={item.path ? `${basePath}/${item.path}` : basePath}
                    end
                    onClick={() => onNavigate?.()}
                    className={({ isActive }) => `nav-link ${isActive ? 'nav-link-active' : ''}`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="flex-1 truncate">{item.label}</span>
                    {badgeValue > 0 ? (
                      <span
                        className={`rounded-full border px-1.5 py-0.5 font-mono text-[10px] leading-none tabular-nums ${badgeTone}`}
                      >
                        {badgeValue}
                      </span>
                    ) : null}
                  </NavLink>
                );
              })}
          </div>
        </div>
      ))}
    </nav>
  );
}

export function AppShell() {
  const { tenant } = useParams<{ tenant: string }>();
  const { user, tenants, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const sectionMatch = useMatch('/t/:tenant/:section');
  const detailMatch = useMatch('/t/:tenant/:section/:detail');
  const section = detailMatch?.params.section ?? sectionMatch?.params.section ?? '';
  const detail = detailMatch?.params.detail;
  const [signingOut, setSigningOut] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const membership = tenants.find((candidate) => candidate.slug === tenant);
  const firstTenant = tenants[0];
  const basePath = `/t/${encodeURIComponent(tenant ?? '')}`;

  const { data: dashboard } = useDashboard(membership ? (tenant ?? '') : '');

  const blockingCount = dashboard?.blocking_findings.length ?? 0;
  const overrideCount = dashboard?.expiring_overrides.length ?? 0;

  useEffect(() => {
    if (!tenant || location.pathname !== basePath) return;
    const target = legacyHashRoutes[location.hash.replace(/^#/, '')];
    if (target) {
      navigate(`${basePath}/${target}`, { replace: true });
    }
  }, [basePath, location.hash, location.pathname, navigate, tenant]);

  useEffect(() => {
    document.documentElement.scrollTop = 0;
    document.body.scrollTop = 0;
  }, [location.pathname]);

  useEffect(() => {
    const baseLabel = pageTitles[section] ?? 'Overview';
    const label = detail ? (detailTitles[section] ?? `${baseLabel} detail`) : baseLabel;
    const scope = membership?.name || tenant || 'Workspace';
    document.title = `${label} · ${scope} · SentinelChain`;
  }, [detail, membership, section, tenant]);

  useEffect(() => {
    if (!drawerOpen) return;
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setDrawerOpen(false);
      }
    }
    document.addEventListener('keydown', handleKeyDown);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.body.style.overflow = previousOverflow;
    };
  }, [drawerOpen]);

  async function handleSignOut() {
    setSigningOut(true);
    try {
      await logout();
      navigate('/login', { replace: true });
    } finally {
      setSigningOut(false);
    }
  }

  function handleTenantChange(event: ChangeEvent<HTMLSelectElement>) {
    setDrawerOpen(false);
    navigate(`/t/${encodeURIComponent(event.target.value)}`);
  }

  return (
    <div className="relative min-h-screen">
      <header className="glass-header sticky top-0 z-40">
        <div className="mx-auto flex h-16 max-w-[1600px] items-center gap-3 px-4 sm:gap-4 sm:px-6 lg:px-8">
          <button
            type="button"
            className="btn-ghost -ml-1 lg:hidden"
            aria-label="Open navigation"
            aria-expanded={drawerOpen}
            aria-controls="mobile-navigation"
            onClick={() => setDrawerOpen(true)}
          >
            <MenuIcon className="h-5 w-5" />
          </button>

          <Link to="/" className="group flex min-w-0 items-center gap-3">
            <BrandMark className="h-9 w-9" />
            <span className="min-w-0">
              <span className="block truncate text-sm font-semibold tracking-tight text-ink">
                SentinelChain
              </span>
              <span className="hidden text-[11px] text-muted sm:block">
                Security posture console
              </span>
            </span>
          </Link>

          <div className="ml-auto flex items-center gap-2 sm:gap-3">
            {membership ? (
              <div className="hidden items-center gap-2 rounded border border-rule bg-paper px-2.5 py-1.5 md:flex">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    blockingCount > 0 ? 'bg-seal' : 'bg-pine'
                  }`}
                />
                <span className="font-mono text-[10px] tracking-[0.04em] text-muted">
                  {blockingCount > 0 ? `${blockingCount} blocking` : 'No blockers'}
                </span>
              </div>
            ) : null}
            {user ? (
              <div className="hidden items-center gap-2.5 rounded border border-rule bg-paper py-1 pl-1 pr-3 xl:flex">
                <span className="flex h-7 w-7 items-center justify-center rounded bg-pine text-[10px] font-semibold text-paper">
                  {initials(user.subject)}
                </span>
                <span className="max-w-[13rem] truncate text-xs font-medium text-ink">
                  {user.subject}
                </span>
              </div>
            ) : null}
            <button
              type="button"
              onClick={() => void handleSignOut()}
              disabled={signingOut}
              className="btn-secondary h-9 px-3"
              aria-label="Sign out"
            >
              {signingOut ? <Spinner /> : <LogoutIcon className="h-4 w-4" />}
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </div>
      </header>

      <div className="mx-auto flex max-w-[1600px]">
        <aside className="surface-ink sticky top-16 hidden h-[calc(100vh-4rem)] w-[240px] shrink-0 flex-col overflow-y-auto border-r border-ink-700 bg-ink-950 px-4 py-6 lg:flex">
          {membership ? (
            <>
              <WorkspaceCard
                membership={membership}
                tenants={tenants}
                selectId="tenant-select-sidebar"
                onTenantChange={handleTenantChange}
              />
              <SidebarNavigation
                tenant={membership.slug}
                role={membership.role}
                blockingCount={blockingCount}
                overrideCount={overrideCount}
              />
              <div className="mt-6 space-y-2.5 border-t border-white/10 pt-5">
                <LinkCard
                  href={`/dashboard/${encodeURIComponent(membership.slug)}`}
                  icon={<TerminalIcon className="h-4 w-4" />}
                  title="Legacy dashboard"
                  description="Server-rendered fallback"
                />
                <div className="flex items-start gap-2.5 rounded border border-mint-400/20 bg-mint-400/[0.05] px-3 py-3">
                  <FingerprintIcon className="mt-0.5 h-4 w-4 shrink-0 text-mint-300" />
                  <p className="text-[11px] leading-4 text-docket/60">
                    Evidence digests are re-verified whenever posture loads.
                  </p>
                </div>
              </div>
            </>
          ) : null}
        </aside>

        <div className="min-w-0 flex-1">
          {drawerOpen ? (
            <div
              id="mobile-navigation"
              className="fixed inset-0 z-50 lg:hidden"
              role="dialog"
              aria-modal="true"
              aria-label="Navigation"
            >
              <button
                type="button"
                aria-label="Close navigation"
                className="absolute inset-0 h-full w-full cursor-default bg-ink-950/70"
                onClick={() => setDrawerOpen(false)}
              />
              <div className="surface-ink animate-drawer-in absolute inset-y-0 left-0 flex w-[min(21rem,88vw)] flex-col overflow-y-auto border-r border-ink-700 bg-ink-950 p-5">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <BrandMark className="h-8 w-8" />
                    <span className="text-sm font-semibold tracking-tight text-docket">
                      SentinelChain
                    </span>
                  </div>
                  <button
                    type="button"
                    className="inline-flex items-center justify-center rounded px-2.5 py-2 text-sm font-medium text-docket/65 transition-colors hover:bg-white/[0.06] hover:text-docket"
                    aria-label="Close navigation"
                    onClick={() => setDrawerOpen(false)}
                  >
                    <CloseIcon className="h-5 w-5" />
                  </button>
                </div>
                {membership ? (
                  <>
                    <div className="mt-5">
                      <WorkspaceCard
                        membership={membership}
                        tenants={tenants}
                        selectId="tenant-select-drawer"
                        onTenantChange={handleTenantChange}
                      />
                    </div>
                    <SidebarNavigation
                      tenant={membership.slug}
                      role={membership.role}
                      blockingCount={blockingCount}
                      overrideCount={overrideCount}
                      onNavigate={() => setDrawerOpen(false)}
                    />
                  </>
                ) : null}
              </div>
            </div>
          ) : null}

          <main className="mx-auto w-full max-w-[1360px] px-4 pb-16 pt-6 sm:px-6 lg:px-8 lg:pt-8">
            {membership ? (
              <Outlet />
            ) : (
              <div className="mx-auto max-w-xl py-16">
                <div className="panel p-8 text-center sm:p-10">
                  <span className="mx-auto flex h-12 w-12 items-center justify-center rounded border border-brass/35 bg-brass/[0.12] text-brass-ink">
                    <AlertTriangleIcon className="h-6 w-6" />
                  </span>
                  <h1 className="mt-5 font-display text-2xl font-medium tracking-tight text-ink">
                    Tenant not available
                  </h1>
                  <p className="mt-2 text-sm leading-6 text-muted">
                    Your account is not a member of{' '}
                    <span className="font-mono text-ink">{tenant || 'this tenant'}</span>, or
                    the tenant does not exist.
                  </p>
                  {firstTenant ? (
                    <Link
                      to={`/t/${encodeURIComponent(firstTenant.slug)}`}
                      className="btn-primary mt-6"
                    >
                      Open {firstTenant.name || firstTenant.slug}
                    </Link>
                  ) : (
                    <p className="mt-4 text-sm text-muted">
                      No tenant memberships are assigned to your subject yet.
                    </p>
                  )}
                </div>
              </div>
            )}
          </main>
        </div>
      </div>
    </div>
  );
}
